package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"polycrypto-gateway/originwork"
	"strings"
	"time"
)

// Includes admission and buffered upload. No progress can extend this limit.
const requestBudget = 22 * time.Second

const queueHeader = "X-Polycrypto-Worker-Wait-Us"

var quietLog = log.New(io.Discard, "", 0)

type gateway struct {
	pool      *pool
	gate      *admissionGate
	authority string
}

func newGateway(p *pool) *gateway {
	c := p.c
	_, port, _ := net.SplitHostPort(c.Listen)
	gate := newAdmissionGate(c)
	gate.backend = p
	p.admit = gate
	return &gateway{
		pool: p, gate: gate, authority: net.JoinHostPort(c.ServerName, port),
	}
}

func unavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, "gateway unavailable", http.StatusServiceUnavailable)
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if event, ok := r.Context().Value(frontKey{}).(*frontEvent); ok {
		event.http()
	}
	c := g.pool.c
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 || r.TLS.DidResume ||
		!strings.EqualFold(r.TLS.ServerName, c.ServerName) || !(strings.EqualFold(r.Host, c.ServerName) || strings.EqualFold(r.Host, g.authority)) {
		http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
		return
	}
	// Internal benchmark metadata is never trusted or forwarded.
	r.Header.Del("X-Lab-Trace")
	r.Header.Del("X-Lab-Run")
	ticket := g.gate.enter(r)
	if ticket.status != 0 {
		if r.Context().Err() != nil {
			return
		}
		msg := "admission rejected"
		if ticket.status == http.StatusTooManyRequests {
			msg = "rate rejected"
		}
		g.pool.log.Info(msg, "reason", ticket.reason, "status", ticket.status,
			"admission_class", ticket.class.String(), "admission_us", ticket.wait.Microseconds())
		if ticket.status == http.StatusServiceUnavailable {
			unavailable(w)
			return
		}
		w.Header().Set("Retry-After", "1")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	defer g.gate.leave(ticket)
	if r.URL.IsAbs() || r.URL.Host != "" || !strings.HasPrefix(r.RequestURI, "/") || strings.HasPrefix(r.RequestURI, "//") ||
		r.Header.Get("Upgrade") != "" || len(r.Trailer) != 0 || (r.Proto != "HTTP/1.1" && r.Proto != "HTTP/2.0") {
		http.Error(w, "unsupported request", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		w.Header().Set("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == "/_polycrypto/ready" {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "GET" && r.Method != "HEAD" {
			http.Error(w, "GET or HEAD required", 405)
			return
		}
		if !g.pool.ready() {
			unavailable(w)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !bufferRequest(w, r, c.MaxBodyBytes) {
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), ticket.start.Add(requestBudget))
	defer cancel()
	end, _ := ctx.Deadline()
	if ctx.Err() != nil || http.NewResponseController(w).SetWriteDeadline(end) != nil {
		unavailable(w)
		return
	}
	start := time.Now()
	s, err := g.pool.acquire(ctx)
	if err != nil {
		switch err {
		case errQueueFull:
			g.rejected("pool_timeout")
		case errUnavailable:
			g.rejected("no_healthy_origin")
		default:
			g.rejected("context_ended")
		}
		unavailable(w)
		return
	}
	defer g.pool.release(s)
	g.forward(&progressWriter{ResponseWriter: w, end: end}, r.WithContext(ctx), s, time.Since(start), ticket)
}

func (g *gateway) rejected(reason string) {
	g.pool.log.Info("pool refused", "reason", reason, "status", http.StatusServiceUnavailable)
}

// Buffer bounded uploads before reserving any origin. Over-limit bodies,
// including chunked ones, never partially reach the application.
func bufferRequest(w http.ResponseWriter, r *http.Request, n int64) bool {
	if r.ContentLength > n {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	body := http.MaxBytesReader(w, r.Body, n)
	data, err := io.ReadAll(body)
	body.Close()
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "invalid body", 400)
		}
		return false
	}
	if len(r.Trailer) != 0 {
		http.Error(w, "trailers not supported", 400)
		return false
	}
	r.TransferEncoding = nil
	r.ContentLength = int64(len(data))
	r.Body = http.NoBody
	if len(data) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(data))
	}
	return true
}

func (g *gateway) forward(w http.ResponseWriter, r *http.Request, s *slot, wait time.Duration, ticket *admissionTicket) {
	var nonce [16]byte
	rand.Read(nonce[:])
	trace := hex.EncodeToString(nonce[:])
	w.Header().Set("X-Request-ID", trace)
	c := g.pool.c
	started := time.Now()
	status := 0
	complete := false
	proxyError := false
	closeAfterReply := false
	defer func() {
		if !complete || proxyError {
			g.pool.work[s.origin].add(trace, time.Now())
		}
		// A final response can finish before ClientConn.Err reports the close.
		// Finish the body, then close before the lease can return to FIFO.
		if !complete || closeAfterReply {
			s.conn.Close()
		}
		g.pool.log.Info("proxy", "request_id", trace,
			"front_protocol", r.Proto, "front_group", r.TLS.CurveID.String(),
			"admission_class", ticket.class.String(), "admission_us", ticket.wait.Microseconds(),
			"origin", c.Origins[s.origin], "origin_cert_sha256", s.hash, "status", status, "complete", complete && !proxyError,
			"wait_us", wait.Microseconds(), "proxy_us", time.Since(started).Microseconds())
	}()
	proxy := httputil.ReverseProxy{
		Transport: s.conn,
		ErrorLog:  quietLog,
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			// The complete request body has already been accepted and buffered.
			if v := out.Header.Values("Expect"); len(v) == 1 && strings.EqualFold(strings.TrimSpace(v[0]), "100-continue") {
				out.Header.Del("Expect")
			}
			out.Header.Del(queueHeader)
			out.Header.Del(originwork.Query)
			out.Header.Del(originwork.Reply)
			out.URL.Scheme = "https"
			out.URL.Host = c.OriginName
			out.Host = c.OriginName
			for k := range out.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
					out.Header.Del(k)
				}
			}
			for _, k := range []string{"Proxy", "X-Real-IP", "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Client-Cert"} {
				out.Header.Del(k)
			}
			pr.SetXForwarded()
			out.Header.Set("X-Request-ID", trace)
		},
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode == http.StatusSwitchingProtocols {
				return errors.New("upgrades disabled")
			}
			res.Header.Del(queueHeader)
			res.Trailer.Del(queueHeader)
			res.Header.Del("X-Request-ID")
			res.Header.Del(originwork.Query)
			res.Header.Del(originwork.Reply)
			res.Header.Del("Alt-Svc")
			closeAfterReply = res.Close
			status = res.StatusCode
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			proxyError = true
			status = http.StatusBadGateway
			var timeout net.Error
			if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
				status = http.StatusGatewayTimeout
			}
			s.conn.Close()
			http.Error(w, http.StatusText(status), status)
		},
	}
	proxy.ServeHTTP(w, r)
	complete = true
}
