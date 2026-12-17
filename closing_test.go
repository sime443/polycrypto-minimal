package main

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Stretch only the interval between a real socket close and the transport
// reporting it. No traffic, deadlines or TLS checks are changed in the gateway.
type slowClose struct{ net.Conn }

func (c slowClose) Close() error {
	err := c.Conn.Close()
	time.Sleep(8 * time.Millisecond)
	return err
}

func TestFinalResponseRetiresLease(t *testing.T) {
	f := setup(t, "healthy")
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			io.WriteString(w, "ok\n")
			return
		}
		calls.Add(1)
		if r.URL.Path == "/last" {
			w.Header().Set("Connection", "close")
		}
		io.WriteString(w, "complete")
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, Certificates: []tls.Certificate{must(tls.X509KeyPair(f.back.issue(f.cfg.OriginName)))}, NextProtos: []string{"http/1.1"}}
	server.StartTLS()
	t.Cleanup(server.Close)
	f.cfg.Origins[0] = server.Listener.Addr().String()
	f.write(t)
	p := must(loadService(f.path, slog.New(slog.DiscardHandler))).pool
	t.Cleanup(p.close)
	dial := p.dialer.DialContext
	p.dialer.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, e := dial(ctx, network, addr)
		if e != nil {
			return nil, e
		}
		return slowClose{c}, nil
	}
	g := newGateway(p)
	for range 2 {
		p.live[0] = append(p.live[0], must(p.open(t.Context(), 0)))
	}
	forward := func(s *slot, path string) int {
		defer p.release(s)
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), "GET", "https://ingress.lab.test"+path, nil)
		g.forward(w, r, s, 0, &admissionTicket{})
		if w.Code == 200 && w.Body.String() != "complete" {
			t.Fatal("truncated successful response")
		}
		return w.Code
	}
	first := must(p.acquire(t.Context()))
	if forward(first, "/last") != 200 {
		t.Fatal("final response lost")
	}
	next := must(p.acquire(t.Context()))
	status := forward(next, "/next")
	t.Logf("same_slot=%t next_status=%d application_calls=%d", first == next, status, calls.Load())
	if first == next || status != 200 || calls.Load() != 2 {
		t.Fatal("reused a closing connection or lost the next request")
	}
	if p.work[0].snapshot(time.Now()).Interrupted != 0 {
		t.Fatal("successful close was counted as an interruption")
	}
}
