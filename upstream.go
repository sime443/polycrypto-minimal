package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"polycrypto-gateway/originwork"
	"sync"
	"time"
)

const (
	maxPerOrigin    = 10
	probeBudget     = 4 * time.Second
	refreshInterval = 15 * time.Second
	queueBudget     = 1 * time.Second
)

// Each slot owns one authenticated HTTP/1.1 connection. A lease lasts through
// response body delivery. Never move or replay a request onto another socket.
type slot struct {
	conn    *http.ClientConn
	origin  int
	hash    string
	expires time.Time
	busy    bool // protected by pool.mu
	dispose func()
}

func upstreamTransport(name string, roots *x509.CertPool) *http.Transport {
	cfg := hybridTLS()
	cfg.ServerName = name
	cfg.RootCAs = roots
	cfg.NextProtos = []string{"http/1.1"}
	check := cfg.VerifyConnection
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if err := check(s); err != nil {
			return err
		}
		if len(s.VerifiedChains) == 0 || s.ServerName != name || s.NegotiatedProtocol != "http/1.1" {
			return errors.New("origin identity or protocol mismatch")
		}
		return nil
	}
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	return &http.Transport{
		Proxy:     nil,
		Protocols: protocols, TLSClientConfig: cfg,
		DialContext:         (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxResponseHeaderBytes: 32 << 10, DisableCompression: true,
	}
}

func (p *pool) open(ctx context.Context, index int) (*slot, error) {
	// Reserve before dialing. A retiring socket keeps its permit until Close.
	select {
	case p.permits[index] <- struct{}{}:
	case <-ctx.Done():
		return nil, errDraining
	}
	keep := false
	defer func() {
		if !keep {
			<-p.permits[index]
		}
	}()
	// NewClientConn uses exactly the configured numeric endpoint, independently
	// of the service DNS name used for SNI, certificate checks and HTTP Host.
	conn, err := p.dialer.NewClientConn(ctx, "https", p.c.Origins[index])
	if err != nil {
		return nil, fmt.Errorf("open origin: %w", err)
	}
	defer func() {
		if !keep {
			conn.Close()
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+p.c.OriginName+"/health", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cache-Control", "no-store")
	question := p.work[index].question(time.Now())
	if question != "" {
		req.Header.Set(originwork.Query, question)
	}
	reply, err := conn.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK || reply.Close || reply.Proto != "HTTP/1.1" || reply.TLS == nil || len(reply.TLS.VerifiedChains) == 0 {
		return nil, errors.New("unexpected origin health response")
	}
	body, err := io.ReadAll(io.LimitReader(reply.Body, 4))
	if err != nil || string(body) != "ok\n" || conn.Err() != nil {
		return nil, errors.New("invalid origin health body or connection")
	}
	p.work[index].answer(question, reply.Header, time.Now())
	chain := reply.TLS.VerifiedChains[0]
	expires := chain[0].NotAfter
	for _, crt := range chain[1:] {
		if crt.NotAfter.Before(expires) {
			expires = crt.NotAfter
		}
	}
	s := &slot{conn: conn, origin: index, hash: fingerprint(chain[0]), expires: expires}
	s.dispose = sync.OnceFunc(func() {
		conn.Close()
		<-p.permits[index]
	})
	p.log.Info("origin verified", "address", p.c.Origins[index], "name", p.c.OriginName,
		"tls", "1.3", "group", "X25519MLKEM768", "resumed", false, "cert_sha256", s.hash)
	keep = true
	return s, nil
}
