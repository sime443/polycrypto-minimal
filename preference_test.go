package main

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Check what the listener actually negotiates, including a client that
// advertises HTTP/1.1 first. Both versions use the same certificate policy.
func TestIngressPreference(t *testing.T) {
	f := setup(t, "healthy")
	f.start(t)
	f.get(t, f.client(t, true), "/ok", http.StatusOK)
	for _, tc := range []struct {
		offer []string
		want  string
	}{
		{[]string{"http/1.1", "h2"}, "h2"},
		{[]string{"h2", "http/1.1"}, "h2"},
		{[]string{"http/1.1"}, "http/1.1"},
	} {
		cfg := hybridTLS()
		cfg.RootCAs = f.front.roots
		cfg.ServerName = f.cfg.ServerName
		cfg.NextProtos = tc.offer
		c := must(tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", f.cfg.Listen, cfg))
		cs := c.ConnectionState()
		c.Close()
		if cs.NegotiatedProtocol != tc.want || len(cs.VerifiedChains) == 0 || cs.DidResume {
			t.Fatalf("offer %v negotiated %q", tc.offer, cs.NegotiatedProtocol)
		}
		t.Logf("offer %v negotiated %q", tc.offer, cs.NegotiatedProtocol)
	}
}

func TestMonitorProtocol(t *testing.T) {
	for _, tc := range []struct {
		front, h2 bool
		want      string
	}{
		{true, true, "h2"}, {true, false, "http/1.1"}, {false, true, "http/1.1"},
	} {
		root := createCA()
		const name = "service.lab.test"
		peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.TLS.NegotiatedProtocol != tc.want || r.URL.Path != "/health" {
				t.Error("wrong protocol or path")
				w.WriteHeader(400)
				return
			}
			io.WriteString(w, "ok\n")
		}))
		peer.EnableHTTP2 = tc.h2
		peer.TLS = hybridTLS()
		peer.TLS.Certificates = []tls.Certificate{must(tls.X509KeyPair(root.issue(name)))}
		peer.TLS.NextProtos = []string{"http/1.1"}
		if tc.h2 {
			peer.TLS.NextProtos = []string{"h2", "http/1.1"}
		}
		peer.StartTLS()
		target := watchTarget{addr: peer.Listener.Addr().String(), name: name, roots: root.roots, ingress: tc.front}
		status := target.observe(t.Context())
		peer.Close()
		if !status.Up {
			t.Fatalf("expected %s on front=%v h2=%v", tc.want, tc.front, tc.h2)
		}
	}
}
