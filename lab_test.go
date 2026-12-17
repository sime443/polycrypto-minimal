package main

// These fixtures use real loopback sockets and disposable, test-only CAs.
import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type ca struct {
	key   *ecdsa.PrivateKey
	cert  *x509.Certificate
	pem   []byte
	roots *x509.CertPool
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func createCA() *ca {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	crt := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw := must(x509.CreateCertificate(rand.Reader, crt, crt, &key.PublicKey, key))
	parsed := must(x509.ParseCertificate(raw))
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return &ca{key, parsed, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), roots}
}
func (a *ca) issue(name string) ([]byte, []byte) {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	crt := &x509.Certificate{SerialNumber: must(rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))),
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(20 * time.Minute), DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	raw := must(x509.CreateCertificate(rand.Reader, crt, a.cert, &key.PublicKey, a.key))
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))})
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

type visit struct {
	path, host, remote, proto string
	header                    http.Header
}
type replica struct {
	server  *httptest.Server
	healthy atomic.Bool
	probes  atomic.Int32
	mu      sync.Mutex
	seen    []visit
	hold    chan struct{}
	entered chan struct{}
	unblock func()
}

func (r *replica) visits() []visit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]visit(nil), r.seen...)
}
func newReplica(t *testing.T, a *ca, name, id string, group tls.CurveID) *replica {
	return newReplicaAt(t, a, name, id, group, "")
}

func newReplicaAt(t *testing.T, a *ca, name, id string, group tls.CurveID, bind string) *replica {
	r := &replica{hold: make(chan struct{}), entered: make(chan struct{}, 8)}
	r.healthy.Store(true)
	r.unblock = sync.OnceFunc(func() { close(r.hold) })
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.TLS == nil || req.TLS.Version != tls.VersionTLS13 || req.TLS.CurveID != tls.X25519MLKEM768 || req.TLS.DidResume || req.TLS.ServerName != "origin.lab.test" || req.Host != "origin.lab.test" || req.Proto != "HTTP/1.1" {
			t.Error("unexpected request reached origin")
			w.WriteHeader(400)
			return
		}
		if req.URL.Path == "/health" && req.Header.Get("X-Lab-Run") == "" {
			r.probes.Add(1)
			if !r.healthy.Load() {
				io.WriteString(w, "no\n")
				return
			}
			io.WriteString(w, "ok\n")
			return
		}
		r.mu.Lock()
		r.seen = append(r.seen, visit{req.URL.RequestURI(), req.Host, req.RemoteAddr, req.Proto, req.Header.Clone()})
		r.mu.Unlock()
		switch req.URL.Path {
		case "/health":
			io.WriteString(w, "ok\n")
			return
		case "/hold":
			r.entered <- struct{}{}
			select {
			case <-r.hold:
			case <-req.Context().Done():
				return
			}
		case "/echo":
			w.Header().Set("X-Request-ID", "upstream-supplied")
			w.Header().Set("Alt-Svc", "test-only")
			io.Copy(w, req.Body)
			return
		case "/unavailable":
			w.WriteHeader(503)
			return
		case "/drop":
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
			return
		}
		io.WriteString(w, id)
	}))
	if bind != "" {
		server.Listener.Close()
		server.Listener = must(net.Listen("tcp4", bind))
	}
	server.Config.ErrorLog = quietLog
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{group}, Certificates: []tls.Certificate{must(tls.X509KeyPair(a.issue(name)))},
		NextProtos: []string{"http/1.1"}}
	server.StartTLS()
	r.server = server
	t.Cleanup(func() { r.unblock(); server.Close() })
	return r
}

type fixture struct {
	cfg         config
	path        string
	front, back *ca
	a, b        *replica
	listener    net.Listener
	service     *service
	cancel      context.CancelFunc
	done        chan struct{}
	serveErr    error
}

func setup(t *testing.T, variant string) *fixture {
	t.Helper()
	return setupAt(t, variant, "")
}

func setupAt(t *testing.T, variant, bind string) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{front: createCA(), back: createCA()}
	f.a = newReplicaAt(t, f.back, "origin.lab.test", "a", tls.X25519MLKEM768, bind)
	trust, name, group := f.back, "origin.lab.test", tls.X25519MLKEM768
	switch variant {
	case "wrong name":
		name = "wrong.lab.test"
	case "wrong trust":
		trust = createCA()
	case "classical":
		group = tls.X25519
	case "healthy":
	default:
		t.Fatal("unknown lab variant")
	}
	f.b = newReplicaAt(t, trust, name, "b", group, bind)
	f.listener = must(net.Listen("tcp", "127.0.0.1:0"))
	t.Cleanup(func() { f.listener.Close() })
	cert, key := f.front.issue("ingress.lab.test")
	writeFile(t, filepath.Join(dir, "leaf.pem"), cert)
	writeFile(t, filepath.Join(dir, "key.pem"), key)
	writeFile(t, filepath.Join(dir, "roots.pem"), f.back.pem)
	writeFile(t, filepath.Join(dir, "front-ca.pem"), f.front.pem)
	f.cfg = must(readConfig("gateway.example.json"))
	f.cfg.Listen = f.listener.Addr().String()
	f.cfg.Origins = []string{f.a.server.Listener.Addr().String(), f.b.server.Listener.Addr().String()}
	f.cfg.CertFile = "leaf.pem"
	f.cfg.IngressCAFile = "front-ca.pem"
	f.cfg.KeyFile = "key.pem"
	f.cfg.OriginCAFile = "roots.pem"
	f.path = filepath.Join(dir, "test.json")
	return f
}
func (f *fixture) write(t *testing.T) {
	writeFile(t, f.path, must(json.Marshal(f.cfg)))
}
func (f *fixture) start(t *testing.T) {
	t.Helper()
	f.write(t)
	f.service = must(loadService(f.path, slog.New(slog.DiscardHandler)))
	ctx, cancel := context.WithCancel(t.Context())
	f.cancel = cancel
	f.done = make(chan struct{})
	go func() { defer close(f.done); f.serveErr = f.service.serve(ctx, f.listener) }()
	t.Cleanup(func() {
		f.a.unblock()
		f.b.unblock()
		cancel()
		select {
		case <-f.done:
			if f.serveErr != nil {
				t.Error(f.serveErr)
			}
		case <-time.After(5 * time.Second):
			t.Error("gateway did not stop")
			f.service.server.Close()
		}
	})
}
func (f *fixture) client(t *testing.T, h2 bool) *http.Client {
	t.Helper()
	p := &http.Protocols{}
	p.SetHTTP1(true)
	p.SetHTTP2(h2)
	tr := &http.Transport{Protocols: p, TLSClientConfig: &tls.Config{
		RootCAs: f.front.roots, ServerName: f.cfg.ServerName, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, ClientSessionCache: tls.NewLRUClientSessionCache(4),
	}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", f.cfg.Listen)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 6 * time.Second}
}

func (f *fixture) url(path string) string {
	_, port, _ := net.SplitHostPort(f.cfg.Listen)
	return "https://" + net.JoinHostPort(f.cfg.ServerName, port) + path
}

func fetch(t *testing.T, c *http.Client, req *http.Request, code int) (*http.Response, string) {
	t.Helper()
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != code {
		t.Fatalf("expected %d, received %d (%q)", code, res.StatusCode, data)
	}
	if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.TLS.CurveID != tls.X25519MLKEM768 || res.TLS.Version != tls.VersionTLS13 || res.TLS.DidResume {
		t.Fatal("missing full hybrid TLS on front")
	}
	return res, string(data)
}
func (f *fixture) get(t *testing.T, c *http.Client, path string, code int) string {
	t.Helper()
	_, data := fetch(t, c, must(http.NewRequest("GET", f.url(path), nil)), code)
	return data
}
func (f *fixture) hold(c *http.Client) <-chan error {
	result := make(chan error, 1)
	go func() {
		resp, err := c.Get(f.url("/hold"))
		if err == nil {
			defer resp.Body.Close()
			var data []byte
			data, err = io.ReadAll(resp.Body)
			if err == nil && (resp.StatusCode != 200 || string(data) != "a") {
				err = fmt.Errorf("held request: %d %q", resp.StatusCode, data)
			}
		}
		result <- err
	}()
	return result
}
