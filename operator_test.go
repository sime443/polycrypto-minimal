package main

import (
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExampleAndLimits(t *testing.T) {
	example := must(os.ReadFile("gateway.example.json"))
	dir := t.TempDir()
	path := filepath.Join(dir, "test.json")
	writeFile(t, path, example)
	c := must(readConfig(path))
	if c.CertFile != filepath.Join(dir, "tls", "ingress-cert.pem") || c.ClientCAFile != "" {
		t.Fatal("example paths must resolve relative to the configuration file")
	}
	if _, err := loadService(path, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("sample cannot validate without trust files")
	}
	for _, tc := range []struct {
		name, key string
		value     any
	}{
		{"unknown field", "max_clients", 5},
		{"zero port", "listen", "127.0.0.1:0"},
		{"public endpoint", "listen", "192.0.2.1:443"},
		{"duplicate endpoints", "origins", []string{c.Listen, c.Origins[1]}},
		{"missing second origin", "origins", c.Origins[:1]},
		{"shared name", "origin_name", c.ServerName},
		{"absent trust", "origin_ca_file", ""},
		{"zero rate", "requests_per_second", 0},
		{"oversize burst", "burst", 1001},
		{"connection ceiling", "max_connections", 1025},
		{"permit ceiling", "max_in_flight", 21},
		{"aggregate upload budget", "max_body_bytes", (64<<20)/20 + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(example, &m); err != nil {
				t.Fatal(err)
			}
			m[tc.key] = tc.value
			writeFile(t, path, must(json.Marshal(m)))
			if _, err := readConfig(path); err == nil {
				t.Fatalf("accepted invalid %s", tc.key)
			}
		})
	}
	writeFile(t, path, append(example, []byte("{}")...))
	if _, err := readConfig(path); err == nil {
		t.Fatal("accepted trailing JSON")
	}
}

func TestOptionalClientTrust(t *testing.T) {
	f := setup(t, "healthy")
	f.cfg.ClientCAFile = "front-ca.pem"
	f.start(t)
	f.get(t, f.client(t, false), "/ok", http.StatusOK)
	bad := f.client(t, false)
	tr := bad.Transport.(*http.Transport)
	// Force presentation of a certificate outside the configured client roots.
	foreign := must(tls.X509KeyPair(f.back.issue("client.lab.test")))
	presented := make(chan struct{}, 1)
	tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		select {
		case presented <- struct{}{}:
		default:
		}
		return &foreign, nil
	}
	res, err := bad.Get(f.url("/forbidden"))
	if res != nil {
		res.Body.Close()
	}
	if err == nil || len(presented) == 0 || len(f.a.visits())+len(f.b.visits()) != 1 {
		t.Fatal("optional client verification did not reject the presented identity")
	}
}

func TestIdentityReloadBoundary(t *testing.T) {
	f := setup(t, "healthy")
	f.write(t)
	s := must(loadService(f.path, slog.New(slog.DiscardHandler)))
	defer s.pool.close()
	prev := s.id.current.Load()
	writeFile(t, s.cfg.KeyFile, []byte("invalid"))
	if changed, err := s.id.reload(s.cfg); changed || err == nil || s.id.current.Load() != prev {
		t.Fatal("failed reload replaced the valid identity")
	}
	get := s.id.serverTLS().GetCertificate
	hello := &tls.ClientHelloInfo{ServerName: s.cfg.ServerName}
	if cert, err := get(hello); err != nil || cert.Leaf != prev.Leaf {
		t.Fatal("last valid leaf missing")
	}
	expired := *prev
	expired.until = time.Now().Add(-time.Second)
	s.id.current.Store(&expired)
	if _, err := get(hello); err == nil {
		t.Fatal("expired identity accepted after bad reload")
	}
	cert, key := f.front.issue(s.cfg.ServerName)
	writeFile(t, s.cfg.CertFile, cert)
	writeFile(t, s.cfg.KeyFile, key)
	if changed, err := s.id.reload(s.cfg); err != nil || !changed || must(get(hello)).Leaf.Equal(prev.Leaf) {
		t.Fatal("valid replacement unavailable")
	}
}

func TestReadinessAndIndependentMonitor(t *testing.T) {
	for n := 0; n <= 2; n++ {
		t.Run([]string{"none", "one", "both"}[n], func(t *testing.T) {
			f := setup(t, "healthy")
			f.a.healthy.Store(n >= 1)
			f.b.healthy.Store(n == 2)
			f.start(t)
			status := http.StatusNoContent
			if n == 0 {
				status = http.StatusServiceUnavailable
			}
			f.get(t, f.client(t, true), "/_polycrypto/ready", status)
			targets := must(monitorTargets(f.path))
			c := sampleHealth(t.Context(), targets, nil)
			want := []string{"both_down", "private_degraded", "healthy"}[n]
			if c.State != want || c.Recovered || c.classify(c.Expires) != "unknown" {
				t.Fatalf("unexpected state or expiry %+v", c)
			}
			if n == 0 {
				// The monitor sees a restored private endpoint before the next sweep.
				f.a.healthy.Store(true)
				next := sampleHealth(t.Context(), targets, &c)
				if next.State != "client_path_down" || f.service.pool.ready() {
					t.Fatal("active observation changed gateway eligibility")
				}
			}
		})
	}
}
