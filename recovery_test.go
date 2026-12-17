package main

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"polycrypto-gateway/originwork"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Deliberately hold the final health response on one returning origin.
// The test controls only the remote response. The normal TLS path is intact.
type pendingHealth struct {
	service *service
	waiting chan struct{}
	release func()
	count   atomic.Int32
}

func holdLastHealth(t *testing.T, fail bool) *pendingHealth {
	t.Helper()
	f := setup(t, "healthy")
	open := make(chan struct{})
	h := &pendingHealth{
		waiting: make(chan struct{}),
		release: sync.OnceFunc(func() { close(open) }),
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/health" || r.TLS == nil ||
			r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 || r.TLS.DidResume {
			t.Error("unexpected request during recovery")
			w.WriteHeader(400)
			return
		}
		if h.count.Add(1) == maxPerOrigin {
			close(h.waiting)
			select {
			case <-open:
			case <-r.Context().Done():
				return
			}
			if fail {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		io.WriteString(w, "ok\n")
	}))
	cert := must(tls.X509KeyPair(f.back.issue(f.cfg.OriginName)))
	server.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{cert},
		NextProtos:       []string{"http/1.1"},
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	t.Cleanup(h.release)
	f.cfg.Origins[1] = server.Listener.Addr().String()
	f.write(t)
	h.service = must(loadService(f.path, slog.New(slog.DiscardHandler)))
	p := h.service.pool
	t.Cleanup(p.close)
	p.reconcile(t.Context(), 0)
	p.install(t.Context(), 1, nil)
	return h
}

func TestRecoveryCommitOrDiscard(t *testing.T) {
	for _, outcome := range []string{"complete", "reject last", "cancel last"} {
		t.Run(outcome, func(t *testing.T) {
			h := holdLastHealth(t, outcome == "reject last")
			p := h.service.pool
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				p.reconcile(ctx, 1)
			}()
			defer func() {
				cancel()
				h.release()
				<-done
			}()
			select {
			case <-h.waiting:
			case <-done:
				t.Fatal("recovery stopped before the final health response")
			case <-time.After(5 * time.Second):
				t.Fatal("missing verification")
			}
			v := p.capacityView()
			if v.Usable != 10 || v.Listed != 10 || v.Permits != 20 {
				t.Fatalf("partial pool visible or uncharged %+v", v)
			}
			s := must(p.acquire(ctx))
			p.release(s)
			if s.origin != 0 {
				t.Fatal("partial pool accepted an application request")
			}
			if outcome == "cancel last" {
				cancel()
			} else {
				h.release()
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("recovery did not settle")
			}
			want, mask := 10, uint8(2)
			if outcome == "complete" {
				want, mask = 20, 0
			}
			v = p.capacityView()
			if v.Usable != want || v.Listed != want || v.Permits != want ||
				p.withdrawn != mask || h.count.Load() != 10 || v.Leased != 0 || v.Waiting != 0 {
				t.Fatalf("inconsistent restoration %+v, withdrawn %d", v, p.withdrawn)
			}
		})
	}
}

func TestInterruptedWorkStaysUnknown(t *testing.T) {
	f := setup(t, "healthy")
	f.start(t)
	c := f.client(t, false)
	response, _ := fetch(t, c, must(http.NewRequest("POST", f.url("/drop"), strings.NewReader("one"))), 502)
	id := response.Header.Get("X-Request-ID")
	if !originwork.ValidID(id) {
		t.Fatal("expected a server trace")
	}
	work := &f.service.pool.work[0]
	if len(f.b.visits()) == 1 {
		work = &f.service.pool.work[1]
	}
	deadline := time.Now().Add(time.Second)
	for work.snapshot(time.Now()).Pending == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	now := time.Now()
	if work.question(now) != id {
		t.Fatal("interrupted trace missing")
	}
	other := strings.Repeat("a", 32)
	if id == other {
		other = strings.Repeat("b", 32)
	}
	for _, answer := range []string{"", other + "d", id + "?", id + "a"} {
		headers := make(http.Header)
		headers.Set(originwork.Reply, answer)
		work.answer(id, headers, now)
		if got := work.snapshot(now); got.Pending != 1 || got.Confirmed != 0 {
			t.Fatalf("false completion %+v", got)
		}
	}
	after := work.snapshot(now.Add(pendingAge + time.Second))
	if after.Pending != 0 || after.Unknown != 1 || after.Interrupted != 1 || after.Confirmed != 0 ||
		len(f.a.visits())+len(f.b.visits()) != 1 {
		t.Fatalf("interrupted work replayed or misclassified %+v", after)
	}
}
