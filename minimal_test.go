package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func poolForTest(t *testing.T) *pool {
	f := setup(t, "healthy")
	f.write(t)
	p := must(loadService(f.path, slog.New(slog.DiscardHandler))).pool
	t.Cleanup(p.close)
	p.refresh(t.Context())
	if p.capacityView().Usable != 20 {
		t.Fatal("initial supply")
	}
	return p
}
func TestOldestEligible(t *testing.T) {
	a := newAdmissionGate(must(readConfig("gateway.example.json")))
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() {
		if a.wake != nil {
			a.wake.Stop()
		}
	}()
	start := time.Now()
	add := func(kind admissionClass, offset time.Duration) *admissionTicket {
		q := &admissionTicket{ctx: t.Context(), start: start.Add(offset), ready: make(chan struct{}), peer: &admissionPeer{waiting: 1}, class: kind}
		a.queues[kind] = append(a.queues[kind], q)
		return q
	}
	old := add(established, 0)
	fresh := add(newcomer, time.Millisecond)
	valid := add(verified, 2*time.Millisecond)
	if a.choose() != old {
		t.Fatal("class overtook earliest arrival")
	}
	old.peer.active = a.perPeer
	if a.choose() != fresh {
		t.Fatal("blocked peer stalled eligible work")
	}
	a.active = a.capacity - 1
	a.dispatch(start.Add(3 * time.Millisecond))
	if fresh.peer.active != 1 || valid.peer.active != 0 || a.waiting() != 2 {
		t.Fatal("grant or cap")
	}
	old.peer.active = 0
	if a.choose() != old {
		t.Fatal("blocked peer lost its place")
	}
	a.dispatch(start.Add(160 * time.Millisecond))
	if a.waiting() != 0 || old.status != 503 || valid.status != 503 {
		t.Fatal("deadline or leaked waiter")
	}
}
func TestReserveWithoutEviction(t *testing.T) {
	a := newAdmissionGate(must(readConfig("gateway.example.json")))
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() {
		if a.wake != nil {
			a.wake.Stop()
		}
	}()
	a.active = a.capacity
	now := time.Now()
	var kept []*admissionTicket
	add := func(when time.Time, ok bool) {
		q := &admissionTicket{peer: &admissionPeer{waiting: 1}, start: when, class: newcomer, ready: make(chan struct{}), ctx: t.Context()}
		if (len(a.queues[newcomer]) < a.waitLimit() && a.placeNewcomer(q)) != ok {
			t.Fatal("reserve boundary changed")
		}
		if ok {
			a.queues[newcomer] = append(a.queues[newcomer], q)
			kept = append(kept, q)
		}
	}
	for range 12 {
		add(now, true)
	}
	add(now, false)
	for i := 1; i <= 4; i++ {
		add(now.Add(time.Duration(i)*10*time.Millisecond), true)
	}
	add(now.Add(50*time.Millisecond), false)
	a.dispatch(now.Add(51 * time.Millisecond))
	if len(kept) != 16 || !slices.Equal(kept, a.queues[newcomer]) {
		t.Fatal("ticket moved or displaced")
	}
}
func TestConfirmedRetirement(t *testing.T) {
	p := poolForTest(t)
	var owners [2][]*slot
	for range 20 {
		s := must(p.acquire(t.Context()))
		owners[s.origin] = append(owners[s.origin], s)
	}
	check := func(supply, retired, limit int) {
		t.Helper()
		p.mu.Lock()
		defer p.mu.Unlock()
		v := p.capacityLocked()
		if v.Usable != supply || v.Retired != retired || p.limitLocked(20) != limit || p.limitLocked(16) > 16 || v.Permits > 20 {
			t.Fatalf("bad capacity %+v limit %d", v, p.limitLocked(20))
		}
	}
	old := owners[0][0]
	p.swap(0, old, nil)
	check(19, 1, 20)
	p.install(t.Context(), 1, nil)
	p.install(t.Context(), 1, nil)
	check(9, 11, 20)
	p.release(owners[1][0])
	check(9, 10, 19)
	p.release(owners[0][1])
	check(9, 10, 19)
	if must(p.acquire(t.Context())) != owners[0][1] {
		t.Fatal("wrong socket reused")
	}
	p.release(old)
	check(9, 9, 18)
	p.install(t.Context(), 0, nil)
	check(0, 18, 18)
	for _, list := range owners {
		for _, s := range list {
			if s.busy {
				p.release(s)
			}
		}
	}
	check(0, 0, 0)
	if p.reserved() != 0 {
		t.Fatal("leaked permits")
	}
}
func TestUnassignedGrantCharged(t *testing.T) {
	p := poolForTest(t)
	p.install(t.Context(), 1, nil)
	a := p.admit
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() {
		if a.wake != nil {
			a.wake.Stop()
		}
	}()
	now := time.Now()
	for range 11 {
		a.queues[newcomer] = append(a.queues[newcomer], &admissionTicket{ctx: t.Context(), start: now, class: newcomer, peer: &admissionPeer{waiting: 1}, ready: make(chan struct{})})
	}
	a.dispatch(now)
	a.dispatch(now)
	if a.active != 10 || a.waiting() != 1 {
		t.Fatal("live slot counted twice")
	}
	p.install(t.Context(), 0, nil)
	a.dispatch(now)
	if a.waiting() != 1 {
		t.Fatal("eviction at zero supply")
	}
}
func TestHealthSweepRequired(t *testing.T) {
	f := setup(t, "healthy")
	f.write(t)
	p := must(loadService(f.path, slog.New(slog.DiscardHandler))).pool
	t.Cleanup(p.close)
	p.refresh(t.Context())
	f.b.healthy.Store(false)
	p.refresh(t.Context())
	if p.withdrawn != 2 || p.capacityView().Usable != 10 {
		t.Fatal("unhealthy origin retained")
	}
	f.b.healthy.Store(true)
	n := f.b.probes.Load()
	p.replaceIdle(t.Context())
	if f.b.probes.Load() != n || p.withdrawn != 2 {
		t.Fatal("repair bypassed withdrawal")
	}
	p.refresh(t.Context())
	if p.withdrawn != 0 || p.capacityView().Usable != 20 || f.b.probes.Load() != n+10 {
		t.Fatal("restoration requires full verification")
	}
	p.close()
	p.replaceIdle(t.Context())
	if p.reserved() != 0 {
		t.Fatal("work after stop")
	}
}
func TestBoundary(t *testing.T) {
	f := setup(t, "healthy")
	f.cfg.MaxBodyBytes = 1024
	f.start(t)
	for _, h2 := range []bool{false, true} {
		c := f.client(t, h2)
		req := must(http.NewRequest("POST", f.url("/echo"), strings.NewReader("ok")))
		for _, name := range []string{"X-Lab-Run", "X-Lab-Trace", queueHeader, "X-Request-ID", "X-Real-IP"} {
			req.Header.Set(name, "external")
		}
		resp, body := fetch(t, c, req, 200)
		if body != "ok" || resp.Header.Get("Alt-Svc") != "" || resp.Header.Get("X-Request-ID") == "upstream-supplied" || resp.ProtoMajor == 2 != h2 {
			t.Fatal("protocol or response")
		}
		fetch(t, c, must(http.NewRequest("POST", f.url("/echo"), strings.NewReader(strings.Repeat("x", 1025)))), 413)
	}
	seen := append(f.a.visits(), f.b.visits()...)
	if len(seen) != 2 {
		t.Fatal("unexpected forwarding")
	}
	for _, v := range seen {
		if len(v.header.Get("X-Request-ID")) != 32 {
			t.Fatal("request trace")
		}
		for _, name := range []string{"X-Lab-Trace", "X-Lab-Run", queueHeader, "X-Real-IP"} {
			if v.header.Get(name) != "" {
				t.Fatal("untrusted header")
			}
		}
	}
}
func TestNoReplay(t *testing.T) {
	f := setup(t, "healthy")
	f.start(t)
	c := f.client(t, false)
	resp := must(c.Post(f.url("/drop"), "text/plain", strings.NewReader("once")))
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 502 || len(f.a.visits())+len(f.b.visits()) != 1 {
		t.Fatal("interrupted POST must not be replayed")
	}
}
func TestIngressPolicy(t *testing.T) {
	f := setup(t, "healthy")
	f.start(t)
	conn, err := tls.Dial("tcp", f.cfg.Listen, &tls.Config{RootCAs: f.front.roots, ServerName: f.cfg.ServerName, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	if err == nil {
		conn.Close()
		t.Fatal("classical-only handshake accepted")
	}
	f.cfg.MaxInFlight = 21
	if f.cfg.validate() == nil {
		t.Fatal("invalid cap accepted")
	}
}

func TestOrderedPool(t *testing.T) {
	p := poolForTest(t)
	var held []*slot
	for range 20 {
		held = append(held, must(p.acquire(t.Context())))
	}
	waitFor := func(n int) {
		end := time.Now().Add(700 * time.Millisecond)
		for time.Now().Before(end) {
			p.mu.Lock()
			size := len(p.waitList)
			p.mu.Unlock()
			if size == n {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("wrong number of waiting jobs")
	}
	type result struct {
		index int
		s     *slot
		err   error
	}
	done := make(chan result, 8)
	var cancel [6]context.CancelFunc

	for i := range 6 {
		ctx, stop := context.WithCancel(t.Context())
		cancel[i] = stop
		defer stop()
		go func() { s, e := p.acquire(ctx); done <- result{i, s, e} }()
		waitFor(i + 1)
	}
	for _, i := range []int{2, 0} {
		cancel[i]()
		got := <-done
		if got.index != i || !errors.Is(got.err, context.Canceled) {
			t.Fatal("unexpected cancellation")
		}
	}
	p.release(held[0])
	for _, i := range []int{1, 3, 4, 5} {
		got := <-done
		if got.index != i || got.err != nil || got.s == nil {
			t.Fatalf("expected %d, received %+v", i, got)
		}
		p.release(got.s)
	}
	again := must(p.acquire(t.Context()))
	start := time.Now()
	if s, err := p.acquire(t.Context()); s != nil || err != errQueueFull || time.Since(start) < queueBudget {
		t.Fatal("absolute pool timeout")
	}
	p.release(again)
	for _, s := range held[1:] {
		p.release(s)
	}
	waitFor(0)
	if p.capacityView().Leased != 0 || p.capacityView().Waiting != 0 {
		t.Fatal("unbalanced pool counters")
	}
}

func TestDeferredRotation(t *testing.T) {
	p := poolForTest(t)
	var owners []*slot
	for range 20 {
		owners = append(owners, must(p.acquire(t.Context())))
	}
	defer func() {
		for _, s := range owners {
			if s.busy {
				p.release(s)
			}
		}
	}()
	old := p.live[0][0]
	p.reconcile(t.Context(), 0)
	if v := p.capacityView(); v.Usable != 19 || v.Retired != 1 || v.Permits != 20 || p.withdrawn != 0 || slices.Contains(p.live[0], old) {
		t.Fatalf("unexpected state after rotation deadline %+v", v)
	}
	p.replaceIdle(t.Context())
	if p.replacements != 0 || p.failedRepairs != 0 || p.reserved() != 20 {
		t.Fatal("attempt while permit held")
	}
	released := time.Now()
	p.release(old)
	// Run the real maintenance ticker. No direct repair call after release.
	ctx, cancel := context.WithCancel(t.Context())
	end := make(chan struct{})
	go func() { defer close(end); (&service{pool: p}).maintain(ctx) }()
	for time.Since(released) < 3*time.Second && p.capacityView().Usable != 20 {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-end
	if v := p.capacityView(); v.Usable != 20 || v.Retired != 0 || v.Permits != 20 || v.Replacements != 1 || v.Failed != 0 {
		t.Fatalf("unrepaired gap %+v", v)
	}
	fresh := must(p.acquire(t.Context()))
	defer p.release(fresh)
	if fresh.origin != 0 || fresh == old || !usable(fresh) {
		t.Fatal("unverified replacement")
	}
	t.Logf("rotation gap closed by verified replacement after %.2f ms", float64(time.Since(released).Microseconds())/1000)
}

func TestRejectedReplacement(t *testing.T) {
	for _, variant := range []string{"wrong name", "wrong trust", "classical", "failed health"} {
		t.Run(variant, func(t *testing.T) {
			scenario := variant
			if variant == "failed health" {
				scenario = "healthy"
			}
			f := setup(t, scenario)
			f.write(t)
			p := must(loadService(f.path, slog.New(slog.DiscardHandler))).pool
			t.Cleanup(p.close)
			p.refresh(t.Context())
			p.swap(0, p.live[0][0], nil)
			if variant == "failed health" {
				f.a.healthy.Store(false)
			} else {
				p.c.Origins[0] = p.c.Origins[1]
			}
			ids := slices.Clone(p.live[0])
			prior := p.reserved()
			p.replaceIdle(t.Context())
			if p.failedRepairs != 1 || p.replacements != 0 || !slices.Equal(ids, p.live[0]) || p.reserved() != prior {
				t.Fatal("invalid repair published or leaked")
			}
			if time.Until(p.retryAfter[0]) < refreshInterval-time.Second {
				t.Fatal("no backoff")
			}
			p.replaceIdle(t.Context())
			if p.failedRepairs != 1 {
				t.Fatal("retry before backoff")
			}
		})
	}
}
