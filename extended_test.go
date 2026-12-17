//go:build extended

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Linux routes 127/8 locally. Give each test process four separate addresses.
// Once a port is closed it must stay closed, even during parallel shutdown tests.
func recoveryBind(role int) string {
	n := os.Getpid()*4 + role
	return fmt.Sprintf("127.%d.%d.%d:0", n>>16, n>>8&255, n&255)
}

// Observe the actual destination after any fixture redirection. Delay output
// until cleanup so writing the trace cannot pace the recovery clock.
func traceDials(t *testing.T, p *pool, shouldRefuse func(string) bool) time.Time {
	type event struct {
		Address                string
		StartNS, EndNS, WallUS int64
		Expected, Outcome      string
	}
	var mu sync.Mutex
	var events []event
	start := time.Now()
	dial := p.dialer.DialContext
	p.dialer.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		want := "accepted"
		if shouldRefuse(addr) {
			want = "refused"
		}
		now := time.Now()
		c, err := dial(ctx, network, addr)
		end := time.Since(start)
		got := "accepted"
		if refusedDial(err) {
			got = "refused"
		} else if err != nil {
			got = fmt.Sprintf("other %T", err)
		}
		mu.Lock()
		events = append(events, event{addr, now.Sub(start).Nanoseconds(), end.Nanoseconds(), now.UnixMicro(), want, got})
		mu.Unlock()
		return c, err
	}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		t.Logf("OBS-DIALS %s", must(json.Marshal(struct {
			Test    string
			Origins []string
			Events  []event
		}{t.Name(), p.c.Origins, events})))
		for _, e := range events {
			if e.Outcome != e.Expected {
				t.Errorf("unexpected fixture dial to %s at %dns, got %s, expected %s", e.Address, e.StartNS, e.Outcome, e.Expected)
			}
		}
	})
	return start
}

func TestMinuteOfRefusedConnections(t *testing.T) {
	t.Parallel()
	f := setupAt(t, "healthy", recoveryBind(0))
	f.write(t)
	s := must(loadService(f.path, slog.New(slog.DiscardHandler)))
	p := s.pool
	t.Cleanup(p.close)
	var mu sync.Mutex
	var starts [2][]time.Time
	var active, peak [2]int
	var recording atomic.Bool
	start := traceDials(t, p, func(string) bool { return recording.Load() })
	dial := p.dialer.DialContext
	p.dialer.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if recording.Load() {
			k := 0
			if addr == p.c.Origins[1] {
				k = 1
			}
			mu.Lock()
			starts[k] = append(starts[k], time.Now())
			active[k]++
			peak[k] = max(peak[k], active[k])
			mu.Unlock()
			defer func() {
				mu.Lock()
				active[k]--
				mu.Unlock()
			}()
		}
		return dial(ctx, network, addr)
	}
	p.refresh(t.Context())
	if p.capacityView().Usable != 20 {
		t.Fatal("bad starting pool")
	}
	f.a.server.Close()
	f.b.server.Close()
	recording.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	begin := time.Now()
	go func() {
		defer close(done)
		s.maintain(ctx)
	}()
	// Allow one full sweep plus a complete half-open minute. No clients.
	time.Sleep(refreshInterval + time.Minute + 300*time.Millisecond)
	stop := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("maintenance did not stop")
	}
	t.Logf("OBS-WINDOW %d %d", begin.Sub(start).Nanoseconds(), stop.Sub(start).Nanoseconds())
	if p.withdrawn != 3 || p.ready() || p.reserved() != 0 {
		t.Fatal("persistent outage left a usable assignment or a permit")
	}
	mu.Lock()
	defer mu.Unlock()
	for k, times := range starts {
		// Separate the ordinary one-second idle repair before withdrawal.
		var rounds []time.Time
		for _, at := range times {
			if at.Sub(begin) >= refreshInterval-time.Second {
				rounds = append(rounds, at)
			}
		}
		if len(rounds) == 0 || peak[k] != 1 || active[k] != 0 ||
			stop.Sub(rounds[0]) < time.Minute || len(times)-len(rounds) > 1 {
			t.Errorf("origin %d unexpected dial census, starts=%d rounds=%d peak=%d", k, len(times), len(rounds), peak[k])
			continue
		}
		minGap := time.Minute
		count := 0
		for i, at := range rounds {
			if i != 0 {
				minGap = min(minGap, at.Sub(rounds[i-1]))
			}
			if at.Before(rounds[0].Add(time.Minute)) {
				count++
			}
		}
		t.Logf("origin %d, refused rounds in 60s = %d, shortest gap = %v, peak simultaneous dials = %d, pre-withdrawal repairs = %d", k, count, minGap, peak[k], len(times)-len(rounds))
		if count < 20 || count > 30 || minGap < recoveryFloor {
			t.Errorf("origin %d unexpected recovery cadence", k)
		}
	}
}

// A failed health response during accelerated recovery stops the fast path.
// A normal sweep may try again later. Use the fixed lab address for all dials.
func TestHealthFailureStopsRetryClock(t *testing.T) {
	t.Parallel()
	f := setupAt(t, "healthy", recoveryBind(1))
	f.write(t)
	s := must(loadService(f.path, slog.New(slog.DiscardHandler)))
	p := s.pool
	t.Cleanup(p.close)
	// Reserve a disposable loopback port and close it to observe TCP refusal.
	closed := must(net.Listen("tcp4", recoveryBind(3)))
	refused := closed.Addr().String()
	closed.Close()
	var offline atomic.Bool
	traceDials(t, p, func(addr string) bool { return addr == refused })
	dial := p.dialer.DialContext
	p.dialer.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if offline.Load() && addr == p.c.Origins[1] {
			addr = refused
		}
		return dial(ctx, network, addr)
	}
	p.refresh(t.Context())
	if p.capacityView().Usable != 20 {
		t.Fatal("initial verification")
	}
	n := f.b.probes.Load()
	offline.Store(true)
	f.b.healthy.Store(false)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.maintain(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	until := time.Now().Add(refreshInterval + 3*time.Second)
	for {
		p.mu.Lock()
		lost := p.withdrawn == 2
		p.mu.Unlock()
		if lost {
			break
		}
		if time.Now().After(until) {
			t.Fatal("no withdrawal")
		}
		time.Sleep(10 * time.Millisecond)
	}
	offline.Store(false)
	time.Sleep(7 * time.Second)
	v := p.capacityView()
	if f.b.probes.Load() != n+1 || v.Permits != 10 || v.Usable != 10 {
		t.Fatalf("health failure did not stop checks or leaked capacity, health probes %d, %+v", f.b.probes.Load()-n, v)
	}
}

// Startup refusal is different from losing an origin already in use.
// Even after a second refused dial, only the ordinary sweep may try again.
func TestColdRefusalStaysOnSweep(t *testing.T) {
	t.Parallel()
	f := setupAt(t, "healthy", recoveryBind(2))
	f.write(t)
	s := must(loadService(f.path, slog.New(slog.DiscardHandler)))
	p := s.pool
	t.Cleanup(p.close)
	f.b.server.Close()
	var attempts atomic.Int32
	traceDials(t, p, func(addr string) bool { return addr == p.c.Origins[1] })
	dial := p.dialer.DialContext
	p.dialer.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == p.c.Origins[1] {
			attempts.Add(1)
		}
		return dial(ctx, network, addr)
	}
	p.refresh(t.Context())
	if p.withdrawn != 2 || attempts.Load() != 1 {
		t.Fatal("expected one initial failure")
	}
	previous := s.id.current.Load()
	cert, key := f.front.issue(s.cfg.ServerName)
	writeFile(t, s.cfg.CertFile, cert)
	writeFile(t, s.cfg.KeyFile, key)
	ctx, cancel := context.WithTimeout(t.Context(), refreshInterval+5*time.Second)
	defer cancel()
	s.maintain(ctx)
	if attempts.Load() != 2 || p.withdrawn != 2 || p.reserved() != 10 {
		t.Fatalf("unexpected dial or capacity for cold origin: %d attempts", attempts.Load())
	}
	if s.id.current.Load() == previous {
		t.Fatal("ingress rotation did not advance")
	}
}
