package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Independent from HTTP admission. Each TLS start consumes one credit
// from both buckets. A refusal consumes neither. No bucket refunds.
const (
	maxNegotiations       = 32
	maxSourceNegotiations = 16
	maxSourceOpen         = 64
	globalStarts          = 200
	globalStartBurst      = 128
	sourceStarts          = 100
	sourceBurst           = 64
	maxSources            = 4096
	sourceIdle            = 3 * time.Second
	handshakeBudget       = 2 * time.Second
)

type credit struct {
	left float64
	at   time.Time
}

func (b *credit) refill(now time.Time, rate, burst float64) {
	if b.at.IsZero() {
		b.left = burst
		b.at = now
	} else if now.After(b.at) {
		b.left = min(burst, b.left+now.Sub(b.at).Seconds()*rate)
		b.at = now
	}
}

type guardStats struct {
	Admitted, Completed, Failed, TimedOut, Canceled         uint64
	RefusedSource, RefusedGlobal, RefusedTable, RefusedRate uint64
	Live, Negotiating, PeakNegotiating, Tracked             int
}
type hostBudget struct {
	starts        credit
	live, working int
	idleAt        time.Time
}
type negotiationGuard struct {
	mu     sync.Mutex
	stats  guardStats
	hosts  map[netip.Addr]*hostBudget
	starts credit
	sweep  time.Time
}

func (g *negotiationGuard) snapshot() guardStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.stats
	s.Tracked = len(g.hosts)
	return s
}

func hostKey(addr net.Addr) netip.Addr {
	a, ok := addr.(*net.TCPAddr)
	if !ok || a == nil {
		return netip.Addr{}
	}
	ip := a.AddrPort().Addr().Unmap().WithZone("")
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}
	}
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

type pass struct {
	guard            *negotiationGuard
	host             *hostBudget
	until            time.Time
	finished, closed bool
}

func (g *negotiationGuard) admit(key netip.Addr, now time.Time) *pass {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hosts == nil {
		g.hosts = make(map[netip.Addr]*hostBudget)
	}
	// At most one bounded cleanup per second, even under pressure.
	if !now.Before(g.sweep) {
		for k, h := range g.hosts {
			if h.live == 0 && now.Sub(h.idleAt) >= sourceIdle {
				delete(g.hosts, k)
			}
		}
		g.sweep = now.Add(time.Second)
	}
	s := &g.stats
	if s.Negotiating >= maxNegotiations {
		s.RefusedGlobal++
		return nil
	}
	g.starts.refill(now, globalStarts, globalStartBurst)
	if g.starts.left < 1 {
		s.RefusedRate++
		return nil
	}
	h := g.hosts[key]
	if h == nil {
		if len(g.hosts) >= maxSources {
			s.RefusedTable++
			return nil
		}
		h = &hostBudget{}
		g.hosts[key] = h
	}
	if h.live >= maxSourceOpen || h.working >= maxSourceNegotiations {
		s.RefusedSource++
		return nil
	}
	h.starts.refill(now, sourceStarts, sourceBurst)
	if h.starts.left < 1 {
		s.RefusedRate++
		return nil
	}
	g.starts.left--
	h.starts.left--
	h.live++
	h.working++
	s.Admitted++
	s.Live++
	s.Negotiating++
	s.PeakNegotiating = max(s.PeakNegotiating, s.Negotiating)
	return &pass{guard: g, host: h, until: now.Add(handshakeBudget)}
}

// The handshake is complete only after Finished, never on a policy callback.
func (p *pass) done(ok, canceled, expired bool) {
	p.guard.mu.Lock()
	defer p.guard.mu.Unlock()
	if p.finished {
		return
	}
	p.finished = true
	s := &p.guard.stats
	p.host.working--
	s.Negotiating--
	switch {
	case ok:
		s.Completed++
	case canceled:
		s.Canceled++
	case expired:
		s.TimedOut++
	default:
		s.Failed++
	}
}

func (p *pass) release(now time.Time) {
	p.guard.mu.Lock()
	defer p.guard.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	p.guard.stats.Live--
	p.host.live--
	if p.host.live == 0 {
		p.host.idleAt = now
	}
}

// Serve exposes actual *tls.Conn values to net/http after a bounded TLS
// handshake. No connection worker or TLS state is created on refusal.
type guardedListener struct {
	*limitedListener
	guard   *negotiationGuard
	config  *tls.Config
	ctx     context.Context
	cancel  context.CancelFunc
	ready   chan *tls.Conn
	stopped chan struct{}
	stop    sync.Once
	err     error
}

func newGuardedListener(l *limitedListener, cfg *tls.Config, g *negotiationGuard) *guardedListener {
	ctx, cancel := context.WithCancel(context.Background())
	s := &guardedListener{limitedListener: l, guard: g, config: cfg.Clone(), ctx: ctx, cancel: cancel, ready: make(chan *tls.Conn), stopped: make(chan struct{})}
	go s.run()
	return s
}
func (s *guardedListener) run() {
	var workers sync.WaitGroup
	defer func() { s.cancel(); workers.Wait(); close(s.ready); close(s.stopped) }()
	var backoff time.Duration
	for {
		c, e := s.limitedListener.Accept()
		if e != nil {
			if ne, ok := e.(net.Error); ok && ne.Temporary() && s.ctx.Err() == nil {
				backoff = min(time.Second, max(5*time.Millisecond, backoff*2))
				select {
				case <-s.ctx.Done():
				case <-time.After(backoff):
				}
				continue
			}
			s.err = e
			return
		}
		backoff = 0
		raw := c.(*countedConn)
		now := time.Now()
		p := s.guard.admit(hostKey(raw.RemoteAddr()), now)
		if p == nil {
			raw.Close()
			continue
		}
		prior := raw.release
		raw.release = sync.OnceFunc(func() { p.release(time.Now()); prior() })
		workers.Go(func() { s.negotiate(raw, p) })
	}
}
func (s *guardedListener) negotiate(c net.Conn, p *pass) {
	ok := false
	defer func() {
		if !ok {
			p.done(false, s.ctx.Err() != nil, !time.Now().Before(p.until))
			c.Close()
		}
	}()
	if s.ctx.Err() != nil || !time.Now().Before(p.until) || c.SetDeadline(p.until) != nil {
		return
	}
	ctx, cancel := context.WithDeadline(s.ctx, p.until)
	defer cancel()
	tc := tls.Server(c, s.config)
	if tc.HandshakeContext(ctx) != nil || ctx.Err() != nil || !time.Now().Before(p.until) || tc.SetDeadline(time.Time{}) != nil {
		return
	}
	p.done(true, false, false)
	select {
	case s.ready <- tc:
		ok = true
	case <-ctx.Done():
	}
}
func (s *guardedListener) Accept() (net.Conn, error) {
	c, ok := <-s.ready
	if !ok {
		return nil, s.err
	}
	return c, nil
}
func (s *guardedListener) Close() error {
	s.stop.Do(func() { s.cancel(); s.limitedListener.Close(); <-s.stopped })
	return nil
}
