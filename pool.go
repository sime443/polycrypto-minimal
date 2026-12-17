package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"
)

// All admission and replacement decisions share one short critical section.
// Dials, health checks, responses and closes always happen outside it.
type pool struct {
	withdrawn                   uint8
	admit                       *admissionGate
	waitList                    []uint64
	joined                      uint64
	front                       frontMeter
	work                        [2]workLedger
	leases                      int
	replacements, failedRepairs uint64
	retryAfter                  [2]time.Time
	c                           config
	log                         *slog.Logger
	dialer                      *http.Transport
	mu                          sync.Mutex
	live                        [2][]*slot
	next                        int
	changed                     chan struct{}
	stopped                     bool
	permits                     [2]chan struct{}
}

func newPool(c config, roots *x509.CertPool, log *slog.Logger) *pool {
	return &pool{
		c: c, log: log, dialer: upstreamTransport(c.OriginName, roots),
		changed: make(chan struct{}),
		permits: [2]chan struct{}{make(chan struct{}, maxPerOrigin), make(chan struct{}, maxPerOrigin)},
	}
}

func (p *pool) signalLocked() {
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *pool) install(ctx context.Context, index int, fresh []*slot) bool {
	p.mu.Lock()
	old := p.live[index]
	// Recheck the whole set at the commit point. Earlier connections can
	// expire or close while the remaining health responses are in flight.
	commit := !p.stopped && ctx.Err() == nil && (len(fresh) == 0 ||
		(len(fresh) == maxPerOrigin && !slices.ContainsFunc(fresh, func(s *slot) bool { return !usable(s) })))
	if !commit {
		old = fresh
	} else {
		p.live[index] = fresh
		if len(fresh) > 0 {
			p.withdrawn &^= 1 << index
		} else {
			p.withdrawn |= 1 << index
		}
		p.signalLocked()
	}
	// Busy sockets have a single owner. It will close them on release.
	var retired []*slot
	for _, s := range old {
		if !s.busy {
			retired = append(retired, s)
		}
	}
	p.mu.Unlock()
	for _, s := range retired {
		s.dispose()
	}
	return commit
}

func (p *pool) reserved() int { return len(p.permits[0]) + len(p.permits[1]) }

// Only confirmed losses constrain the fixed ceiling. A retired
// lease still occupies a global slot until its handler exits.
func (p *pool) limitLocked(global int) int {
	if p.withdrawn == 0 {
		return global
	}
	v := p.capacityLocked()
	return min(global, v.Usable+v.Retired)
}

// Initial verification finishes before per-origin maintenance begins.
// Probes run outside the pool lock.
func (p *pool) refresh(ctx context.Context) {
	var wg sync.WaitGroup
	for i := range p.live {
		wg.Go(func() { p.reconcile(ctx, i) })
	}
	wg.Wait()
}

// The return value permits an earlier check only for a refused dial.
// A failure partway through a rebuild must wait for the next regular sweep.
func (p *pool) reconcile(parent context.Context, index int) bool {
	ctx, cancel := context.WithTimeout(parent, probeBudget)
	defer cancel()
	p.mu.Lock()
	if p.stopped || ctx.Err() != nil {
		p.mu.Unlock()
		return false
	}
	old := slices.Clone(p.live[index])
	p.mu.Unlock()
	if len(old) == 0 {
		var start []*slot
		for range maxPerOrigin {
			s, err := p.open(ctx, index)
			if err != nil {
				for _, v := range start {
					v.dispose()
				}
				p.failure(parent, index, err, true)
				return len(start) == 0 && refusedDial(err)
			}
			start = append(start, s)
		}
		if p.install(ctx, index, start) {
			p.admit.pump()
		}
		return false
	}

	// Rotate one slot at a time. At the hard ceiling an idle old slot
	// must retire first. The remaining verified connections stay available.
	for len(old) > 0 {
		p.mu.Lock()
		j := slices.IndexFunc(old, func(x *slot) bool { return !x.busy })
		if j < 0 {
			j = 0
		}
		prev := old[j]
		old = slices.Delete(old, j, j+1)
		full := len(p.permits[index]) == maxPerOrigin
		p.mu.Unlock()
		if full {
			p.swap(index, prev, nil)
		}
		s, err := p.open(ctx, index)
		if err != nil {
			p.failure(parent, index, err, true)
			return refusedDial(err)
		}
		if full {
			prev = nil
		}
		p.swap(index, prev, s)
		if full {
			p.admit.pump()
		}
	}
	return false
}

func (p *pool) failure(ctx context.Context, index int, err error, mandatory bool) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errDraining) {
		p.log.Warn("replacement deferred", "address", p.c.Origins[index])
		return
	}
	reason := "handshake_or_health"
	var cert *tls.CertificateVerificationError
	var network *net.OpError
	switch {
	case errors.As(err, &cert):
		reason = "certificate"
	case errors.Is(err, context.DeadlineExceeded):
		reason = "timeout"
	case errors.As(err, &network):
		reason = "network"
	}
	if mandatory {
		p.mu.Lock()
		already := p.withdrawn&(1<<index) != 0
		p.mu.Unlock()
		if already {
			p.log.Info("origin still unavailable", "address", p.c.Origins[index], "reason", reason)
			return
		}
		p.install(ctx, index, nil)
		p.log.Warn("origin withdrawn", "address", p.c.Origins[index], "reason", reason)
	} else {
		p.log.Warn("expansion incomplete", "address", p.c.Origins[index], "reason", reason)
	}
}

// Cuts over under the lock, then closes idle sockets outside it. A leased
// connection that is removed from live will be closed by its current owner.
func (p *pool) swap(index int, prev, fresh *slot) {
	p.mu.Lock()
	var retired *slot
	if prev != nil {
		if j := slices.Index(p.live[index], prev); j >= 0 {
			p.live[index] = slices.Delete(p.live[index], j, j+1)
			if !prev.busy {
				retired = prev
			}
		}
	}
	discard := p.stopped
	if fresh != nil && !discard {
		p.live[index] = append(p.live[index], fresh)
	}
	p.signalLocked()
	p.mu.Unlock()
	if retired != nil {
		retired.dispose()
	}
	if discard && fresh != nil {
		fresh.dispose()
	}
}

func usable(s *slot) bool {
	return time.Now().Before(s.expires) && s.conn.Err() == nil
}

func (p *pool) ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, row := range p.live {
		for _, s := range row {
			if usable(s) {
				return true
			}
		}
	}
	return false
}

var errDraining = errors.New("old connection still draining")
var errUnavailable = errors.New("no usable origin")
var errQueueFull = errors.New("origin queue timeout")

func (p *pool) release(s *slot) {
	p.mu.Lock()
	s.busy = false
	p.leases--
	// A refresh may have retired this connection while the request was running.
	retired := !slices.Contains(p.live[s.origin], s)
	p.signalLocked()
	p.mu.Unlock()
	if retired {
		s.dispose()
	}
}

func (p *pool) close() {
	p.mu.Lock()
	var retired []*slot
	p.stopped = true
	for i, row := range p.live {
		for _, s := range row {
			if !s.busy {
				retired = append(retired, s)
			}
		}
		p.live[i] = nil
	}
	p.signalLocked()
	p.mu.Unlock()
	for _, s := range retired {
		s.dispose()
	}
}
