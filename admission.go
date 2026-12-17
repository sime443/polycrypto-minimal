package main

import (
	"context"
	"crypto/sha256"
	"math"
	"net/http"
	"slices"
	"sync"
	"time"
)

// A pending request owns no backend and no upload buffer. The original
// token bucket and the global in-flight limit are charged together on grant.
const admissionBudget = 150 * time.Millisecond

type peerContextKey struct{}
type admissionClass uint8

const (
	verified admissionClass = iota
	established
	newcomer
	classCount
)

func (c admissionClass) String() string {
	return [...]string{"verified", "established", "new"}[c]
}

type admissionPeer struct {
	active, waiting int
	last            uint64
	seen            bool
}

type admissionTicket struct {
	peer   *admissionPeer
	class  admissionClass
	ctx    context.Context
	start  time.Time
	ready  chan struct{}
	status int
	reason string
	wait   time.Duration
}

type admissionGate struct {
	backend           *pool
	mu                sync.Mutex
	budget            limiter
	capacity, perPeer int
	active            int
	serial            uint64
	queues            [classCount][]*admissionTicket
	keys              map[[32]byte]*admissionPeer
	keyCap            int
	trustClients      bool
	wake              *time.Timer
	nextWindow        time.Time
}

func newAdmissionGate(c config) *admissionGate {
	return &admissionGate{
		capacity: min(c.MaxInFlight, 2*maxPerOrigin), perPeer: max(1, min(c.MaxInFlight, 16)*3/4),
		keyCap: max(64, 2*c.MaxConnections), trustClients: c.ClientCAFile != "",
		keys:   make(map[[32]byte]*admissionPeer),
		budget: limiter{rate: float64(c.RequestsPerSecond), burst: float64(c.Burst), tokens: float64(c.Burst), at: time.Now()},
	}
}

// ConnContext supplies an independent anonymous peer even for clients sharing
// a NAT. Verified public keys share one account across concurrent connections.
// Never use headers, source address, or a test cohort as identity evidence.
func (a *admissionGate) identify(r *http.Request, now time.Time) (*admissionPeer, admissionClass) {
	if a.trustClients && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		chain := r.TLS.VerifiedChains[0]
		if len(chain) == 0 {
			return nil, verified
		}
		for _, cert := range chain {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				return nil, verified
			}
		}
		key := sha256.Sum256(chain[0].RawSubjectPublicKeyInfo)
		if peer := a.keys[key]; peer != nil {
			return peer, verified
		}
		if len(a.keys) >= a.keyCap {
			var victim [32]byte
			var oldest *admissionPeer
			for id, p := range a.keys {
				if p.waiting == 0 && p.active == 0 && (oldest == nil || p.last < oldest.last) {
					oldest, victim = p, id
				}
			}
			if oldest == nil {
				return nil, verified
			}
			delete(a.keys, victim)
		}
		p := &admissionPeer{}
		a.keys[key] = p
		return p, verified
	}
	p, _ := r.Context().Value(peerContextKey{}).(*admissionPeer)
	if p == nil {
		return nil, newcomer
	}
	if p.seen {
		return p, established
	}
	p.seen = true
	return p, newcomer
}

func (a *admissionGate) waiting() int {
	return len(a.queues[verified]) + len(a.queues[established]) + len(a.queues[newcomer])
}

// A temporary loss of service never changes the queue or its four reserved places.
func (a *admissionGate) waitLimit() int { return min(a.capacity, 16) }

// Called with mu held, after the peer, class and shared limits pass.
// The final quarter of the newcomer queue is available only to arrivals
// that start a later interval. Refusal affects only the arriving ticket.
// Existing waiters leave on a grant, cancellation or their own deadline.
func (a *admissionGate) placeNewcomer(t *admissionTicket) bool {
	n := len(a.queues[newcomer])
	if n == 0 || !t.start.Before(a.nextWindow) {
		a.nextWindow = t.start.Add(admissionBudget / time.Duration(a.waitLimit()))
		return true
	}
	return n < a.waitLimit()-a.waitLimit()/4
}

// All state transitions, including cancellation racing a grant, occur under
// mu. A closed ready channel publishes one immutable outcome to the handler.
func (a *admissionGate) enter(r *http.Request) *admissionTicket {
	a.mu.Lock()
	now := time.Now()
	a.dispatch(now)
	p, kind := a.identify(r, now)
	t := &admissionTicket{peer: p, class: kind, ctx: r.Context(), start: now}

	switch {
	case p == nil:
		t.status, t.reason = 503, "identity_unavailable"
	case t.ctx.Err() != nil:
		t.status, t.reason = 503, "context_ended"
	case p.waiting >= 2:
		t.status, t.reason = 429, "peer_queue_limit"
	case a.waiting() >= 2*a.waitLimit() || len(a.queues[kind]) >= a.waitLimit() ||
		(kind != verified && len(a.queues[established])+len(a.queues[newcomer]) >= max(1, 3*a.waitLimit()/2)):
		t.status, t.reason = 429, "admission_queue_limit"
	case kind == newcomer && !a.placeNewcomer(t):
		t.status, t.reason = 429, "newcomer_reserve"
	default:
		t.ready = make(chan struct{})
		a.queues[kind] = append(a.queues[kind], t)
		p.waiting++
		a.dispatch(time.Now())
	}
	a.mu.Unlock()
	if t.ready == nil {
		return t
	}
	select {
	case <-t.ready:
	case <-t.ctx.Done():
		a.pump()
		<-t.ready
	}
	if t.status == 0 && t.ctx.Err() != nil {
		a.leave(t)
		t.status, t.reason = 503, "context_ended"
	}
	return t
}

func (a *admissionGate) leave(t *admissionTicket) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t.peer.active--
	a.active--
	a.dispatch(time.Now())
}

func (a *admissionGate) pump() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dispatch(time.Now())
}

func (a *admissionGate) finish(kind admissionClass, index int, now time.Time, status int, reason string) {
	t := a.queues[kind][index]
	a.queues[kind] = slices.Delete(a.queues[kind], index, index+1)
	t.peer.waiting--
	t.status, t.reason, t.wait = status, reason, now.Sub(t.start)
	if status == 0 {
		a.active++
		t.peer.active++
		a.serial++
		t.peer.last = a.serial
	}
	close(t.ready)
}

// The class queues bound storage and preserve the first-visit reserve.
// Among peers below their limit, grant the oldest waiting ticket.
// No score, client-supplied signal or per-class grant schedule.
func (a *admissionGate) choose() *admissionTicket {
	var oldest *admissionTicket
	for _, q := range a.queues {
		for _, t := range q {
			if t.peer.active >= a.perPeer {
				continue
			}
			if oldest == nil || t.start.Before(oldest.start) {
				oldest = t
			}
			break
		}
	}
	return oldest
}

// One timer per gateway, regardless of how many clients are waiting.
func (a *admissionGate) dispatch(now time.Time) {
	if a.waiting() == 0 {
		return
	}
	// Gate then pool is the sole lock order. No I/O occurs while deciding.
	// The fixed ceiling and all waiting budgets remain independent.
	limit := a.capacity
	if p := a.backend; p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		limit = p.limitLocked(limit)
	}
	for k := range a.queues {
		for i := len(a.queues[k]) - 1; i >= 0; i-- {
			t := a.queues[k][i]
			switch {
			case t.ctx.Err() != nil:
				a.finish(admissionClass(k), i, now, 503, "context_ended")
			case now.Sub(t.start) >= admissionBudget:
				if t.peer.active >= a.perPeer {
					a.finish(admissionClass(k), i, now, 429, "peer_active_limit")
				} else if a.active >= limit {
					a.finish(admissionClass(k), i, now, 503, "in_flight_limit")
				} else {
					a.finish(admissionClass(k), i, now, 429, "rate_wait_expired")
				}
			}
		}
	}
	next := now.Add(admissionBudget)
	for a.active < limit && a.waiting() != 0 {
		choice := a.choose()
		if choice == nil {
			break
		}
		if !a.budget.allow(now) {
			d := time.Duration(math.Ceil((1 - a.budget.tokens) * float64(time.Second) / a.budget.rate))
			next = now.Add(d)
			break
		}
		a.finish(choice.class, slices.Index(a.queues[choice.class], choice), now, 0, "")
	}
	if a.waiting() == 0 {
		if a.wake != nil {
			a.wake.Stop()
		}
		return
	}
	for _, q := range a.queues {
		if len(q) > 0 {
			if deadline := q[0].start.Add(admissionBudget); deadline.Before(next) {
				next = deadline
			}
		}
	}
	if a.wake == nil {
		a.wake = time.AfterFunc(time.Until(next), a.pump)
	} else {
		a.wake.Reset(time.Until(next))
	}
}
