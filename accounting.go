package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"polycrypto-gateway/originwork"
	"strings"
	"sync"
	"time"
)

// Meter the lifetime of the actual accepted socket.
type frontKey struct{}
type frontStats struct {
	IdleH2Pending, IdleH2Rechecked, IdleH2Late          uint64
	IdleH2Deadlines, IdleH2Deferred                     uint64
	Accepted, Closed, HTTP, Early, TLSChecks, TLSErrors uint64
	Open, BeforeHTTP, PeakOpen, PeakBeforeHTTP          int
}
type frontMeter struct {
	idleH2   map[*frontEvent]idleSocket
	draining bool
	guard    negotiationGuard
	mu       sync.Mutex
	totals   frontStats
	drained  chan struct{} // allocated only if shutdown finds a close still in flight
}
type frontEvent struct {
	meter           *frontMeter
	reached, closed bool
}

func (m *frontMeter) accept() *frontEvent {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := &m.totals
	s.Accepted++
	s.Open++
	s.BeforeHTTP++
	s.PeakOpen = max(s.PeakOpen, s.Open)
	s.PeakBeforeHTTP = max(s.PeakBeforeHTTP, s.BeforeHTTP)
	return &frontEvent{meter: m}
}
func (m *frontMeter) snapshot() frontStats { m.mu.Lock(); defer m.mu.Unlock(); return m.totals }
func (m *frontMeter) checked(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.totals.TLSChecks++
	if err != nil {
		m.totals.TLSErrors++
	}
}
func (e *frontEvent) http() {
	if e == nil {
		return
	}
	m := e.meter
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.closed || e.reached {
		return
	}
	e.reached = true
	m.totals.BeforeHTTP--
	m.totals.HTTP++
}
func (e *frontEvent) close() {
	if e == nil {
		return
	}
	m := e.meter
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.closed {
		return
	}
	e.closed = true
	delete(m.idleH2, e)
	m.totals.Closed++
	m.totals.Open--
	if !e.reached {
		m.totals.Early++
		m.totals.BeforeHTTP--
	}
	if m.drained != nil && m.totals.Open == 0 {
		close(m.drained)
		m.drained = nil
	}
}

// Call only after the listener has stopped accepting. A concurrent TLS close
// can still be releasing the guard and the underlying counted connection.
func (m *frontMeter) waitClosed(ctx context.Context) error {
	m.mu.Lock()
	if m.totals.Open == 0 {
		m.mu.Unlock()
		return nil
	}
	if m.drained == nil {
		m.drained = make(chan struct{})
	}
	done := m.drained
	m.mu.Unlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func withFront(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if v, ok := c.(*countedConn); ok && v.event != nil {
		ctx = context.WithValue(ctx, frontKey{}, v.event)
	}
	return context.WithValue(ctx, peerContextKey{}, &admissionPeer{})
}

type capacityStats struct {
	Listed, Usable, Available, Leased, Waiting, Permits, Target int
	Retired                                                     int // leased sockets no longer listed, including withdrawn origins
	Replacements, Failed                                        uint64
}

// p.mu guards this view. Leased includes connections retired during service.
// A probe or a draining socket may still hold a permit.
func (p *pool) capacityLocked() capacityStats {
	v := capacityStats{Leased: p.leases, Waiting: len(p.waitList), Permits: p.reserved(), Target: 2 * maxPerOrigin, Replacements: p.replacements, Failed: p.failedRepairs}
	v.Retired = v.Leased
	for _, row := range p.live {
		for _, s := range row {
			v.Listed++
			// A listed but unusable socket is still owned until release.
			if s.busy {
				v.Retired--
			}
			if usable(s) {
				v.Usable++
				if !s.busy {
					v.Available++
				}
			}
		}
	}
	return v
}
func (p *pool) capacityView() capacityStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.capacityLocked()
}

// Try one ordinary idle repair. Withdrawn origins can return only through
// a full reconcile. Each origin has exactly one maintenance owner.
func (p *pool) repairIdle(ctx context.Context, i int) {
	p.mu.Lock()
	var victim *slot
	listed := len(p.live[i])
	if p.stopped || ctx.Err() != nil || p.withdrawn&(1<<i) != 0 ||
		listed == 0 || time.Now().Before(p.retryAfter[i]) {
		p.mu.Unlock()
		return
	}
	for _, s := range p.live[i] {
		if !s.busy && !usable(s) {
			victim = s
			break
		}
	}
	if victim == nil && (listed == maxPerOrigin || len(p.permits[i]) >= maxPerOrigin) {
		p.mu.Unlock()
		return
	}
	p.retryAfter[i] = time.Now().Add(time.Second)
	p.mu.Unlock()
	if victim != nil {
		p.swap(i, victim, nil)
	}
	sub, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	s, err := p.open(sub, i)
	if err != nil {
		p.mu.Lock()
		p.failedRepairs++
		p.retryAfter[i] = time.Now().Add(refreshInterval)
		p.mu.Unlock()
		p.failure(ctx, i, err, false)
		return
	}
	if sub.Err() != nil {
		s.dispose()
		return
	}
	p.swap(i, nil, s)
	p.admit.pump()
	p.mu.Lock()
	p.replacements++
	p.mu.Unlock()
}

// Interrupted forwards stay unconfirmed until a private, validated health
// exchange returns the exact same ID as finished. This is observation only.
const maxPending = 64
const pendingAge = time.Minute

type outstanding struct {
	id     string
	at     time.Time
	active bool
}
type workStats struct {
	Interrupted, Confirmed, Unknown, ActiveReports uint64
	Pending, LastReportedActive                    int
}
type workLedger struct {
	mu      sync.Mutex
	entries []outstanding
	totals  workStats
}

func (m *workLedger) prune(now time.Time) {
	out := m.entries[:0]
	for _, e := range m.entries {
		if now.Sub(e.at) >= pendingAge {
			m.totals.Unknown++
		} else {
			out = append(out, e)
		}
	}
	clear(m.entries[len(out):])
	m.entries = out
}
func (m *workLedger) add(id string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(now)
	m.totals.Interrupted++
	if len(m.entries) >= maxPending {
		m.totals.Unknown++
		return
	}
	m.entries = append(m.entries, outstanding{id: id, at: now})
}
func (m *workLedger) snapshot(now time.Time) workStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(now)
	s := m.totals
	s.Pending = len(m.entries)
	for _, x := range m.entries {
		if x.active {
			s.LastReportedActive++
		}
	}
	return s
}
func (m *workLedger) question(now time.Time) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(now)
	ids := make([]string, 0, originwork.Batch)
	for _, e := range m.entries[:min(len(m.entries), originwork.Batch)] {
		ids = append(ids, e.id)
	}
	// Rotate unanswered IDs so an unsupported origin cannot pin one batch.
	if len(m.entries) > originwork.Batch {
		var head [originwork.Batch]outstanding
		copy(head[:], m.entries)
		copy(m.entries, m.entries[originwork.Batch:])
		copy(m.entries[len(m.entries)-originwork.Batch:], head[:])
	}
	return strings.Join(ids, ",")
}
func (m *workLedger) answer(q string, h http.Header, now time.Time) {
	vals := h.Values(originwork.Reply)
	if q == "" || len(vals) != 1 || len(vals[0]) > originwork.Batch*34-1 {
		return
	}
	ids, states := strings.Split(q, ","), strings.Split(vals[0], ",")
	if len(ids) != len(states) || len(ids) > originwork.Batch {
		return
	}
	for i, s := range states {
		if len(s) != 33 || s[:32] != ids[i] || !strings.ContainsRune("ad?", rune(s[32])) {
			return
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(now)
	out := m.entries[:0]
	for _, e := range m.entries {
		done := false
		for i, id := range ids {
			if e.id != id {
				continue
			}
			switch states[i][32] {
			case 'd':
				m.totals.Confirmed++
				done = true
			case 'a':
				e.active = true
				m.totals.ActiveReports++
			case '?':
				e.active = false
			}
			break
		}
		if !done {
			out = append(out, e)
		}
	}
	clear(m.entries[len(out):])
	m.entries = out
}
func (p *pool) observeResources() {
	now := time.Now()
	p.log.Info("resource sample", "front", p.front.snapshot(), "guard", p.front.guard.snapshot(), "backend", p.capacityView(), "origin_a", p.work[0].snapshot(now), "origin_b", p.work[1].snapshot(now))
}
