package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// Initial grace for the HTTP/2 owner to send GOAWAY.
// Elapsed time alone does not establish that the peer received it.
const idleDrainGrace = 55 * time.Millisecond
const idleRecheckAt = 250 * time.Millisecond

type idleSocket interface {
	SetReadDeadline(time.Time) error
	queuedBytes() int32 // negative means unknown
}

func (m *frontMeter) connectionState(c net.Conn, state http.ConnState) {
	if state != http.StateActive && state != http.StateIdle {
		return
	}
	tc, ok := c.(*tls.Conn)
	if !ok || tc.ConnectionState().NegotiatedProtocol != "h2" {
		return
	}
	cc, ok := tc.NetConn().(*countedConn)
	if ok && cc.event != nil {
		m.updateH2(cc.event, cc, state)
	}
}

// HTTP/2 reports the first active stream and the last stream going idle.
// During drain this set can only shrink. Any new activity permanently
// disqualifies a connection, even if it quickly returns to idle.
func (m *frontMeter) updateH2(e *frontEvent, c idleSocket, state http.ConnState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.closed || m.draining || state != http.StateIdle {
		delete(m.idleH2, e)
		return
	}
	if m.idleH2 == nil {
		m.idleH2 = make(map[*frontEvent]idleSocket)
	}
	m.idleH2[e] = c
}

func (m *frontMeter) freezeH2() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.draining = true
	return len(m.idleH2) != 0
}

// Schedule one extra pass only for confirmed backlog. Both times are
// relative to the same shutdown callback. No new sockets can join the set.
func (m *frontMeter) scheduleH2Drain() {
	at := time.Now().Add(idleRecheckAt)
	time.AfterFunc(idleDrainGrace, func() {
		if m.retireH2(false) {
			time.AfterFunc(time.Until(at), func() { m.retireH2(true) })
		}
	})
}

// Wake the reader only when the TCP send queue is known to be empty.
// Inspection or deadline errors always fall back to ordinary shutdown.
// TLS, writes, close and permit release stay with their existing owners.
func (m *frontMeter) retireH2(final bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.draining {
		return false
	}
	now := time.Now()
	for e, c := range m.idleH2 {
		if final {
			m.totals.IdleH2Rechecked++
		}
		n := c.queuedBytes()
		if n > 0 && !final {
			m.totals.IdleH2Pending++
			continue
		}
		delete(m.idleH2, e)
		if n == 0 && c.SetReadDeadline(now) == nil {
			m.totals.IdleH2Deadlines++
			if final {
				m.totals.IdleH2Late++
			}
		} else {
			m.totals.IdleH2Deferred++
		}
	}
	return len(m.idleH2) != 0
}
