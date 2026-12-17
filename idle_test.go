package main

import (
	"net"
	"net/http"
	"testing"
	"time"
)

type deadlineProbe struct {
	net.Conn
	hits         int
	backlog      int32
	failDeadline bool
	checks       int
}

func (c *deadlineProbe) queuedBytes() int32 { c.checks++; return c.backlog }

func (c *deadlineProbe) SetReadDeadline(at time.Time) error {
	if c.failDeadline || at.IsZero() || at.After(time.Now()) {
		return net.ErrClosed
	}
	c.hits++
	return nil
}

func TestH2IdleAtShutdown(t *testing.T) {
	m := new(frontMeter)
	var events [6]*frontEvent
	var probes [6]deadlineProbe
	for i := range events {
		events[i] = m.accept()
	}
	state := func(i int, st http.ConnState) { m.updateH2(events[i], &probes[i], st) }
	for i := range 5 {
		state(i, http.StateIdle)
	}
	state(1, http.StateActive)
	events[2].close()
	m.retireH2(false)
	if !m.freezeH2() {
		t.Fatal("missing idle connections")
	}
	state(1, http.StateIdle) // active through the snapshot
	state(3, http.StateActive)
	state(3, http.StateIdle) // became active after snapshot
	events[4].close()
	state(4, http.StateIdle)
	state(5, http.StateIdle) // first seen after snapshot
	m.retireH2(false)
	m.retireH2(false)
	for i := range probes {
		want := 0
		if i == 0 {
			want = 1
		}
		if probes[i].hits != want {
			t.Errorf("socket %d got %d deadlines, want %d", i, probes[i].hits, want)
		}
		events[i].close()
	}
	if got := m.snapshot(); got.IdleH2Deadlines != 1 || got.Open != 0 || got.Accepted != got.Closed || len(m.idleH2) != 0 {
		t.Fatal(got)
	}
}

func TestH2EmptyAtShutdown(t *testing.T) {
	m := new(frontMeter)
	e := m.accept()
	p := new(deadlineProbe)
	m.updateH2(e, p, http.StateIdle)
	m.updateH2(e, p, http.StateActive)
	if m.freezeH2() {
		t.Fatal("armed on active connection")
	}
	m.updateH2(e, p, http.StateIdle)
	m.retireH2(false)
	e.close()
	if p.hits != 0 {
		t.Fatal("late idle was targeted")
	}
}

func TestH2IdleWithPendingData(t *testing.T) {
	m := new(frontMeter)
	e := m.accept()
	p := &deadlineProbe{backlog: 1}
	m.updateH2(e, p, http.StateIdle)
	if !m.freezeH2() {
		t.Fatal("missing idle socket")
	}
	if !m.retireH2(false) || m.retireH2(true) {
		t.Fatal("wrong number of passes")
	}
	e.close()
	if got := m.snapshot(); got.IdleH2Deferred != 1 || got.IdleH2Deadlines != 0 || p.hits != 0 {
		t.Fatal(got)
	}
	if (&countedConn{}).queuedBytes() >= 0 {
		t.Fatal("unknown socket eligible")
	}
}

func TestRecheckOnlyContinuouslyIdlePendingSockets(t *testing.T) {
	m := new(frontMeter)
	var e [8]*frontEvent
	var p [8]deadlineProbe
	for i := range p {
		e[i] = m.accept()
		p[i].backlog = 100
		m.updateH2(e[i], &p[i], http.StateIdle)
	}
	p[0].backlog = 0
	p[1].backlog = -1
	p[2].backlog = 0
	p[2].failDeadline = true
	if !m.freezeH2() || !m.retireH2(false) {
		t.Fatal("missing recheck")
	}
	for i := range p {
		p[i].backlog = 0
	}
	p[2].failDeadline = false
	m.updateH2(e[3], &p[3], http.StateActive)
	m.updateH2(e[3], &p[3], http.StateIdle)
	e[4].close()
	p[5].backlog = -1
	p[6].backlog = 1
	if m.retireH2(true) || m.retireH2(true) {
		t.Fatal("more than one recheck")
	}
	for i := range p {
		want := 0
		if i == 0 || i == 7 {
			want = 1
		}
		checks := 1
		if i >= 5 {
			checks = 2
		}
		if p[i].hits != want || p[i].checks != checks {
			t.Errorf("socket %d got %+v", i, p[i])
		}
		e[i].close()
	}
	g := m.snapshot()
	if g.IdleH2Pending != 5 || g.IdleH2Rechecked != 3 || g.IdleH2Late != 1 || g.IdleH2Deadlines != 2 || g.IdleH2Deferred != 4 || g.Open != 0 {
		t.Fatal(g)
	}
}
