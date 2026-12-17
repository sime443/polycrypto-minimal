//go:build labtiming

package main

import (
	"context"
	"slices"
	"testing"
	"time"
)

// Diagnostic only. A faster implementation should not have to reproduce
// the serial loop's delay. This never changes the gateway's timers.
func TestSlowRecoveryObservation(t *testing.T) {
	h := holdLastHealth(t, false)
	s := h.service
	p := s.pool
	old := slices.Clone(p.live[0])
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.maintain(ctx)
	}()
	defer func() {
		cancel()
		h.release()
		<-done
	}()
	select {
	case <-h.waiting:
	case <-time.After(refreshInterval + probeBudget + time.Second):
		t.Fatal("scheduled sweep did not start")
	}

	// Wait for the independent, healthy half of the same sweep to finish.
	var victim *slot
	for until := time.Now().Add(time.Second); time.Now().Before(until); {
		p.mu.Lock()
		if len(p.live[0]) == maxPerOrigin && !slices.ContainsFunc(p.live[0], func(s *slot) bool {
			return slices.Contains(old, s)
		}) {
			victim = p.live[0][0]
		}
		p.mu.Unlock()
		if victim != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if victim == nil {
		t.Fatal("healthy sweep did not complete independently")
	}
	p.swap(0, victim, nil)
	start := time.Now()
	// Keep the tenth reply out of reach for longer than one upkeep tick.
	time.Sleep(1400 * time.Millisecond)
	during := p.capacityView()
	if during.Usable != 10 || during.Replacements != 1 || during.Permits > 20 {
		t.Fatalf("unexpected capacity while verifier waits %+v", during)
	}
	h.release()
	for time.Since(start) < probeBudget && p.capacityView().Usable != 20 {
		time.Sleep(time.Millisecond)
	}
	after := p.capacityView()
	if after.Usable != 20 || after.Permits != 20 || after.Replacements != 1 {
		t.Fatalf("healthy repair or recovery failed %+v", after)
	}
	t.Logf("healthy slots after 1.4s hold = %d, repairs = %d, both full at %.3f ms",
		during.Usable, during.Replacements, float64(time.Since(start).Microseconds())/1000)
}
