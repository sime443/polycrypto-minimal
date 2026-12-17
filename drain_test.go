package main

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// All timer checks use virtual time. No sleeps are needed on either path.
func TestFrontDrainAlreadyClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m frontMeter
		e := m.accept()
		e.close()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		start := time.Now()
		if m.waitClosed(ctx) != nil || m.drained != nil || time.Since(start) != 0 {
			t.Fatal("already drained connections must not wait")
		}
	})
}

func TestFrontDrainLastCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m frontMeter
		first, last := m.accept(), m.accept()
		first.http()
		done := make(chan error, 2)
		for range 2 {
			go func() { done <- m.waitClosed(t.Context()) }()
		}
		synctest.Wait()
		first.close()
		first.close()
		synctest.Wait()
		if v := m.snapshot(); len(done) != 0 || v.Open != 1 || v.Closed != 1 {
			t.Fatal("premature completion", v)
		}
		last.close()
		synctest.Wait()
		if len(done) != 2 || <-done != nil || <-done != nil {
			t.Fatal("lost completion")
		}
		if v := m.snapshot(); v.Open != 0 || v.Closed != 2 || v.Early != 1 || v.BeforeHTTP != 0 || m.drained != nil {
			t.Fatal("incorrect lifetime counts", v)
		}
	})
}

func TestFrontDrainDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m frontMeter
		last := m.accept()
		const budget = 37 * time.Millisecond
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		if m.waitClosed(ctx) != context.DeadlineExceeded || time.Since(start) != budget {
			t.Fatal("drain ignored its caller's budget")
		}
		if v := m.snapshot(); v.Open != 1 || v.Closed != 0 {
			t.Fatal("timeout concealed a connection", v)
		}
		last.close()
		if err := m.waitClosed(t.Context()); err != nil || m.snapshot().Closed != 1 {
			t.Fatal("lost late close")
		}
	})
}

type heldClose struct {
	net.Conn
	entered, release chan struct{}
}

func (c heldClose) Close() error {
	err := c.Conn.Close()
	close(c.entered)
	<-c.release
	return err
}
func TestFrontDrainActualRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m frontMeter
		owner := m.guard.admit(netip.MustParseAddr("127.0.0.1"), time.Now())
		if owner == nil {
			t.Fatal("fixture admission")
		}
		owner.done(true, false, false)
		left, right := net.Pipe()
		defer right.Close()
		e := m.accept()
		e.http()
		raw := heldClose{left, make(chan struct{}), make(chan struct{})}
		c := &countedConn{event: e, Conn: raw, release: sync.OnceFunc(func() { owner.release(time.Now()); e.close() })}
		go c.Close()
		<-raw.entered
		done := make(chan error, 1)
		go func() { done <- m.waitClosed(t.Context()) }()
		synctest.Wait()
		if len(done) != 0 || m.snapshot().Open != 1 || m.guard.snapshot().Live != 1 {
			t.Fatal("claimed the callback had run")
		}
		close(raw.release)
		synctest.Wait()
		if len(done) != 1 || <-done != nil || m.snapshot().Open != 0 || m.guard.snapshot().Live != 0 {
			t.Fatal("incomplete release")
		}
	})
}
