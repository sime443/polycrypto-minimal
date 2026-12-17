package main

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

type resultSocket struct {
	net.Conn
	n      int
	err    error
	closed bool
}

func (s *resultSocket) Write([]byte) (int, error) { return s.n, s.err }
func (s *resultSocket) Close() error              { s.closed = true; return nil }

func TestTransportWriteResult(t *testing.T) {
	for _, test := range []struct {
		n     int
		err   error
		close bool
	}{
		{3, nil, false},
		{0, io.ErrClosedPipe, false},
		{0, os.ErrDeadlineExceeded, true},
		{2, &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}, true},
	} {
		s := &resultSocket{n: test.n, err: test.err}
		released := 0
		c := &countedConn{Conn: s, release: sync.OnceFunc(func() { released++ })}
		n, err := c.Write([]byte("abc"))
		if n != test.n || err != test.err || s.closed != test.close || released != 0 {
			t.Fatalf("write result %d, %v, closed %v, releases %d", n, err, s.closed, released)
		}
		c.Close()
		c.Close()
		if released != 1 || !s.closed {
			t.Fatal("close accounting")
		}
	}
}

func TestTransportTimeoutOwnership(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	var front frontMeter
	ev := front.accept()
	c := &countedConn{Conn: a, release: sync.OnceFunc(ev.close)}
	defer c.Close()
	if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Write([]byte("x")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(n, err)
	}
	if err := c.SetWriteDeadline(time.Now().Add(time.Second)); err == nil {
		t.Fatal("a timed-out transport accepted a fresh deadline")
	}
	if front.snapshot().Open != 1 || front.snapshot().Closed != 0 {
		t.Fatal("early release")
	}
	c.Close()
	if front.snapshot().Open != 0 || front.snapshot().Closed != 1 || front.snapshot().Early != 1 {
		t.Fatal("lost release")
	}
}
