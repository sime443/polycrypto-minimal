package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

type outputClock struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	delay     time.Duration
	failAt    int
	short     bool
	writeErr  error
	flushes   int
}

func (c *outputClock) SetWriteDeadline(d time.Time) error {
	c.deadlines = append(c.deadlines, d)
	if len(c.deadlines) == c.failAt {
		return http.ErrNotSupported
	}
	return nil
}
func (c *outputClock) Write(b []byte) (int, error) {
	time.Sleep(c.delay)
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.short {
		return len(b) - 1, nil
	}
	return c.ResponseRecorder.Write(b)
}
func (c *outputClock) FlushError() error {
	time.Sleep(c.delay)
	c.flushes++
	return c.writeErr
}
func outputFixture() (*outputClock, *progressWriter) {
	c := &outputClock{ResponseRecorder: httptest.NewRecorder()}
	return c, &progressWriter{ResponseWriter: c, end: time.Now().Add(22 * time.Second)}
}

func TestOperationSilentOrigin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, w := outputFixture()
		if _, err := w.Write(nil); err != nil || len(c.deadlines) != 0 {
			t.Fatal("empty write")
		}
		start := time.Now()
		if n, err := w.Write([]byte("a")); n != 1 || err != nil {
			t.Fatal("first write", n, err)
		}
		if len(c.deadlines) != 2 || !c.deadlines[0].Equal(start.Add(5*time.Second)) || !c.deadlines[1].Equal(w.end) {
			t.Fatal("restore after output")
		}
		time.Sleep(12 * time.Second)
		if n, err := w.Write([]byte("b")); n != 1 || err != nil {
			t.Fatal("resumed write", n, err)
		}
		if err := http.NewResponseController(w).Flush(); err != nil || c.flushes != 1 || len(c.deadlines) != 6 || !c.deadlines[5].Equal(w.end) {
			t.Fatal("flush policy", err)
		}
		time.Sleep(9 * time.Second)
		if _, err := w.Write([]byte("c")); err != nil || len(c.deadlines) != 7 || !c.deadlines[6].Equal(w.end) {
			t.Fatal("absolute bound", err)
		}
		time.Sleep(time.Second)
		if _, err := w.Write([]byte("d")); !errors.Is(err, os.ErrDeadlineExceeded) || c.Body.String() != "abc" {
			t.Fatal("expired budget", err)
		}
		if err := w.FlushError(); !errors.Is(err, os.ErrDeadlineExceeded) || c.flushes != 1 {
			t.Fatal("expired flush", err)
		}
	})
}
func TestOperationBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, flush := range []bool{false, true} {
			c, w := outputFixture()
			c.delay = 5 * time.Second
			var err error
			if flush {
				err = w.FlushError()
			} else {
				_, err = w.Write([]byte("a"))
			}
			if !errors.Is(err, os.ErrDeadlineExceeded) || len(c.deadlines) != 1 {
				t.Fatal("stalled output", flush, err)
			}
		}
		c, w := outputFixture()
		time.Sleep(21 * time.Second)
		c.delay = time.Second
		if n, err := w.Write([]byte("a")); !errors.Is(err, os.ErrDeadlineExceeded) || n != 1 || len(c.deadlines) != 1 {
			t.Fatal("ended at cap", n, err)
		}
	})
}
func TestOperationFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, w := outputFixture()
		c.failAt = 1
		if n, err := w.Write([]byte("a")); n != 0 || !errors.Is(err, http.ErrNotSupported) || c.Body.Len() != 0 {
			t.Fatal("unsupported", n, err)
		}
		c, w = outputFixture()
		c.failAt = 2
		if n, err := w.Write([]byte("a")); n != 1 || !errors.Is(err, http.ErrNotSupported) {
			t.Fatal("restore failure", n, err)
		}
		c, w = outputFixture()
		c.short = true
		if n, err := w.Write([]byte("ab")); n != 1 || !errors.Is(err, io.ErrShortWrite) || len(c.deadlines) != 1 {
			t.Fatal("short output", n, err)
		}
		c, w = outputFixture()
		c.writeErr = io.ErrClosedPipe
		if _, err := w.Write([]byte("a")); !errors.Is(err, io.ErrClosedPipe) || len(c.deadlines) != 1 {
			t.Fatal("failed write", err)
		}
		if err := w.FlushError(); !errors.Is(err, io.ErrClosedPipe) || len(c.deadlines) != 2 {
			t.Fatal("failed flush", err)
		}
	})
}
