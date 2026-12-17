package main

import (
	"net"
	"sync"
	"time"
)

// A global bucket has bounded storage regardless of the number of source IPs.
type limiter struct {
	mu                  sync.Mutex
	rate, burst, tokens float64
	at                  time.Time
}

func (l *limiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.After(l.at) {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.at).Seconds()*l.rate)
		l.at = now
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

type limitedListener struct {
	front *frontMeter
	net.Listener
	permits chan struct{}
	done    chan struct{}
	once    sync.Once
}

func limitConnections(l net.Listener, max int) *limitedListener {
	return &limitedListener{Listener: l, permits: make(chan struct{}, max), done: make(chan struct{})}
}

// Count accepted TCP sockets from before TLS until final close, including
// keep-alives. Shutdown must also unblock an Accept waiting on the cap.
func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.permits <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.permits
		return nil, err
	}
	event := l.front.accept()
	return &countedConn{Conn: conn, event: event, release: sync.OnceFunc(func() { event.close(); <-l.permits })}, nil
}

func (l *limitedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type countedConn struct {
	event *frontEvent
	net.Conn
	release func()
}

// A timed-out TLS record cannot be resumed. Close the failed transport so
// TLS teardown cannot wait for another write deadline on the same socket.
// Keep the permit until the owner calls Close, including during handshakes.
func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if e, ok := err.(net.Error); ok && e.Timeout() {
		_ = c.Conn.Close()
	}
	return n, err
}

func (c *countedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}
