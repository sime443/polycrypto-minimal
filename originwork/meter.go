// Package originwork records bounded handler status at a cooperating private
// origin. It has no listener. Install it inside the trusted gateway boundary.
package originwork

import (
	"net/http"
	"strings"
	"sync"
)

const Query = "X-Polycrypto-Work-Query"
const Reply = "X-Polycrypto-Work-Reply"
const history = 4096
const Batch = 8

type record struct {
	id   string
	done bool
}
type Meter struct {
	mu                sync.Mutex
	ring              [history]record
	index             map[string]int
	next              int
	running, finished uint64
}

func ValidID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (m *Meter) enter(id string) func() {
	m.mu.Lock()
	if m.index == nil {
		m.index = make(map[string]int, history)
	}
	pos := m.next
	m.next = (pos + 1) % history
	delete(m.index, m.ring[pos].id)
	m.ring[pos] = record{id: id}
	m.index[id] = pos
	m.running++
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		if m.ring[pos].id == id {
			m.ring[pos].done = true
		}
		m.running--
		m.finished++
		m.mu.Unlock()
	}
}
func (m *Meter) Counts() (running, finished uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running, m.finished
}
func (m *Meter) report(q string) string {
	if len(q) == 0 || len(q) > Batch*33-1 {
		return ""
	}
	values := strings.Split(q, ",")
	if len(values) > Batch {
		return ""
	}
	for _, v := range values {
		if !ValidID(v) {
			return ""
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, id := range values {
		flag := "?"
		if pos, ok := m.index[id]; ok {
			flag = "a"
			if m.ring[pos].done {
				flag = "d"
			}
		}
		values[i] = id + flag
	}
	return strings.Join(values, ",")
}

// Wrap tracks return from the application handler. Jobs detached from the
// handler must be accounted for separately by the application.
func (m *Meter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := r.Header.Values(Query)
		r.Header.Del(Query)
		r.Header.Del(Reply)
		id := r.Header.Get("X-Request-ID")
		if ValidID(id) {
			defer m.enter(id)()
		} else if id == "" && r.Method == http.MethodGet && r.URL.RequestURI() == "/health" && len(vals) == 1 {
			if result := m.report(vals[0]); result != "" {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set(Reply, result)
			}
		}
		next.ServeHTTP(w, r)
	})
}
