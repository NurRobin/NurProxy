package api

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// maxStatusWait caps GET /api/v1/agents/{id}/status?wait=<s>. It stays below
// common proxy and load-balancer idle timeouts (often 30 s or more), so a
// long-poll is answered before anything in between cuts it.
const maxStatusWait = 25 * time.Second

// adoptionWaker wakes the status long-polls of one agent when the operator
// decides about it (adopt, reject, delete). The zero value is ready to use.
type adoptionWaker struct {
	mu      sync.Mutex
	waiters map[string]*adoptionWait
}

// adoptionWait is shared by every long-poll of one agent: ch closes on wake,
// refs counts the polls still holding it so the entry goes once all are gone.
type adoptionWait struct {
	ch   chan struct{}
	refs int
}

// subscribe returns a channel that closes on the next wake for agentID and a
// release func the caller must call when it stops waiting.
func (w *adoptionWaker) subscribe(agentID string) (<-chan struct{}, func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.waiters == nil {
		w.waiters = map[string]*adoptionWait{}
	}
	e := w.waiters[agentID]
	if e == nil {
		e = &adoptionWait{ch: make(chan struct{})}
		w.waiters[agentID] = e
	}
	e.refs++
	var once sync.Once
	release := func() {
		once.Do(func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			if e.refs--; e.refs == 0 && w.waiters[agentID] == e {
				delete(w.waiters, agentID)
			}
		})
	}
	return e.ch, release
}

// wake ends every long-poll currently waiting on agentID.
func (w *adoptionWaker) wake(agentID string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e := w.waiters[agentID]; e != nil {
		close(e.ch)
		delete(w.waiters, agentID)
	}
}

// waiting reports whether a long-poll for agentID is open.
func (w *adoptionWaker) waiting(agentID string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.waiters[agentID] != nil
}

// statusWait reads ?wait=<seconds> of a status request: zero when absent or
// invalid, capped at maxStatusWait.
func statusWait(r *http.Request) time.Duration {
	raw := r.URL.Query().Get("wait")
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	if d := time.Duration(n) * time.Second; d < maxStatusWait {
		return d
	}
	return maxStatusWait
}
