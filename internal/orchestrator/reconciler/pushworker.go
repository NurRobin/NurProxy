package reconciler

import (
	"context"
	"log"
	"sync"
	"time"
)

// Push coalescing. A burst of changes (a bulk create, a renewal run, an
// operator editing several domains) used to build and send the agent's full
// desired state once per change, and the agent applied each one in turn.
const (
	// pushDebounce is how long a worker waits for further requests after one.
	pushDebounce = 200 * time.Millisecond
	// pushMaxDelay bounds that wait, counted from the first request.
	pushMaxDelay = time.Second
	// pushAckWait is how long a push may stay unacknowledged before the next
	// one is sent anyway (lost ACK, agent busy with a slow apply).
	pushAckWait = 15 * time.Second
	// pushWorkerIdle ends a worker that had nothing to do for this long.
	pushWorkerIdle = 10 * time.Minute
)

// clock is the time source of the push workers; tests replace it.
type clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// pushScheduler runs one worker per agent that turns push requests into
// pushes: it waits pushDebounce for more requests (at most pushMaxDelay from
// the first), keeps at most one push in flight until the agent ACKs it (at
// most pushAckWait), and then publishes the state current at that moment, so
// the last change always wins and nothing in between is sent.
//
// Without revisions on the wire (yet), any ACK counts as the answer to the
// push in flight. A late ACK of an older push can therefore release the next
// push early; that costs one extra push, never a missed one.
type pushScheduler struct {
	mu      sync.Mutex
	ctx     context.Context // nil while stopped: schedule refuses
	workers map[string]*pushWorker
	clk     clock
	// push builds and publishes an agent's desired state and reports whether
	// a live stream took it.
	push func(agentID string) bool

	debounce, maxDelay, ackWait, idle time.Duration
}

type pushWorker struct {
	agentID string
	wake    chan struct{} // cap 1: a request or an ACK arrived
	// Guarded by pushScheduler.mu.
	pending   bool      // a push was requested since the last one
	immediate bool      // the next push skips the debounce and the in-flight wait
	inflight  bool      // the last push was not acknowledged yet
	sentAt    time.Time // when the push in flight went out
	seq       uint64    // counts pushes, so a failed one only clears its own in-flight mark
	requests  uint64    // counts schedule calls; a wake without a new one changes no timer
}

func newPushScheduler(push func(agentID string) bool) *pushScheduler {
	return &pushScheduler{
		workers:  map[string]*pushWorker{},
		clk:      realClock{},
		push:     push,
		debounce: pushDebounce, maxDelay: pushMaxDelay,
		ackWait: pushAckWait, idle: pushWorkerIdle,
	}
}

// start lets schedule hand requests to workers until ctx ends.
func (s *pushScheduler) start(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ctx = ctx
}

// stop makes schedule refuse again; running workers end with their context.
func (s *pushScheduler) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ctx = nil
	s.workers = map[string]*pushWorker{}
}

// schedule asks for a push to agentID. It returns false when no workers run,
// and the caller pushes itself. immediate skips the debounce and forgets a
// push in flight: the agent's stream just (re)connected and has applied
// nothing from it.
func (s *pushScheduler) schedule(agentID string, immediate bool) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	if s.ctx == nil || s.ctx.Err() != nil {
		s.mu.Unlock()
		return false
	}
	w := s.workers[agentID]
	if w == nil {
		w = &pushWorker{agentID: agentID, wake: make(chan struct{}, 1)}
		s.workers[agentID] = w
		go s.run(s.ctx, w)
	}
	w.pending = true
	w.requests++
	if immediate {
		w.immediate = true
		w.inflight = false
	}
	s.mu.Unlock()
	w.signal()
	return true
}

// acked records that agentID acknowledged a push.
func (s *pushScheduler) acked(agentID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	w := s.workers[agentID]
	if w != nil {
		w.inflight = false
	}
	s.mu.Unlock()
	if w != nil {
		w.signal()
	}
}

func (w *pushWorker) signal() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (s *pushScheduler) run(ctx context.Context, w *pushWorker) {
	for {
		if !s.waitPending(ctx, w) {
			return
		}
		if !s.coalesce(ctx, w) || !s.waitInflight(ctx, w) {
			return
		}
		// Mark the push in flight before it goes out: the agent can apply it
		// and ACK before pushSafely returns, and that ACK must not be lost.
		s.mu.Lock()
		w.pending, w.immediate = false, false
		w.seq++
		seq := w.seq
		w.inflight, w.sentAt = true, s.clk.Now()
		s.mu.Unlock()
		published := s.pushSafely(w.agentID)
		if !published {
			s.mu.Lock()
			if w.seq == seq {
				w.inflight = false
			}
			s.mu.Unlock()
		}
	}
}

// waitPending blocks until a push is requested. It returns false when the
// worker should end: the context is done, or it idled out and was removed.
func (s *pushScheduler) waitPending(ctx context.Context, w *pushWorker) bool {
	var idle <-chan time.Time
	for {
		s.mu.Lock()
		pending := w.pending
		s.mu.Unlock()
		if pending {
			return true
		}
		if idle == nil {
			idle = s.clk.After(s.idle)
		}
		select {
		case <-ctx.Done():
			return false
		case <-w.wake:
		case <-idle:
			idle = nil
			s.mu.Lock()
			if !w.pending && s.workers[w.agentID] == w {
				delete(s.workers, w.agentID)
				s.mu.Unlock()
				return false
			}
			s.mu.Unlock()
		}
	}
}

// coalesce waits until no request came for debounce, at most maxDelay from
// its start. An immediate request ends the wait; a wake without a new request
// (an ACK, a leftover signal) keeps the current timer.
func (s *pushScheduler) coalesce(ctx context.Context, w *pushWorker) bool {
	start := s.clk.Now()
	var timer <-chan time.Time
	var seen uint64
	for {
		s.mu.Lock()
		immediate, requests := w.immediate, w.requests
		s.mu.Unlock()
		if immediate {
			return true
		}
		if timer == nil || requests != seen {
			seen = requests
			wait := min(s.debounce, s.maxDelay-s.clk.Now().Sub(start))
			if wait <= 0 {
				return true
			}
			timer = s.clk.After(wait)
		}
		select {
		case <-ctx.Done():
			return false
		case <-w.wake:
		case <-timer:
			return true
		}
	}
}

// waitInflight holds the next push while the previous one is unacknowledged,
// at most ackWait after that push went out.
func (s *pushScheduler) waitInflight(ctx context.Context, w *pushWorker) bool {
	var timer <-chan time.Time
	var seen uint64
	for {
		s.mu.Lock()
		busy := w.inflight && !w.immediate
		deadline := w.sentAt.Add(s.ackWait)
		requests := w.requests
		s.mu.Unlock()
		left := deadline.Sub(s.clk.Now())
		if !busy || left <= 0 {
			return true
		}
		// Same rule as coalesce: only a new request re-arms the timer.
		if timer == nil || requests != seen {
			seen = requests
			timer = s.clk.After(left)
		}
		select {
		case <-ctx.Done():
			return false
		case <-w.wake:
		case <-timer:
			return true
		}
	}
}

// pushSafely runs one push; a panic in it must not kill the worker for good.
func (s *pushScheduler) pushSafely(agentID string) (published bool) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("reconciler: push to agent %s panicked: %v", agentID, p)
			published = false
		}
	}()
	return s.push(agentID)
}
