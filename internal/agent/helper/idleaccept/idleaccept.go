// Package idleaccept runs an accept loop that ends once nothing has happened
// for a configured idle period. It is meant for socket-activated services:
// the listening socket belongs to systemd, so a connection that arrives after
// the loop stopped accepting stays queued in that socket and starts the
// service again.
package idleaccept

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// ErrIdleExit reports that Serve stopped because the listener was idle.
var ErrIdleExit = errors.New("idle exit")

type deadlineListener interface {
	SetDeadline(time.Time) error
}

// Tracker counts work in progress and remembers when work last ended. While
// any work is in progress the loop never stops.
type Tracker struct {
	mu     sync.Mutex
	active int
	last   time.Time
	now    func() time.Time
}

// NewTracker returns a tracker whose idle period starts now.
func NewTracker() *Tracker {
	return newTracker(time.Now)
}

func newTracker(now func() time.Time) *Tracker {
	return &Tracker{last: now(), now: now}
}

// Begin marks one unit of work as started. The returned function ends it and
// may be called more than once.
func (t *Tracker) Begin() func() {
	t.mu.Lock()
	t.active++
	t.last = t.now()
	t.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			t.active--
			t.last = t.now()
			t.mu.Unlock()
		})
	}
}

// next returns when the loop may stop at the earliest and whether work is in
// progress.
func (t *Tracker) next(idle time.Duration) (time.Time, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last.Add(idle), t.active > 0
}

// Serve accepts connections and passes each to handle,
// with the tracker's Begin already called; handle must call done once it is
// finished with the connection, from any goroutine. With idle > 0, Serve
// returns ErrIdleExit once no work is in progress and nothing happened for
// idle. With idle <= 0 it accepts until ctx ends or Accept fails.
//
// Serve never takes a connection off the listener once it has decided to stop,
// so a connection that arrives later stays queued for whoever accepts next.
func Serve(ctx context.Context, listener net.Listener, idle time.Duration, tracker *Tracker, handle func(conn net.Conn, done func())) error {
	if tracker == nil {
		tracker = NewTracker()
	}
	deadlines, _ := listener.(deadlineListener)
	if deadlines == nil {
		idle = 0
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-stop:
		}
	}()
	if idle > 0 {
		earliest, _ := tracker.next(idle)
		if err := deadlines.SetDeadline(earliest); err != nil {
			return err
		}
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var netErr net.Error
			if idle > 0 && errors.As(err, &netErr) && netErr.Timeout() {
				earliest, busy := tracker.next(idle)
				now := tracker.now()
				if !busy && !now.Before(earliest) {
					return ErrIdleExit
				}
				if busy {
					// Work is still running; look again one idle period later.
					earliest = now.Add(idle)
				}
				if err := deadlines.SetDeadline(earliest); err != nil {
					return err
				}
				continue
			}
			return err
		}
		handle(conn, tracker.Begin())
		if idle > 0 {
			// A fresh connection always buys one full idle period.
			if err := deadlines.SetDeadline(tracker.now().Add(idle)); err != nil {
				return err
			}
		}
	}
}
