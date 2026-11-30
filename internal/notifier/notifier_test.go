package notifier

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// captureSink records delivered events.
type captureSink struct {
	mu     sync.Mutex
	events []Event
}

func (s *captureSink) Notify(_ context.Context, ev Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	return nil
}

func (s *captureSink) list() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.events...)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not reached in time")
}

func TestDispatcher_defaultFilterAndDelivery(t *testing.T) {
	sink := &captureSink{}
	d := New(sink, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)

	// A curated-default action is delivered; routine noise is not.
	d.Publish(Event{Action: "renewed", EntityType: "certificate", EntityID: "a.example.com"})
	d.Publish(Event{Action: "apply", EntityType: "domain", EntityID: "1"}) // not in defaults
	d.Publish(Event{Action: "heartbeat", EntityType: "agent", EntityID: "x"})

	waitFor(t, func() bool { return len(sink.list()) >= 1 })
	got := sink.list()
	if len(got) != 1 || got[0].Action != "renewed" {
		t.Errorf("delivered = %+v, want exactly the renewed event", got)
	}
}

func TestDispatcher_customFilter(t *testing.T) {
	sink := &captureSink{}
	d := New(sink, func() []string { return []string{"apply", " CREATE "} }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)

	d.Publish(Event{Action: "apply"})
	d.Publish(Event{Action: "create"}) // filter entries are trimmed + case-insensitive
	d.Publish(Event{Action: "renewed"})

	waitFor(t, func() bool { return len(sink.list()) >= 2 })
	if got := sink.list(); len(got) != 2 {
		t.Errorf("delivered = %+v, want apply + create only", got)
	}
}

func TestDispatcher_publishNeverBlocksOnFullQueue(t *testing.T) {
	// No worker started: the queue fills. Publish must still return (dropping
	// the oldest), never deadlock the audit path feeding it.
	d := New(&captureSink{}, func() []string { return []string{"x"} }, nil)
	done := make(chan struct{})
	go func() {
		for i := 0; i < queueSize*3; i++ {
			d.Publish(Event{Action: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Publish blocked on a full queue")
	}
}

func TestActionAllowed(t *testing.T) {
	tests := []struct {
		name   string
		filter []string
		action string
		want   bool
	}{
		{"default includes agent offline", nil, "status_change", true},
		{"default includes failover", nil, "failover_all_down", true},
		{"default includes dns failures", nil, "dns_create_failed", true},
		{"default includes artifact drift", nil, "drifted", true},
		{"default includes upgrade failure", nil, "upgrade_failed", true},
		{"default skips routine apply", nil, "apply", false},
		{"none marker delivers nothing", []string{NoEvents}, "status_change", false},
		{"custom list", []string{"renewed"}, "renewed", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := New(&captureSink{}, func() []string { return tt.filter }, nil)
			if got := d.actionAllowed(tt.action); got != tt.want {
				t.Errorf("actionAllowed(%q) = %v, want %v", tt.action, got, tt.want)
			}
		})
	}
}

func TestDispatcher_enrichBeforeDelivery(t *testing.T) {
	sink := &captureSink{}
	d := New(sink, nil, nil).WithEnrich(func(ev *Event) {
		if ev.EntityType == "agent" && ev.EntityID == "1f63" {
			ev.EntityName = "edge2"
			ev.Link = "https://np.example.com/agents?agent=edge2"
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)

	d.Publish(Event{Action: "status_change", EntityType: "agent", EntityID: "1f63", Details: "marked offline"})
	waitFor(t, func() bool { return len(sink.list()) >= 1 })
	got := sink.list()[0]
	if got.EntityName != "edge2" || got.Link == "" {
		t.Errorf("delivered = %+v, want name and link filled in", got)
	}
}

// sinkFunc adapts a function to Sink.
type sinkFunc func(context.Context, Event) error

func (f sinkFunc) Notify(ctx context.Context, ev Event) error { return f(ctx, ev) }

// failingSink fails every delivery.
type failingSink struct{ err error }

func (s failingSink) Notify(context.Context, Event) error { return s.err }

// Every outcome reaches the result callback, and the reports about delivery
// itself are never delivered, even when the operator's filter names them.
func TestDispatcher_resultAndNoDeliveryOfDeliveryReports(t *testing.T) {
	sinkErr := errors.New("receiver returned 401")
	var mu sync.Mutex
	var got []string
	d := New(failingSink{sinkErr}, func() []string {
		return []string{"renewed", ActionDeliveryFailed, ActionDelivered}
	}, nil).WithResult(func(ev Event) func(error) {
		return func(err error) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, ev.Action+"|"+err.Error())
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)

	d.Publish(Event{Action: ActionDeliveryFailed, EntityType: "system", EntityID: "webhook"})
	d.Publish(Event{Action: ActionDelivered, EntityType: "system", EntityID: "webhook"})
	d.Publish(Event{Action: "renewed"})
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(got) >= 1 })
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != "renewed|receiver returned 401" {
		t.Errorf("results = %v, want only the renewed event with the sink's error", got)
	}
}

func TestDefaultEventsCoverProxyAndBackends(t *testing.T) {
	d := New(&captureSink{}, nil, nil)
	for _, action := range []string{"caddy_state", "backend_down", "backend_recovered"} {
		if !d.actionAllowed(action) {
			t.Errorf("%s is not delivered by default", action)
		}
	}
}

// blockingSink reports that a delivery started and then hangs until its
// context ends or release is closed.
type blockingSink struct {
	started chan struct{}
	release chan struct{}
}

func (s blockingSink) Notify(ctx context.Context, _ Event) error {
	s.started <- struct{}{}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.release:
		return errors.New("receiver returned 500")
	}
}

// A delivery cut short by the dispatcher stopping is not an outcome: its
// "context canceled" says nothing about the receiver.
func TestDispatcher_noResultForDeliveryAbortedByShutdown(t *testing.T) {
	tests := []struct {
		name     string
		shutdown bool
		want     []string
	}{
		{"the receiver fails", false, []string{"renewed|receiver returned 500"}},
		{"the dispatcher stops during the delivery", true, nil},
	}
	// The sink reporting a cancellation while the dispatcher keeps running.
	t.Run("the sink reports context canceled", func(t *testing.T) {
		var mu sync.Mutex
		var got []string
		sink := sinkFunc(func(_ context.Context, ev Event) error {
			if ev.EntityID == "first" {
				return fmt.Errorf("delivering: %w", context.Canceled)
			}
			return errors.New("receiver returned 500")
		})
		d := New(sink, nil, nil).WithResult(func(ev Event) func(error) {
			return func(err error) {
				mu.Lock()
				defer mu.Unlock()
				got = append(got, ev.Action+"|"+fmt.Sprint(err))
			}
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d.Start(ctx)
		d.Publish(Event{Action: "renewed", EntityID: "first"})
		d.Publish(Event{Action: "renewed", EntityID: "second"})
		waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(got) >= 1 })
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		// Only the second delivery is an outcome, and the worker kept running.
		if len(got) != 1 || got[0] != "renewed|receiver returned 500" {
			t.Errorf("results = %v, want only the second delivery's failure", got)
		}
	})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := blockingSink{started: make(chan struct{}, 1), release: make(chan struct{})}
			var mu sync.Mutex
			var got []string
			begun := 0
			d := New(sink, nil, nil).WithResult(func(ev Event) func(error) {
				mu.Lock()
				defer mu.Unlock()
				begun++
				return func(err error) {
					mu.Lock()
					defer mu.Unlock()
					got = append(got, ev.Action+"|"+err.Error())
				}
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			d.Start(ctx)
			d.Publish(Event{Action: "renewed"})
			select {
			case <-sink.started:
			case <-time.After(3 * time.Second):
				t.Fatal("delivery did not start")
			}
			if tt.shutdown {
				cancel()
				time.Sleep(100 * time.Millisecond)
			} else {
				close(sink.release)
				waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(got) >= 1 })
			}
			mu.Lock()
			defer mu.Unlock()
			if begun != 1 {
				t.Errorf("asked before the delivery %d times, want once", begun)
			}
			if len(got) != len(tt.want) || (len(got) == 1 && got[0] != tt.want[0]) {
				t.Errorf("results = %v, want %v", got, tt.want)
			}
		})
	}
}
