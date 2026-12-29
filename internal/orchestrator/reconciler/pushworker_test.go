package reconciler

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// fakeClock is a manual clock for the push workers. A worker only ever waits
// on the timer it registered last, so a step that wakes the worker is done
// once the worker registered its next timer.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	timers  []fakeTimer
	created int
}

type fakeTimer struct {
	at time.Time
	ch chan time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	c.timers = append(c.timers, fakeTimer{at: c.now.Add(d), ch: ch})
	c.created++
	return ch
}

func (c *fakeClock) timersCreated() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.created
}

// advance moves the clock and fires due timers. It reports whether the timer
// registered last, the one the worker waits on, fired.
func (c *fakeClock) advance(d time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	last := len(c.timers) - 1
	fired := false
	kept := c.timers[:0]
	for i, t := range c.timers {
		if t.at.After(c.now) {
			kept = append(kept, t)
			continue
		}
		t.ch <- c.now
		if i == last {
			fired = true
		}
	}
	c.timers = kept
	return fired
}

type pushStep struct {
	op  string // mark, now, advance, ack, set
	d   time.Duration
	val int
}

func mark() pushStep                   { return pushStep{op: "mark"} }
func markNow() pushStep                { return pushStep{op: "now"} }
func ack() pushStep                    { return pushStep{op: "ack"} }
func advance(d time.Duration) pushStep { return pushStep{op: "advance", d: d} }
func setState(v int) pushStep          { return pushStep{op: "set", val: v} }
func repeat(n int, s ...pushStep) []pushStep {
	var out []pushStep
	for range n {
		out = append(out, s...)
	}
	return out
}

func TestPushScheduler(t *testing.T) {
	cases := []struct {
		name string
		// unpublished makes every push report that no stream took it.
		unpublished bool
		// ackInPush makes the agent ACK before the push call returns.
		ackInPush bool
		steps     []pushStep
		// want is the state each push saw, in order.
		want []int
	}{
		{
			name:  "single change waits the debounce",
			steps: []pushStep{setState(1), mark(), advance(199 * time.Millisecond)},
			want:  nil,
		},
		{
			name:  "debounce elapsed pushes once",
			steps: []pushStep{setState(1), mark(), advance(200 * time.Millisecond)},
			want:  []int{1},
		},
		{
			name: "40 marks in one second coalesce into one push",
			steps: append(append([]pushStep{setState(1), mark()},
				repeat(39, advance(25*time.Millisecond), mark())...),
				advance(25*time.Millisecond)),
			want: []int{1},
		},
		{
			name: "debounce is capped at one second from the first mark",
			steps: append(append([]pushStep{setState(1), mark()},
				repeat(9, advance(100*time.Millisecond), mark())...),
				advance(100*time.Millisecond)),
			want: []int{1},
		},
		{
			name: "next push is held while one is in flight",
			steps: []pushStep{
				setState(1), mark(), advance(200 * time.Millisecond),
				setState(2), mark(), advance(200 * time.Millisecond), advance(14 * time.Second),
			},
			want: []int{1},
		},
		{
			name: "an ACK releases the held push",
			steps: []pushStep{
				setState(1), mark(), advance(200 * time.Millisecond),
				setState(2), mark(), advance(200 * time.Millisecond), ack(),
			},
			want: []int{1, 2},
		},
		{
			name: "an unacknowledged push is followed after 15 s",
			steps: []pushStep{
				setState(1), mark(), advance(200 * time.Millisecond),
				setState(2), mark(), advance(200 * time.Millisecond), advance(15 * time.Second),
			},
			want: []int{1, 2},
		},
		{
			name: "the last state wins",
			steps: []pushStep{
				setState(1), mark(), advance(200 * time.Millisecond),
				setState(2), mark(), setState(3), mark(), advance(200 * time.Millisecond),
				setState(4), mark(), advance(200 * time.Millisecond), ack(),
			},
			want: []int{1, 4},
		},
		{
			name: "a reconnect pushes at once despite a push in flight",
			steps: []pushStep{
				setState(1), mark(), advance(200 * time.Millisecond),
				setState(2), markNow(),
			},
			want: []int{1, 2},
		},
		{
			name:  "a reconnect skips the debounce",
			steps: []pushStep{setState(7), markNow()},
			want:  []int{7},
		},
		{
			name: "the ACK wait counts from the push, not from the next change",
			steps: []pushStep{
				setState(1), mark(), advance(200 * time.Millisecond), advance(14 * time.Second),
				setState(2), mark(), advance(200 * time.Millisecond), advance(800 * time.Millisecond),
			},
			want: []int{1, 2},
		},
		{
			name:      "an ACK that arrives before the push call returns is kept",
			ackInPush: true,
			steps: []pushStep{
				setState(1), mark(), advance(200 * time.Millisecond),
				setState(2), mark(), advance(200 * time.Millisecond),
			},
			want: []int{1, 2},
		},
		{
			name:        "a push no stream took holds nothing back",
			unpublished: true,
			steps: []pushStep{
				setState(1), mark(), advance(200 * time.Millisecond),
				setState(2), mark(), advance(200 * time.Millisecond),
			},
			want: []int{1, 2},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			state := 0
			var got []int
			var s *pushScheduler
			s = newPushScheduler(func(agentID string) (bool, string) {
				mu.Lock()
				if agentID != "agent-1" {
					t.Errorf("push for %q", agentID)
				}
				got = append(got, state)
				mu.Unlock()
				if tc.ackInPush {
					s.acked(agentID, "")
				}
				return !tc.unpublished, ""
			})
			clk := &fakeClock{now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
			s.clk = clk
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.start(ctx)

			// settled waits until the worker reacted to a step and waits on a
			// new timer.
			settled := func(before int) {
				t.Helper()
				deadline := time.Now().Add(5 * time.Second)
				for clk.timersCreated() <= before {
					if time.Now().After(deadline) {
						t.Fatal("push worker did not settle")
					}
					time.Sleep(time.Millisecond)
				}
			}
			for _, st := range tc.steps {
				before := clk.timersCreated()
				switch st.op {
				case "set":
					mu.Lock()
					state = st.val
					mu.Unlock()
				case "mark", "now":
					if !s.schedule("agent-1", st.op == "now") {
						t.Fatal("schedule refused while started")
					}
					settled(before)
				case "ack":
					s.acked("agent-1", "")
					settled(before)
				case "advance":
					if clk.advance(st.d) {
						settled(before)
					}
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(got, tc.want) {
				t.Errorf("pushes saw %v, want %v", got, tc.want)
			}
		})
	}
}

// Before Start and after Stop the caller pushes itself.
func TestPushSchedulerRefusesWhenStopped(t *testing.T) {
	s := newPushScheduler(func(string) (bool, string) { return true, "" })
	if s.schedule("agent-1", false) {
		t.Fatal("schedule accepted before start")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.start(ctx)
	if !s.schedule("agent-1", false) {
		t.Fatal("schedule refused after start")
	}
	s.stop()
	cancel()
	if s.schedule("agent-1", false) {
		t.Fatal("schedule accepted after stop")
	}
	var nilScheduler *pushScheduler
	if nilScheduler.schedule("agent-1", true) {
		t.Fatal("nil scheduler accepted")
	}
}

// With the reconciler running, a burst of PushAgentRoutes calls reaches the
// hub as one push, built from the state current when it is sent.
func TestPushAgentRoutesCoalescesWhileRunning(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)
	r := New(d, newMockAgentClient(), time.Hour)
	hub := &countingHub{goldenHub: newGoldenHub(agent.ID)}
	r.SetHub(hub)
	r.pushes.debounce, r.pushes.maxDelay = 20*time.Millisecond, 200*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.pushes.start(ctx)

	for range 30 {
		if err := r.PushAgentRoutes(agent.ID); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for hub.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := hub.count(); n != 1 {
		t.Fatalf("hub got %d pushes, want 1", n)
	}
	if _, ok := hub.last(agent.ID); !ok {
		t.Fatal("nothing published")
	}
}

type countingHub struct {
	*goldenHub
	mu sync.Mutex
	n  int
}

func (h *countingHub) PublishIntentSet(agentID string, set proxymodel.IntentSet) bool {
	h.mu.Lock()
	h.n++
	h.mu.Unlock()
	return h.goldenHub.PublishIntentSet(agentID, set)
}

func (h *countingHub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n
}

// Only an ACK of the push in flight (or one without a revision, from an older
// agent) releases the next push; an ACK sent while the push call is still
// running counts once its revision is known.
func TestPushSchedulerAckRevision(t *testing.T) {
	cases := []struct {
		name      string
		ackInPush bool   // ACK the push before its call returns
		ack       string // revision ACKed after the first push; "-" for none
		want      int    // pushes before the ACK wait runs out
	}{
		{"ack of the push in flight releases", false, "rev-1", 2},
		{"ack of an older push holds", false, "rev-0", 1},
		{"ack without revision releases", false, "", 2},
		{"no ack holds", false, "-", 1},
		{"early ack of the push in flight releases", true, "-", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			n := 0
			var s *pushScheduler
			s = newPushScheduler(func(agentID string) (bool, string) {
				mu.Lock()
				n++
				rev := "rev-" + string(rune('0'+n))
				mu.Unlock()
				if tc.ackInPush {
					s.acked(agentID, rev)
				}
				return true, rev
			})
			clk := &fakeClock{now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
			s.clk = clk
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.start(ctx)
			settled := func(before int) {
				t.Helper()
				deadline := time.Now().Add(5 * time.Second)
				for clk.timersCreated() <= before {
					if time.Now().After(deadline) {
						t.Fatal("push worker did not settle")
					}
					time.Sleep(time.Millisecond)
				}
			}
			step := func(f func() bool) {
				t.Helper()
				before := clk.timersCreated()
				if f() {
					settled(before)
				}
			}
			step(func() bool { s.schedule("agent-1", false); return true })
			step(func() bool { return clk.advance(200 * time.Millisecond) })
			step(func() bool { s.schedule("agent-1", false); return true })
			step(func() bool { return clk.advance(200 * time.Millisecond) })
			if tc.ack != "-" {
				step(func() bool { s.acked("agent-1", tc.ack); return tc.ack == "" || tc.ack == "rev-1" })
			}
			// Well inside pushAckWait.
			step(func() bool { return clk.advance(time.Second) })
			deadline := time.Now().Add(time.Second)
			for {
				mu.Lock()
				got := n
				mu.Unlock()
				if got == tc.want || time.Now().After(deadline) {
					if got != tc.want {
						t.Fatalf("%d pushes, want %d", got, tc.want)
					}
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			if n != tc.want {
				t.Fatalf("%d pushes, want %d", n, tc.want)
			}
		})
	}
}
