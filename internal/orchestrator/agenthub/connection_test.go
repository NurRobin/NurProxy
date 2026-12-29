package agenthub

import (
	"sync"
	"testing"
	"time"
)

// testClock is a settable clock for the hub.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestConnectionReconnectWindow(t *testing.T) {
	type step struct {
		after time.Duration // advance the clock first
		open  bool          // then open (and close) one stream
	}
	cases := []struct {
		name  string
		steps []step
		// queried after the last step
		want         int
		wantCounting bool
	}{
		{name: "never connected", want: 0, wantCounting: true},
		{name: "first stream is not a reconnect", steps: []step{{open: true}}, want: 0, wantCounting: true},
		{name: "three reopens", steps: []step{{open: true}, {after: time.Minute, open: true}, {after: time.Minute, open: true}, {after: time.Minute, open: true}}, want: 3, wantCounting: true},
		{
			name:  "reopens older than 24 h drop out",
			steps: []step{{open: true}, {after: time.Hour, open: true}, {after: time.Hour, open: true}, {after: 23 * time.Hour}},
			// The first reopen was 24 h ago, the second 23 h ago.
			want: 1,
		},
		{
			name:  "all gone after a quiet day",
			steps: []step{{open: true}, {after: time.Minute, open: true}, {after: 25 * time.Hour}},
			want:  0,
		},
		{
			name: "many reopens in one slot",
			steps: func() []step {
				s := []step{{open: true}}
				for range 40 {
					s = append(s, step{after: time.Second, open: true})
				}
				return s
			}(),
			want: 40, wantCounting: true,
		},
		{
			name: "a slot reused a day later starts from zero",
			steps: []step{
				{open: true}, {after: time.Minute, open: true}, {after: time.Minute, open: true},
				// Same ring slot exactly one window later.
				{after: reconnectWindow, open: true},
			},
			want: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := &testClock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
			h := newWithClock(clk.now)
			for _, s := range tc.steps {
				clk.advance(s.after)
				if s.open {
					_, unsub := h.SubscribeStream("a1", "s")
					unsub()
				}
			}
			st := h.Connection("a1")
			if st.Reconnects != tc.want {
				t.Fatalf("Reconnects = %d, want %d", st.Reconnects, tc.want)
			}
			if got := !st.CountingSince.IsZero(); got != tc.wantCounting {
				t.Fatalf("CountingSince set = %v, want %v", got, tc.wantCounting)
			}
		})
	}
}

func TestConnectionSince(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	clk := &testClock{t: start}
	h := newWithClock(clk.now)

	st := h.Connection("a1")
	if st.Connected || !st.Since.Equal(start) {
		t.Fatalf("never seen: %+v, want disconnected since the hub start", st)
	}

	clk.advance(time.Minute)
	_, unsub1 := h.SubscribeStreamFrom("a1", "s1", Origin{Family: "ipv4"})
	clk.advance(time.Minute)
	_, unsub2 := h.SubscribeStreamFrom("a1", "s2", Origin{Family: "ipv6", ViaProxy: true})
	st = h.Connection("a1")
	want := ConnState{Connected: true, Since: start.Add(2 * time.Minute), Origin: Origin{Family: "ipv6", ViaProxy: true}, Reconnects: 1, CountingSince: start}
	if st != want {
		t.Fatalf("two streams: %+v, want the newest %+v", st, want)
	}

	clk.advance(time.Minute)
	unsub2()
	if st = h.Connection("a1"); !st.Connected || st.Origin.Family != "ipv4" {
		t.Fatalf("one stream left: %+v, want connected over ipv4", st)
	}

	clk.advance(time.Minute)
	unsub1()
	st = h.Connection("a1")
	if st.Connected || !st.Since.Equal(start.Add(4*time.Minute)) || st.Origin != (Origin{}) {
		t.Fatalf("all gone: %+v, want disconnected since the last close", st)
	}
}

func TestConnectionSinceAfterCheckReportCloses(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	clk := &testClock{t: start}
	h := newWithClock(clk.now)
	_, unsub := h.SubscribeStream("a1", "s1")
	defer unsub()
	clk.advance(time.Minute)
	if closed, _ := h.CheckReport("a1", false, "", clk.now(), time.Second); closed != 1 {
		t.Fatalf("closed = %d, want 1", closed)
	}
	st := h.Connection("a1")
	if st.Connected || !st.Since.Equal(start.Add(time.Minute)) {
		t.Fatalf("after CheckReport: %+v, want disconnected since then", st)
	}
}

func TestConnectionCountingSinceEndsAfterADay(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	h := newWithClock(clk.now)
	clk.advance(reconnectWindow)
	if st := h.Connection("a1"); !st.CountingSince.IsZero() {
		t.Fatalf("CountingSince = %s after a full day, want zero", st.CountingSince)
	}
}
