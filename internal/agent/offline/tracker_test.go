package offline

import (
	"testing"
	"time"
)

type testClock struct{ t time.Time }

func (c *testClock) now() time.Time          { return c.t }
func (c *testClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestTrackerWarnsEvery24HoursWithoutContact(t *testing.T) {
	clock := &testClock{t: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)}
	tr := NewTracker(clock.now)

	steps := []struct {
		advance  time.Duration
		contact  bool
		wantWarn bool
		wantFor  time.Duration
	}{
		{advance: time.Hour},
		{advance: 22*time.Hour + 59*time.Minute},
		{advance: time.Minute, wantWarn: true, wantFor: 24 * time.Hour},
		{advance: time.Minute},    // warned already for this day
		{advance: 23 * time.Hour}, // 47h01m
		{advance: 59 * time.Minute, wantWarn: true, wantFor: 48 * time.Hour},
		{advance: 0},
		{advance: 30 * time.Hour, contact: true}, // contact resets the count
		{advance: 23 * time.Hour},
		{advance: time.Hour, wantWarn: true, wantFor: 24 * time.Hour},
		// A long gap without checks warns once, not once per missed day.
		{advance: 72 * time.Hour, wantWarn: true, wantFor: 96 * time.Hour},
		{advance: time.Hour},
	}
	for i, st := range steps {
		clock.advance(st.advance)
		if st.contact {
			tr.Contact()
		}
		got, warn := tr.Overdue()
		if warn != st.wantWarn || got != st.wantFor {
			t.Fatalf("step %d: Overdue() = %s, %t; want %s, %t", i, got, warn, st.wantFor, st.wantWarn)
		}
	}
}

func TestTrackerOfflineStartReport(t *testing.T) {
	since := time.Date(2026, 12, 3, 4, 0, 0, 0, time.UTC)

	t.Run("unreachable start is reported once", func(t *testing.T) {
		clock := &testClock{t: since}
		tr := NewTracker(clock.now)
		tr.ServingFromStore()
		tr.Unreachable()
		if tr.Report() != nil {
			t.Fatal("report before the orchestrator answered")
		}
		clock.advance(90*time.Minute + 500*time.Millisecond)
		tr.Contact()
		r := tr.Report()
		if r == nil || !r.Since.Equal(since) || r.ServedSeconds != 5400 {
			t.Fatalf("Report() = %+v", r)
		}
		// A heartbeat that failed keeps it for the next one.
		clock.advance(time.Minute)
		tr.Contact()
		if again := tr.Report(); again == nil || *again != *r {
			t.Fatalf("report changed before delivery: %+v", again)
		}
		tr.Delivered(r)
		if tr.Report() != nil {
			t.Error("report still pending after delivery")
		}
	})

	t.Run("reachable start reports nothing", func(t *testing.T) {
		clock := &testClock{t: since}
		tr := NewTracker(clock.now)
		tr.ServingFromStore()
		clock.advance(time.Second)
		tr.Contact()
		if r := tr.Report(); r != nil {
			t.Fatalf("Report() = %+v", r)
		}
	})

	t.Run("normal start reports nothing", func(t *testing.T) {
		clock := &testClock{t: since}
		tr := NewTracker(clock.now)
		tr.Unreachable()
		clock.advance(time.Hour)
		tr.Contact()
		if r := tr.Report(); r != nil {
			t.Fatalf("Report() = %+v", r)
		}
	})
}
