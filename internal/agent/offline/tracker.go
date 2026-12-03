package offline

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// WarnEvery is how long the agent may go without its orchestrator before it
// warns in the log, and again after each further period.
const WarnEvery = 24 * time.Hour

// Tracker records when the agent last reached its orchestrator, warns while
// it goes without, and holds the offline_start report of an agent that
// started from its stored state while the orchestrator was unreachable.
type Tracker struct {
	mu  sync.Mutex
	now func() time.Time

	lastContact time.Time
	// warned is how many WarnEvery periods since lastContact were logged.
	warned int

	// servingSince is when the agent started serving the stored state; zero
	// when it did not.
	servingSince time.Time
	// unreachable: the first attempt to reach the orchestrator after the
	// offline start failed, so the agent served without it.
	unreachable bool
	// report is the offline_start report, set at the first contact after an
	// unreachable start and cleared once a heartbeat carried it.
	report *models.OfflineStart
}

// NewTracker returns a tracker that counts from now. now is the clock (nil
// for time.Now).
func NewTracker(now func() time.Time) *Tracker {
	if now == nil {
		now = time.Now
	}
	return &Tracker{now: now, lastContact: now()}
}

// ServingFromStore records that the agent now serves its stored state.
func (t *Tracker) ServingFromStore() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.servingSince = t.now()
}

// Unreachable records that the orchestrator could not be reached after the
// offline start. Only then does the next contact produce a report.
func (t *Tracker) Unreachable() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.servingSince.IsZero() && t.report == nil {
		t.unreachable = true
	}
}

// Contact records that the orchestrator answered. The first contact after an
// unreachable offline start fixes how long the agent served without it.
func (t *Tracker) Contact() {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.lastContact, t.warned = now, 0
	if t.unreachable {
		t.unreachable = false
		served := max(now.Sub(t.servingSince), 0)
		t.report = &models.OfflineStart{Since: t.servingSince.UTC(), ServedSeconds: int64(served / time.Second)}
	}
}

// Report is the offline_start report for the next heartbeat, nil when there
// is none.
func (t *Tracker) Report() *models.OfflineStart {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.report == nil {
		return nil
	}
	r := *t.report
	return &r
}

// Delivered clears the report once a heartbeat that carried it was accepted.
func (t *Tracker) Delivered(r *models.OfflineStart) {
	if r == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.report != nil && *t.report == *r {
		t.report = nil
	}
}

// Overdue returns how long the agent has been without its orchestrator when
// another WarnEvery period has passed since the last warning, and false
// otherwise.
func (t *Tracker) Overdue() (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	without := t.now().Sub(t.lastContact)
	if without < time.Duration(t.warned+1)*WarnEvery {
		return 0, false
	}
	t.warned = int(without / WarnEvery)
	return without, true
}

// Run checks every interval whether to warn, until ctx ends.
func (t *Tracker) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if without, ok := t.Overdue(); ok {
				log.Printf("WARNING: no contact with the orchestrator for %s; still serving the last applied state", without.Truncate(time.Minute))
			}
		}
	}
}
