package recoverycontrol

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverypolicy"
)

// Default intervals of Loop.
const (
	DefaultPollInterval     = 5 * time.Second
	DefaultFallbackInterval = 60 * time.Second
	DefaultFastWindow       = 10 * time.Minute
)

// Loop schedules hard recovery reconciliation. With an orchestrator that
// sends "recovery_wake" it runs on Wake (grant issued, stream reconnected,
// hard diagnostics changed) and otherwise every Fallback. While a plan waits
// for the operator it polls every Poll for at most FastWindow, so a lost
// wake-up costs seconds, not a minute. Without wake support it polls every
// Poll as before.
type Loop struct {
	Poll       time.Duration
	Fallback   time.Duration
	FastWindow time.Duration
	// WakeSupported reports whether the orchestrator announced recovery_wake.
	WakeSupported func() bool

	now  func() time.Time
	wake chan struct{}
}

// NewLoop returns a Loop with the default intervals.
func NewLoop(wakeSupported func() bool) *Loop {
	return &Loop{
		Poll: DefaultPollInterval, Fallback: DefaultFallbackInterval, FastWindow: DefaultFastWindow,
		WakeSupported: wakeSupported, now: time.Now, wake: make(chan struct{}, 1),
	}
}

// Wake makes the loop run now. It never blocks; wake-ups that arrive while a
// run is pending collapse into one.
func (l *Loop) Wake() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// Run calls reconcile at once and then as scheduled until ctx ends.
// reconcile reports whether a plan still awaits the operator.
func (l *Loop) Run(ctx context.Context, reconcile func(context.Context) bool) {
	var fastSince time.Time
	for {
		awaiting := reconcile(ctx)
		now := l.now()
		switch {
		case !awaiting:
			fastSince = time.Time{}
		case fastSince.IsZero():
			fastSince = now
		}
		timer := time.NewTimer(l.delay(awaiting, fastSince, now))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-l.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// delay is the wait before the next run.
func (l *Loop) delay(awaiting bool, fastSince, now time.Time) time.Duration {
	if l.WakeSupported == nil || !l.WakeSupported() {
		return l.Poll
	}
	if awaiting && now.Sub(fastSince) < l.FastWindow {
		return l.Poll
	}
	return l.Fallback
}

// WakeOnHardChange returns a diagnostics callback that calls wake when the
// set of hard diagnostics a plan could be made for changes. Repeats of the
// same diagnostic do not wake.
func WakeOnHardChange(wake func()) func([]recoverymodel.Diagnostic) {
	var mu sync.Mutex
	last := ""
	return func(diagnostics []recoverymodel.Diagnostic) {
		var key strings.Builder
		for _, diagnostic := range diagnostics {
			if !diagnostic.HardChange || !diagnostic.RepairEligible {
				continue
			}
			if _, _, ok := recoverypolicy.HardActionForDiagnostic(diagnostic.Code, diagnostic.RepairScope); !ok {
				continue
			}
			key.WriteString(diagnostic.ID)
			key.WriteByte(0)
			key.WriteString(diagnostic.ResourceFingerprint)
			key.WriteByte(0)
		}
		mu.Lock()
		changed := key.String() != last
		last = key.String()
		mu.Unlock()
		if changed {
			wake()
		}
	}
}
