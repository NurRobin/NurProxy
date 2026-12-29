package proxywatch

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/health"
)

// fakeProcess is a proxy whose starts fail while failStarts is above zero.
type fakeProcess struct {
	running    bool
	failStarts int
	starts     int
	stops      int
}

func (p *fakeProcess) Start(context.Context) error {
	p.starts++
	if p.failStarts > 0 {
		p.failStarts--
		return errors.New("exec: caddy: not found")
	}
	p.running = true
	return nil
}
func (p *fakeProcess) Stop() error   { p.stops++; p.running = false; return nil }
func (p *fakeProcess) Running() bool { return p.running }

type fixture struct {
	sup        *Supervisor
	proc       *fakeProcess
	hs         *health.State
	clock      time.Time
	ensureErrs int // Ensure fails this many more times
	ups        int
	changes    int
	// reported is the proxy state a heartbeat sent by each OnChange would
	// carry, in order.
	reported []bool
}

func newFixture(running bool) *fixture {
	f := &fixture{proc: &fakeProcess{running: running}, hs: health.New(), clock: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	f.hs.SetCaddyRunning(running)
	f.sup = &Supervisor{
		Process: f.proc,
		Health:  f.hs,
		Ensure: func(context.Context) error {
			if f.ensureErrs > 0 {
				f.ensureErrs--
				return errors.New("listen tcp :443: bind: address already in use")
			}
			return nil
		},
		OnUp: func(context.Context) { f.ups++ },
		OnChange: func() {
			f.changes++
			running, _ := f.hs.Snapshot()
			f.reported = append(f.reported, running)
		},
		now: func() time.Time { return f.clock },
	}
	return f
}

func (f *fixture) tick(advance time.Duration) {
	f.clock = f.clock.Add(advance)
	f.sup.Tick(context.Background())
}

func TestBackoff(t *testing.T) {
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 60 * time.Second, 60 * time.Second}
	for i, w := range want {
		if got := backoff(i + 1); got != w {
			t.Errorf("backoff(%d) = %s, want %s", i+1, got, w)
		}
	}
}

func TestSupervisor_healthyProxyIsLeftAlone(t *testing.T) {
	f := newFixture(true)
	f.tick(CheckInterval)
	if f.proc.starts != 0 || f.sup.Status() != nil || f.changes != 0 {
		t.Fatalf("starts=%d status=%v changes=%d, want nothing", f.proc.starts, f.sup.Status(), f.changes)
	}
}

// A port conflict keeps the process up but the HTTP server unbound: every
// attempt runs Ensure again, the pause grows, and once the port is free the
// proxy comes back and the routes are put on it again.
func TestSupervisor_retriesBindWithBackoffUntilItWorks(t *testing.T) {
	f := newFixture(true)
	f.hs.SetCaddyRunning(false)
	f.ensureErrs = 3

	steps := []struct {
		advance      time.Duration
		wantAttempts int // 0 = no retry reported
		wantNextIn   time.Duration
		wantRunning  bool
	}{
		{advance: 0, wantAttempts: 1, wantNextIn: 10 * time.Second},
		{advance: 5 * time.Second, wantAttempts: 1, wantNextIn: 5 * time.Second}, // still waiting
		{advance: 5 * time.Second, wantAttempts: 2, wantNextIn: 20 * time.Second},
		{advance: 20 * time.Second, wantAttempts: 3, wantNextIn: 40 * time.Second},
		{advance: 40 * time.Second, wantAttempts: 0, wantRunning: true},
	}
	for i, st := range steps {
		f.tick(st.advance)
		status := f.sup.Status()
		running, lastErr := f.hs.Snapshot()
		if running != st.wantRunning {
			t.Fatalf("step %d: running = %v, want %v", i, running, st.wantRunning)
		}
		if st.wantAttempts == 0 {
			if status != nil || lastErr != "" {
				t.Fatalf("step %d: status = %+v, error = %q, want cleared", i, status, lastErr)
			}
			continue
		}
		if status == nil || status.Attempts != st.wantAttempts || status.NextAt.Sub(f.clock) != st.wantNextIn {
			t.Fatalf("step %d: status = %+v, want attempt %d, next in %s", i, status, st.wantAttempts, st.wantNextIn)
		}
		if status.LastError == "" || lastErr != status.LastError {
			t.Fatalf("step %d: last error %q, health %q", i, status.LastError, lastErr)
		}
	}
	if f.ups != 1 {
		t.Errorf("OnUp ran %d times, want once", f.ups)
	}
	if f.proc.starts != 0 {
		t.Errorf("a running process was started %d times", f.proc.starts)
	}
}

func TestSupervisor_restartsAnExitedProcess(t *testing.T) {
	f := newFixture(true)
	f.proc.running = false // crashed while reported as serving
	f.proc.failStarts = 1

	f.tick(CheckInterval)
	running, lastErr := f.hs.Snapshot()
	if running || lastErr == "" || f.sup.Status() == nil || f.sup.Status().Attempts != 1 {
		t.Fatalf("after the crash: running=%v error=%q status=%+v", running, lastErr, f.sup.Status())
	}
	f.tick(FirstBackoff)
	running, lastErr = f.hs.Snapshot()
	if !running || lastErr != "" || f.sup.Status() != nil || f.ups != 1 || f.proc.starts != 2 {
		t.Fatalf("after the restart: running=%v error=%q status=%+v ups=%d starts=%d", running, lastErr, f.sup.Status(), f.ups, f.proc.starts)
	}
}

func TestSupervisor_restartNow(t *testing.T) {
	tests := []struct {
		name       string
		running    bool
		wantStops  int
		wantStarts int
	}{
		{name: "a running proxy is stopped and started", running: true, wantStops: 1, wantStarts: 1},
		{name: "a stopped proxy is started without waiting", running: false, wantStarts: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(tc.running)
			if !tc.running {
				// One failed attempt, so a pause is running.
				f.proc.failStarts = 1
				f.tick(0)
				if f.sup.Status() == nil {
					t.Fatal("no retry state after a failed start")
				}
			}
			f.sup.RestartNow()
			f.tick(time.Second) // well inside the pause
			if running, _ := f.hs.Snapshot(); !running || f.sup.Status() != nil {
				t.Fatalf("running=%v status=%+v, want up", running, f.sup.Status())
			}
			if f.proc.stops != tc.wantStops || f.proc.starts != tc.wantStarts || f.ups != 1 {
				t.Errorf("stops=%d starts=%d ups=%d, want %d/%d/1", f.proc.stops, f.proc.starts, f.ups, tc.wantStops, tc.wantStarts)
			}
		})
	}
}

// In existing mode the bundled Caddy is stopped on purpose.
func TestSupervisor_inactiveModeNeverStarts(t *testing.T) {
	f := newFixture(false)
	f.sup.Active = func() bool { return false }
	f.sup.RestartNow()
	f.tick(time.Minute)
	if f.proc.starts != 0 || f.sup.Status() != nil {
		t.Fatalf("starts=%d status=%+v, want untouched", f.proc.starts, f.sup.Status())
	}
}

// A proxy that exits and comes back within one tick must still be reported as
// stopped: OnChange runs once for the stop, before the restart, and once for
// the start.
func TestSupervisor_reportsTheStopBeforeAQuickRestart(t *testing.T) {
	f := newFixture(true)
	f.tick(CheckInterval)
	f.proc.running = false // exited while reported as serving

	f.tick(CheckInterval)
	if f.proc.starts != 1 || f.ups != 1 {
		t.Fatalf("starts=%d ups=%d, want the restart in the same tick", f.proc.starts, f.ups)
	}
	if want := []bool{false, true}; !equalBools(f.reported, want) {
		t.Fatalf("reported %v, want %v", f.reported, want)
	}
}

// While starts keep failing, the stop is reported once and every further
// report comes from a start attempt, which the backoff spaces out.
func TestSupervisor_reportsTheStopOnceWhileRetrying(t *testing.T) {
	f := newFixture(true)
	f.proc.running = false
	f.proc.failStarts = 2

	f.tick(CheckInterval) // stop + attempt 1 fails
	f.tick(CheckInterval) // waiting
	f.tick(FirstBackoff)  // attempt 2 fails
	f.tick(CheckInterval) // waiting
	f.tick(backoff(2))    // attempt 3 starts it
	if want := []bool{false, false, false, true}; !equalBools(f.reported, want) {
		t.Fatalf("reported %v, want %v", f.reported, want)
	}
}

// A proxy that dies again right after each restart sends at most one stop
// report per DownReportInterval, so the orchestrator is not flooded with
// stop and start notifications.
func TestSupervisor_crashLoopReportsTheStopAtMostOncePerInterval(t *testing.T) {
	f := newFixture(true)
	downs := 0
	for elapsed := time.Duration(0); elapsed < 60*time.Second; elapsed += CheckInterval {
		f.proc.running = false
		before := len(f.reported)
		f.tick(CheckInterval)
		for _, r := range f.reported[before:] {
			if !r {
				downs++
			}
		}
	}
	if downs != 1 {
		t.Fatalf("%d stop reports within %s, want 1", downs, 60*time.Second)
	}
	f.proc.running = false
	f.tick(CheckInterval)
	if f.reported[len(f.reported)-2] {
		t.Fatalf("no stop report once %s passed: %v", DownReportInterval, f.reported)
	}
}

func equalBools(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
