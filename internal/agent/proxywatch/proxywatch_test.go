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
		OnUp:     func(context.Context) { f.ups++ },
		OnChange: func() { f.changes++ },
		now:      func() time.Time { return f.clock },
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
