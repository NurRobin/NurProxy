package recoverycontrol

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

func TestLoopDelay(t *testing.T) {
	start := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		supported bool
		awaiting  bool
		elapsed   time.Duration
		want      time.Duration
	}{
		{"old orchestrator polls", false, false, 0, DefaultPollInterval},
		{"old orchestrator polls while awaiting", false, true, time.Hour, DefaultPollInterval},
		{"idle with wake falls back", true, false, 0, DefaultFallbackInterval},
		{"awaiting operator polls fast", true, true, 9 * time.Minute, DefaultPollInterval},
		{"fast window ends", true, true, DefaultFastWindow, DefaultFallbackInterval},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := NewLoop(func() bool { return tt.supported })
			if got := l.delay(tt.awaiting, start, start.Add(tt.elapsed)); got != tt.want {
				t.Fatalf("delay = %s, want %s", got, tt.want)
			}
		})
	}
	if got := (&Loop{Poll: time.Second, Fallback: time.Minute}).delay(false, start, start); got != time.Second {
		t.Fatalf("nil WakeSupported must poll, got %s", got)
	}
}

func TestLoopRun(t *testing.T) {
	tests := []struct {
		name      string
		supported bool
		poll      time.Duration
		fallback  time.Duration
		awaiting  bool
		wake      bool
		window    time.Duration
		minRuns   int32
		maxRuns   int32
	}{
		// With wake support and nothing pending only the first run happens.
		{name: "idle runs once", supported: true, poll: time.Millisecond, fallback: time.Hour, window: 300 * time.Millisecond, minRuns: 1, maxRuns: 1},
		// A wake-up runs it again at once.
		{name: "wake runs again", supported: true, poll: time.Hour, fallback: time.Hour, wake: true, window: 300 * time.Millisecond, minRuns: 2, maxRuns: 2},
		// Without wake support it keeps polling.
		{name: "old orchestrator polls", supported: false, poll: 10 * time.Millisecond, fallback: time.Hour, window: 300 * time.Millisecond, minRuns: 3, maxRuns: 40},
		// A plan waiting for the operator is polled fast.
		{name: "awaiting polls fast", supported: true, poll: 10 * time.Millisecond, fallback: time.Hour, awaiting: true, window: 300 * time.Millisecond, minRuns: 3, maxRuns: 40},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := NewLoop(func() bool { return tt.supported })
			l.Poll, l.Fallback = tt.poll, tt.fallback
			ctx, cancel := context.WithCancel(context.Background())
			var runs atomic.Int32
			first := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				l.Run(ctx, func(context.Context) bool {
					if runs.Add(1) == 1 {
						close(first)
					}
					return tt.awaiting
				})
			}()
			<-first
			if tt.wake {
				l.Wake()
			}
			time.Sleep(tt.window)
			cancel()
			<-done
			if got := runs.Load(); got < tt.minRuns || got > tt.maxRuns {
				t.Fatalf("runs = %d, want %d..%d", got, tt.minRuns, tt.maxRuns)
			}
		})
	}
}

func TestLoopWakeCollapses(t *testing.T) {
	l := NewLoop(nil)
	l.Wake()
	l.Wake()
	if len(l.wake) != 1 {
		t.Fatalf("pending wake-ups = %d, want 1", len(l.wake))
	}
}

func TestWakeOnHardChange(t *testing.T) {
	hard := hardDiagnostic()
	moved := hard
	moved.ResourceFingerprint = strings.Repeat("c", 64)
	soft := hard
	soft.ID, soft.HardChange = "diagnostic-soft", false
	repeat := hard
	repeat.Occurrences = 5

	tests := []struct {
		name  string
		steps [][]recoverymodel.Diagnostic
		wakes int
	}{
		{"nothing hard never wakes", [][]recoverymodel.Diagnostic{{}, {soft}, {soft}}, 0},
		{"new hard diagnostic wakes once", [][]recoverymodel.Diagnostic{{hard}, {repeat}, {hard, soft}}, 1},
		{"changed fingerprint wakes", [][]recoverymodel.Diagnostic{{hard}, {moved}}, 2},
		{"cleared diagnostic wakes", [][]recoverymodel.Diagnostic{{hard}, {}}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wakes := 0
			notify := WakeOnHardChange(func() { wakes++ })
			for _, step := range tt.steps {
				notify(step)
			}
			if wakes != tt.wakes {
				t.Fatalf("wakes = %d, want %d", wakes, tt.wakes)
			}
		})
	}
}
