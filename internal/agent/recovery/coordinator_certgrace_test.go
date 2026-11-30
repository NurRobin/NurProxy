package recovery

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// certGraceFixture is a coordinator whose backend reports a missing cert bundle
// for host while bundleMissing is true, with a clock the test moves by hand.
func certGraceFixture(t *testing.T, host string) (*Coordinator, *coordinatorBackend, *time.Time, proxy.RecoveryCandidate) {
	t.Helper()
	root := t.TempDir()
	managed := filepath.Join(root, "managed")
	if err := os.Mkdir(managed, 0o700); err != nil {
		t.Fatal(err)
	}
	identity, err := proxy.CaptureRecoveryPath(filepath.Join(managed, host+".crt"))
	if err != nil {
		t.Fatal(err)
	}
	candidate := proxy.NewRecoveryCandidate(recoverymodel.ActionRematerializeCertBundle, host, identity)
	backend := &coordinatorBackend{}
	store, err := NewSnapshotStore(filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	guard, err := NewPathGuard(managed)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	c := NewCoordinator("agent-1", backend, store, NewBreaker(), &collectingReporter{}, guard, func() time.Time { return now })
	c.SetDesired(func() DesiredState {
		return DesiredState{Recovery: proxy.RecoveryDesired{KeepCertHosts: []string{host}}}
	})
	return c, backend, &now, candidate
}

// graceStep is one inspection: how far the clock moved before it and whether
// the bundle is missing on disk at that moment.
type graceStep struct {
	advance time.Duration
	missing bool
}

func TestCoordinatorCertBundleMissingGrace(t *testing.T) {
	const host = "new.example.test"
	tests := []struct {
		name     string
		steps    []graceStep
		wantLast int // diagnostics reported by the last inspection
	}{
		{
			name:     "first install in flight is not reported",
			steps:    []graceStep{{0, true}},
			wantLast: 0,
		},
		{
			name:     "installed right after the push leaves nothing behind",
			steps:    []graceStep{{0, true}, {time.Second, false}},
			wantLast: 0,
		},
		{
			name:     "still missing after the grace window is reported",
			steps:    []graceStep{{0, true}, {time.Second, true}, {certInstallGrace, true}},
			wantLast: 1,
		},
		{
			name:     "bundle lost after it was installed is reported at once",
			steps:    []graceStep{{0, false}, {time.Second, true}},
			wantLast: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, backend, now, candidate := certGraceFixture(t, host)
			var got []recoverymodel.Diagnostic
			for _, step := range tt.steps {
				*now = now.Add(step.advance)
				backend.candidates = nil
				if step.missing {
					backend.candidates = []proxy.RecoveryCandidate{candidate}
				}
				var err error
				got, err = c.Inspect(context.Background())
				if err != nil {
					t.Fatal(err)
				}
			}
			if len(got) != tt.wantLast {
				t.Fatalf("last inspection reported %d diagnostics, want %d: %+v", len(got), tt.wantLast, got)
			}
			if active := c.ActiveDiagnostics(); len(active) != tt.wantLast {
				t.Fatalf("active diagnostics = %d, want %d", len(active), tt.wantLast)
			}
		})
	}
}

func TestCoordinatorCertGraceRestartsWhenHostIsReAdded(t *testing.T) {
	const host = "again.example.test"
	c, backend, now, candidate := certGraceFixture(t, host)
	backend.candidates = nil
	if _, err := c.Inspect(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The host is removed from the desired set, then added back later: its
	// bundle is a fresh first install again.
	c.SetDesired(func() DesiredState { return DesiredState{} })
	if _, err := c.Inspect(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.SetDesired(func() DesiredState {
		return DesiredState{Recovery: proxy.RecoveryDesired{KeepCertHosts: []string{host}}}
	})
	*now = now.Add(time.Hour)
	backend.candidates = []proxy.RecoveryCandidate{candidate}
	got, err := c.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("re-added host reported as missing during its first install: %+v", got)
	}
}
