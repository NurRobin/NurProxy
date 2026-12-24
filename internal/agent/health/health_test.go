package health

import (
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

func TestState_New_startsHealthy(t *testing.T) {
	running, lastErr := New().Snapshot()
	if !running || lastErr != "" {
		t.Fatalf("New() snapshot = (%v, %q), want (true, \"\")", running, lastErr)
	}
}

func TestState_SetAndSnapshot(t *testing.T) {
	s := New()
	s.SetCaddyRunning(false)
	s.SetError("ports 80/443 in use")
	if running, lastErr := s.Snapshot(); running || lastErr != "ports 80/443 in use" {
		t.Fatalf("snapshot = (%v, %q), want (false, set)", running, lastErr)
	}

	// An empty string clears the error; Caddy can recover independently.
	s.SetError("")
	s.SetCaddyRunning(true)
	if running, lastErr := s.Snapshot(); !running || lastErr != "" {
		t.Fatalf("snapshot after clear = (%v, %q), want (true, \"\")", running, lastErr)
	}
}

// Run with -race: concurrent writers and readers must not data-race.
func TestState_concurrentAccess(t *testing.T) {
	s := New()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			s.SetCaddyRunning(n%2 == 0)
			s.SetError("e")
		}(i)
		go func() {
			defer wg.Done()
			_, _ = s.Snapshot()
		}()
	}
	wg.Wait()
}

func TestStateDerivesLastErrorFromHighestSeverityActiveDiagnostic(t *testing.T) {
	s := New()
	s.SetError("legacy error")
	now := time.Now().UTC()
	s.SetDiagnostics([]recoverymodel.Diagnostic{
		{ID: "warning", Code: recoverymodel.CodeManagedStaleTemp, Subsystem: "proxy", Severity: recoverymodel.SeverityWarning, Ownership: recoverymodel.OwnershipNurProxy, Summary: "stale temp", ResourceFingerprint: "fp-warning", ProposedAction: recoverymodel.ActionRemoveManagedTemp, AutoRepairEligible: true, FirstSeenAt: now, LastSeenAt: now, Occurrences: 1},
		{ID: "critical", Code: recoverymodel.CodeUnknownProxyError, Subsystem: "proxy", Severity: recoverymodel.SeverityCritical, Ownership: recoverymodel.OwnershipUnknown, Summary: "proxy unsafe", ResourceFingerprint: "fp-critical", FirstSeenAt: now, LastSeenAt: now, Occurrences: 1},
	})
	_, lastErr := s.Snapshot()
	if lastErr != "proxy unsafe" {
		t.Fatalf("last_error=%q", lastErr)
	}
	s.SetDiagnostics(nil)
	_, lastErr = s.Snapshot()
	if lastErr != "legacy error" {
		t.Fatalf("legacy fallback=%q", lastErr)
	}
}

// A startup error (the agent API port was taken) must survive the proxy paths
// clearing their own error, and step back while a newer error is active.
func TestStateStartupErrorSurvivesClear(t *testing.T) {
	s := New()
	s.SetStartupError("agent API cannot listen on 127.0.0.1:8780")
	s.SetError("")
	if _, lastErr := s.Snapshot(); lastErr != "agent API cannot listen on 127.0.0.1:8780" {
		t.Fatalf("after SetError(\"\"): %q, want the startup error", lastErr)
	}
	s.SetError("Caddy could not bind :80/:443")
	if _, lastErr := s.Snapshot(); lastErr != "Caddy could not bind :80/:443" {
		t.Fatalf("active error hidden by the startup error: %q", lastErr)
	}
	s.SetError("")
	if _, lastErr := s.Snapshot(); lastErr != "agent API cannot listen on 127.0.0.1:8780" {
		t.Fatalf("startup error lost after the active one cleared: %q", lastErr)
	}
}

func TestStateProxyRefusalOutlastsSetErrorUntilCleared(t *testing.T) {
	s := New()
	s.SetStartupError("api port taken")
	s.SetProxyRefusal("switch refused")
	s.SetError("transient")
	if _, msg := s.Snapshot(); msg != "transient" {
		t.Fatalf("snapshot = %q, want the active error first", msg)
	}
	s.SetError("")
	if _, msg := s.Snapshot(); msg != "switch refused" {
		t.Fatalf("snapshot after SetError(\"\") = %q, want the refusal", msg)
	}
	s.SetProxyRefusal("")
	if _, msg := s.Snapshot(); msg != "api port taken" {
		t.Fatalf("snapshot after clearing the refusal = %q, want the startup error", msg)
	}
}
