// Package health holds the agent's self-reported operational state. It is the
// single source of truth that the agent's components write to (e.g. the Caddy
// manager when a bind fails) and that the heartbeat reads from to report status
// to the orchestrator. This is what lets the agent stay connected and explain
// *why* it's degraded — instead of dying — when, say, ports 80/443 are taken.
package health

import (
	"sync"

	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// State is a concurrency-safe snapshot of the agent's health.
type State struct {
	mu           sync.RWMutex
	caddyRunning bool
	lastError    string
	// startupError is a problem found once at start that no later component
	// can fix (e.g. the agent API port is taken). SetError("") from the proxy
	// paths must not hide it, so it is kept apart from lastError.
	startupError string
	// proxyRefusal is a refused existing-mode switch at startup: the agent
	// then manages no proxy at all, while the paths that later report a
	// healthy proxy (SetError("")) cannot know that. It stays until a later
	// reconfigure swaps the backend and clears it.
	proxyRefusal string
	diagnostics  []recoverymodel.Diagnostic
}

// SetDiagnostics replaces the active structured diagnostic snapshot. Snapshot
// uses its highest-severity entry for the legacy last_error field.
func (s *State) SetDiagnostics(diagnostics []recoverymodel.Diagnostic) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.diagnostics = append([]recoverymodel.Diagnostic(nil), diagnostics...)
}

// New returns a State that starts out healthy (Caddy assumed running, no error).
func New() *State {
	return &State{caddyRunning: true}
}

// SetCaddyRunning records whether the embedded Caddy is currently serving.
func (s *State) SetCaddyRunning(running bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.caddyRunning = running
}

// SetError records the most recent operational error. An empty string clears it.
func (s *State) SetError(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastError = msg
}

// SetStartupError records a problem found at start that stays until the agent
// restarts. It is reported whenever no other error is active, so a later
// SetError("") from a healthy proxy does not hide it.
func (s *State) SetStartupError(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startupError = msg
}

// SetProxyRefusal records that the existing-mode switch at startup was
// refused, so the agent manages no proxy. Like a startup error it is reported
// whenever no other error is active; unlike one it is cleared (with "") by the
// next reconfigure that swaps the backend, even one whose permission probe
// failed.
func (s *State) SetProxyRefusal(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proxyRefusal = msg
}

// Snapshot returns the current Caddy state and last error together.
func (s *State) Snapshot() (caddyRunning bool, lastError string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	lastError = s.lastError
	if lastError == "" {
		lastError = s.proxyRefusal
	}
	if lastError == "" {
		lastError = s.startupError
	}
	best := -1
	for _, diagnostic := range s.diagnostics {
		priority := severityPriority(diagnostic.Severity)
		if priority > best {
			best = priority
			lastError = diagnostic.Summary
		}
	}
	return s.caddyRunning, lastError
}

func severityPriority(severity recoverymodel.Severity) int {
	switch severity {
	case recoverymodel.SeverityCritical:
		return 3
	case recoverymodel.SeverityError:
		return 2
	case recoverymodel.SeverityWarning:
		return 1
	case recoverymodel.SeverityInfo:
		return 0
	default:
		return -1
	}
}
