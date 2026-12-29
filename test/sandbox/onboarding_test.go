//go:build sandbox

package sandbox

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSandboxOnboarding measures the two waits of a new agent: start until it
// shows up as pending (the address lookup no longer holds the registration
// up), and approval until the agent knows it was adopted (a status long-poll
// instead of a 5 s poll). A restarted agent that is already adopted skips the
// registration and goes straight on.
func TestSandboxOnboarding(t *testing.T) {
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	stack := startDryOrchestrator(t, bin, root)

	fqdn := "onboard.sandbox.test"
	args := []string{
		"-dry-run", "-orchestrator", stack.base, "-fqdn", fqdn,
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", filepath.Join(root, "onboard"),
	}
	start := time.Now()
	agent := startProcess(t, bin.agent, args)
	t.Cleanup(agent.stop)

	// Polled finer than waitFor (200 ms), since this wait is what is measured.
	var agentID string
	for deadline := time.Now().Add(15 * time.Second); agentID == ""; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("agent did not register:\n%s", agent.logTail(4000))
		}
		var agents []struct {
			ID     string `json:"id"`
			FQDN   string `json:"fqdn"`
			Status string `json:"status"`
		}
		stack.api.get("/api/v1/agents", &agents)
		for _, a := range agents {
			if a.FQDN == fqdn && a.Status == "pending" {
				agentID = a.ID
			}
		}
	}
	t.Logf("start -> registered (pending): %s", time.Since(start).Round(time.Millisecond))

	// The operator approves a moment later, while the agent holds its
	// long-poll.
	time.Sleep(2 * time.Second)
	adoptedAt := time.Now()
	stack.api.put("/api/v1/agents/"+agentID+"/adopt", map[string]any{
		"name": "onboard", "zone_ids": []string{stack.zone.ID},
	}, nil)
	var noticed time.Duration
	deadline := time.Now().Add(10 * time.Second)
	for {
		if strings.Contains(agent.logTail(1<<20), "Agent adopted (status: adopted)") {
			noticed = time.Since(adoptedAt)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent did not notice the adoption:\n%s", agent.logTail(4000))
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Logf("approved -> agent adopted: %s", noticed.Round(time.Millisecond))
	// Without the long-poll this is up to the 5 s poll interval. The bound
	// leaves CI room; locally it is a few milliseconds.
	if noticed > time.Second {
		t.Errorf("agent noticed the adoption after %s, want well under the 5 s poll", noticed)
	}
	if log := agent.logTail(1 << 20); strings.Contains(log, "checking every") {
		t.Errorf("agent fell back to polling against a current orchestrator:\n%s", log)
	}

	// A restart of the adopted agent asks the orchestrator first and does not
	// register (nor look up its address) again.
	agent.terminate(10 * time.Second)
	restart := startProcess(t, bin.agent, args)
	t.Cleanup(restart.stop)
	waitFor(t, 15*time.Second, func() bool {
		return strings.Contains(restart.logTail(1<<20), "Agent adopted (status: adopted)")
	})
	log := restart.logTail(1 << 20)
	if !strings.Contains(log, "Agent already known to the orchestrator (status: adopted)") || strings.Contains(log, "Registered agent") {
		t.Errorf("restarted adopted agent registered again:\n%s", log)
	}
}
