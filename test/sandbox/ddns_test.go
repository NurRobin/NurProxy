//go:build sandbox

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// logHasLine reports whether one line of the files contains every part.
func logHasLine(paths []string, parts ...string) bool {
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
	lines:
		for _, line := range strings.Split(string(data), "\n") {
			for _, part := range parts {
				if !strings.Contains(line, part) {
					continue lines
				}
			}
			return true
		}
	}
	return false
}

// TestSandboxDDNSFollowsAddressChange: a DDNS agent whose public address
// changes (NP_DRY_RUN_PUBLIC_IP_FILE) gets its anchor record moved within
// seconds, not at the next reconciler cycle, and the anchor carries the short
// DDNS TTL (60 s).
func TestSandboxDDNSFollowsAddressChange(t *testing.T) {
	t.Parallel()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	stack, orch := startDryOrchestratorEnv(t, bin, root)

	ipFile := filepath.Join(root, "public-ip")
	writeIP := func(content string) {
		t.Helper()
		// Write next to it and rename, so the agent never reads half a file.
		tmp := ipFile + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, ipFile); err != nil {
			t.Fatal(err)
		}
	}
	writeIP("v4=203.0.113.10\n")

	// A long heartbeat interval: only the address change itself may move
	// the record within the deadline.
	agent := startProcess(t, bin.agent, []string{
		"-dry-run", "-orchestrator", stack.base,
		"-fqdn", "dyn.sandbox.test",
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", filepath.Join(root, "dyn"),
	}, "NP_DRY_RUN_PUBLIC_IP_FILE="+ipFile, "NP_DRY_RUN_HEARTBEAT_INTERVAL=60s")
	t.Cleanup(agent.stop)

	var agentID string
	waitFor(t, 15*time.Second, func() bool {
		var agents []struct {
			ID       string `json:"id"`
			FQDN     string `json:"fqdn"`
			PublicIP string `json:"public_ip"`
		}
		stack.api.get("/api/v1/agents", &agents)
		for _, a := range agents {
			if a.FQDN == "dyn.sandbox.test" && a.PublicIP == "203.0.113.10" {
				agentID = a.ID
				return true
			}
		}
		return false
	})
	stack.api.put("/api/v1/agents/"+agentID+"/adopt", map[string]any{
		"name": "dyn", "zone_ids": []string{stack.zone.ID}, "dns_mode": "ddns",
	}, nil)

	sawAudit := func(action, want string) bool {
		var audit struct {
			Entries []struct {
				Action  string `json:"action"`
				Details string `json:"details"`
			} `json:"entries"`
		}
		stack.api.get("/api/v1/audit-log?limit=200", &audit)
		for _, e := range audit.Entries {
			if e.Action == action && strings.Contains(e.Details, want) {
				return true
			}
		}
		return false
	}
	waitFor(t, 75*time.Second, func() bool {
		return sawAudit("a_record_created", "dyn.sandbox.test -> 203.0.113.10")
	})
	if !logHasLine(orch.logs, "would create record", "name=dyn.sandbox.test", "content=203.0.113.10", "ttl=60") {
		t.Fatalf("anchor was not created with TTL 60:\n%s", orch.proc.logTail(40))
	}

	// The address changes: the agent notices the file, beats at once, and the
	// orchestrator moves the anchor right away.
	start := time.Now()
	writeIP("v4=203.0.113.20\n")
	deadline := start.Add(5 * time.Second)
	for !sawAudit("ddns_updated", "203.0.113.10 -> 203.0.113.20") {
		if time.Now().After(deadline) {
			t.Fatalf("anchor not updated within 5 s of the address change\nagent:\n%s\norchestrator:\n%s", agent.logTail(30), orch.proc.logTail(40))
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("anchor followed the address change in %s", time.Since(start).Round(10*time.Millisecond))
}
