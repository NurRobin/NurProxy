//go:build sandbox

package sandbox

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// TestSandboxNewCentralTLSDomainLeavesNoDiagnostic checks that a new
// central-TLS domain does not leave a "managed certificate file missing"
// finding behind on its agent. The agent inspects before it installs the
// pushed certificates, so a brand-new host used to be reported (and then
// auto-repaired) on every domain create.
func TestSandboxNewCentralTLSDomainLeavesNoDiagnostic(t *testing.T) {
	bin := buildBinaries(t, repoRoot(t))
	dataRoot := t.TempDir()
	stack := startDryOrchestrator(t, bin, dataRoot)

	agent := startProcess(t, bin.agent, []string{
		"-dry-run",
		"-orchestrator", stack.base,
		"-fqdn", "edge1.sandbox.test",
		"-api-port", fmt.Sprintf("%d", freePort(t)),
		"-data-dir", filepath.Join(dataRoot, "agent"),
	})
	defer agent.stop()
	agentID := stack.adoptAgent(t, "edge1.sandbox.test", "edge1")

	var server struct {
		ID string `json:"id"`
	}
	stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "app", "address": "10.0.0.5"}, &server)
	for _, sub := range []string{"grace-a", "grace-b"} {
		var domain struct {
			ID int `json:"id"`
		}
		stack.api.post("/api/v1/domains", map[string]any{
			"subdomain": sub, "zone_id": stack.zone.ID, "server_id": server.ID,
			"port": 8080, "ssl_mode": "central",
		}, &domain)
		stack.waitDomainActive(t, domain.ID)
	}

	// Give the agent a few more pushes and heartbeats to report anything.
	time.Sleep(8 * time.Second)
	var diagnostics []struct {
		Code string `json:"code"`
	}
	stack.api.get("/api/v1/agents/"+agentID+"/diagnostics?include_resolved=true&resolved_limit=100", &diagnostics)
	for _, d := range diagnostics {
		if d.Code == "managed_cert_file_missing" {
			t.Fatalf("new central-TLS domains left a %s diagnostic: %+v\nagent log:\n%s", d.Code, diagnostics, agent.logTail(40))
		}
	}
}
