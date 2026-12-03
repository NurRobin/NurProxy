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

// TestSandboxIPv6OnlyAgent (REQ-772): an agent that reports only an IPv6
// address gets an anchor with only AAAA, and its domain goes active on it.
// When the same host also reports an IPv4 (DS-Lite: the provider's shared
// gateway) and the operator sets the families to v6, the A record goes again.
// When the IPv6 disappears, three heartbeats reporting it as gone remove the
// AAAA record of the DDNS anchor.
func TestSandboxIPv6OnlyAgent(t *testing.T) {
	t.Parallel()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	stack, orch := startDryOrchestratorEnv(t, bin, root)

	const fqdn = "v6only.sandbox.test"
	ipFile := filepath.Join(root, "public-ip")
	writeIP := func(content string) {
		t.Helper()
		tmp := ipFile + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, ipFile); err != nil {
			t.Fatal(err)
		}
	}
	writeIP("v6=2001:db8::66\n")

	agent := startProcess(t, bin.agent, []string{
		"-dry-run", "-orchestrator", stack.base,
		"-fqdn", fqdn,
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", filepath.Join(root, "v6only"),
	}, "NP_DRY_RUN_PUBLIC_IP_FILE="+ipFile, "NP_DRY_RUN_HEARTBEAT_INTERVAL=1s")
	t.Cleanup(agent.stop)

	agentID := stack.adoptAgent(t, fqdn, "v6only")
	stack.api.put("/api/v1/agents/"+agentID, map[string]any{"dns_mode": "ddns"}, nil)

	type agentView struct {
		ID             string `json:"id"`
		PublicIP       string `json:"public_ip"`
		PublicIP6      string `json:"public_ip6"`
		AnchorFamilies string `json:"anchor_families"`
		DNSRecordID    string `json:"dns_record_id"`
		DNSRecordID6   string `json:"dns_record_id6"`
	}
	getAgent := func() agentView {
		var agents []agentView
		stack.api.get("/api/v1/agents", &agents)
		for _, a := range agents {
			if a.ID == agentID {
				return a
			}
		}
		t.Fatalf("agent %s not listed", agentID)
		return agentView{}
	}
	type auditEntry struct {
		Action  string `json:"action"`
		Details string `json:"details"`
	}
	auditFor := func() []auditEntry {
		var audit struct {
			Entries []auditEntry `json:"entries"`
		}
		stack.api.get("/api/v1/audit-log?entity_type=agent&entity_id="+agentID+"&limit=200", &audit)
		return audit.Entries
	}
	sawAudit := func(action, want string) bool {
		for _, e := range auditFor() {
			if e.Action == action && strings.Contains(e.Details, want) {
				return true
			}
		}
		return false
	}
	failf := func(format string, args ...any) {
		t.Helper()
		t.Fatalf(format+"\nagent:\n%s\norchestrator:\n%s", append(args, agent.logTail(30), orch.proc.logTail(60))...)
	}
	waitAudit := func(action, want string) {
		t.Helper()
		deadline := time.Now().Add(75 * time.Second)
		for !sawAudit(action, want) {
			if time.Now().After(deadline) {
				failf("no audit %s %q", action, want)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	// 1. Only IPv6: the anchor gets AAAA and no A.
	waitAudit("aaaa_record_created", fqdn+" -> 2001:db8::66")
	if a := getAgent(); a.PublicIP != "" || a.PublicIP6 != "2001:db8::66" || a.AnchorFamilies != "both" || a.DNSRecordID != "" || a.DNSRecordID6 == "" {
		failf("agent after the first pass = %+v", a)
	}
	if !logHasLine(orch.logs, "would create record", "type=AAAA", "name="+fqdn, "content=2001:db8::66") {
		failf("no AAAA anchor in the dry DNS store")
	}
	if logHasLine(orch.logs, "would create record", "type=A ", "name="+fqdn) {
		failf("an A record was created for the IPv6-only anchor")
	}

	// The domain on it goes active.
	var srv struct {
		ID string `json:"id"`
	}
	stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "app", "address": "10.0.0.5"}, &srv)
	var dom struct {
		ID int `json:"id"`
	}
	stack.api.post("/api/v1/domains", map[string]any{
		"subdomain": "v6app", "zone_id": stack.zone.ID, "server_id": srv.ID, "port": 8080, "ssl_mode": "central",
	}, &dom)
	stack.waitDomainActive(t, dom.ID)

	// 2. DS-Lite: the host also reports the provider gateway's IPv4. With
	// both families that gets an A record; switching to v6 removes it.
	writeIP("v4=192.0.2.44\nv6=2001:db8::66\n")
	waitAudit("a_record_created", fqdn+" -> 192.0.2.44")
	stack.api.put("/api/v1/agents/"+agentID, map[string]any{"anchor_families": "v6"}, nil)
	waitAudit("a_record_released", "anchor families are v6")
	waitAudit("a_record_deleted", fqdn)
	if a := getAgent(); a.AnchorFamilies != "v6" || a.DNSRecordID != "" || a.DNSRecordID6 == "" {
		failf("agent after switching to v6 = %+v", a)
	}
	if sawAudit("aaaa_record_released", "") {
		failf("the AAAA record was released with the A record")
	}

	// 3. The IPv6 disappears: after three beats reporting it as gone the
	// address is forgotten and the AAAA record of the DDNS anchor deleted.
	writeIP("v4=192.0.2.44\n")
	waitAudit("aaaa_record_released", "no IPv6 address any more")
	waitAudit("aaaa_record_deleted", fqdn)
	if a := getAgent(); a.PublicIP6 != "" || a.DNSRecordID6 != "" || a.DNSRecordID != "" {
		failf("agent after the IPv6 went away = %+v", a)
	}
}
