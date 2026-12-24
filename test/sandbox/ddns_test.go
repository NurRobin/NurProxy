//go:build sandbox

package sandbox

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider/hetzner"
	"github.com/NurRobin/NurProxy/internal/provider/hetzner/hetznerfake"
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

// TestSandboxDDNSOnRecordSetProvider: on a provider with record sets, where a
// record's id changes with its content, the anchor follows the second address
// change as well as the first, and deleting the agent deletes it. It runs the
// real Hetzner provider against the in-process fake.
func TestSandboxDDNSOnRecordSetProvider(t *testing.T) {
	t.Parallel()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()

	fake := hetznerfake.New(hetznerCredential)
	fake.AddZone("dyn.test", "primary")
	srv := fake.Start()
	t.Cleanup(srv.Close)

	port := freePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	orch := &orchProcess{
		t: t, bin: bin.orch, base: base,
		args: []string{"-port", fmt.Sprint(port), "-data-dir", filepath.Join(root, "orch")},
		env:  []string{"NP_ACME_DRY_RUN=true", hetzner.BaseURLEnv + "=" + srv.URL},
	}
	orch.start()
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	setupAdmin(t, cli, base, filepath.Join(root, "orch"))
	var key struct {
		APIKey string `json:"api_key"`
	}
	postJSON(t, cli, base+"/api/v1/api-keys", map[string]string{"name": "sandbox"}, &key)
	api := &apiClient{base: base, key: key.APIKey, t: t}
	var prov struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/providers", map[string]any{
		"type": "hetzner", "name": "Hetzner", "config": map[string]string{"api_token": hetznerCredential},
	}, &prov)
	var check struct {
		Zones []struct {
			ID string `json:"id"`
		} `json:"zones"`
	}
	api.post("/api/v1/providers/"+prov.ID+"/test", nil, &check)
	if len(check.Zones) != 1 {
		t.Fatalf("zones = %+v, want one", check.Zones)
	}
	var zone struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/zones", map[string]string{"provider_id": prov.ID, "external_id": check.Zones[0].ID, "name": "dyn.test"}, &zone)

	ipFile := filepath.Join(root, "public-ip")
	writeIP := func(ip string) {
		t.Helper()
		tmp := ipFile + ".tmp"
		if err := os.WriteFile(tmp, []byte("v4="+ip+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, ipFile); err != nil {
			t.Fatal(err)
		}
	}
	writeIP("203.0.113.10")
	agent := startProcess(t, bin.agent, []string{
		"-dry-run", "-orchestrator", base,
		"-fqdn", "edge.dyn.test",
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", filepath.Join(root, "agent"),
	}, "NP_DRY_RUN_PUBLIC_IP_FILE="+ipFile, "NP_DRY_RUN_HEARTBEAT_INTERVAL=5s")
	t.Cleanup(agent.stop)

	var agentID string
	waitFor(t, 20*time.Second, func() bool {
		var agents []struct {
			ID       string `json:"id"`
			PublicIP string `json:"public_ip"`
		}
		api.get("/api/v1/agents", &agents)
		if len(agents) != 1 || agents[0].PublicIP == "" {
			return false
		}
		agentID = agents[0].ID
		return true
	})
	api.put("/api/v1/agents/"+agentID+"/adopt", map[string]any{
		"name": "edge", "zone_ids": []string{zone.ID}, "dns_mode": "ddns",
	}, nil)

	for i, ip := range []string{"203.0.113.10", "203.0.113.20", "203.0.113.30"} {
		if i > 0 {
			writeIP(ip)
		}
		deadline := time.Now().Add(75 * time.Second)
		for {
			got, _, _ := fake.RRSet("dyn.test", "edge", "A")
			if slices.Equal(got, []string{ip}) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("anchor = %v, want %s\n%s", got, ip, orch.proc.logTail(30))
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	api.del("/api/v1/agents/" + agentID)
	waitFor(t, 75*time.Second, func() bool {
		_, _, ok := fake.RRSet("dyn.test", "edge", "A")
		return !ok
	})
}
