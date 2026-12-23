//go:build sandbox

package sandbox

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSandboxFailover drives multi-agent failover (#74) through the dry
// stack: a domain on edge1 with a backup server on edge2. Stopping edge1
// moves the CNAME to edge2, restarting it moves the record back after the
// failback delay. Timings are shortened through the settings API.
func TestSandboxFailover(t *testing.T) {
	sandboxFailover(t, "5", true)
}

// TestSandboxFailoverTimer runs the failover with a reconcile interval far
// above the offline timeout: the switch must follow the agent's offline
// deadline (REQ-777), not the next cycle.
func TestSandboxFailoverTimer(t *testing.T) {
	sandboxFailover(t, "60", false)
}

// sandboxOfflineTimeout and sandboxFailoverSlack bound how long after the
// primary stops the CNAME may move: the offline timeout (failover_grace is 0)
// plus a few seconds for the pass and the polling.
const (
	sandboxOfflineTimeout = 30 * time.Second
	sandboxFailoverSlack  = 10 * time.Second
)

// sandboxFailover runs the scenario with reconciler_interval set to interval
// seconds. The failback half runs only with failback set.
func sandboxFailover(t *testing.T, interval string, failback bool) {
	root := repoRoot(t)
	bin := buildBinaries(t, root)
	orchPort := freePort(t)
	dataRoot := t.TempDir()
	base := fmt.Sprintf("http://127.0.0.1:%d", orchPort)
	orchArgs := []string{"-port", fmt.Sprintf("%d", orchPort), "-data-dir", filepath.Join(dataRoot, "orch")}

	orch := startProcess(t, bin.orch, orchArgs, "NP_DRY_RUN=true")
	waitFor(t, 60*time.Second, func() bool { return httpOK(base + "/api/v1/health") })

	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	setupAdmin(t, cli, base, filepath.Join(dataRoot, "orch"))
	var keyResp struct {
		APIKey string `json:"api_key"`
	}
	postJSON(t, cli, base+"/api/v1/api-keys", map[string]string{"name": "sandbox"}, &keyResp)
	api := &apiClient{base: base, key: keyResp.APIKey, t: t}

	// Short timings. The reconcile interval is read when the orchestrator
	// starts, so it restarts once with them in place.
	for key, value := range map[string]string{
		"reconciler_interval":     interval,
		"agent_offline_timeout":   fmt.Sprintf("%d", int(sandboxOfflineTimeout.Seconds())), // above the 20 s stream keepalive
		"failover_grace":          "0",
		"failover_failback_delay": "10",
		"failover_settle":         "10",
	} {
		api.put("/api/v1/settings/"+key, map[string]string{"value": value}, nil)
	}
	orch.stop()
	orch = startProcess(t, bin.orch, orchArgs, "NP_DRY_RUN=true")
	defer func() { orch.stop() }()
	waitFor(t, 60*time.Second, func() bool { return httpOK(base + "/api/v1/health") })

	var prov struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/providers", map[string]any{
		"type": "cloudflare", "name": "CF-dry",
		"config": map[string]string{"api_token": "dummy-dry-token"},
	}, &prov)
	var zone struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/zones", map[string]string{"provider_id": prov.ID, "name": "sandbox.test"}, &zone)

	// Agents beat well inside the offline timeout. At the default 30 s beat
	// a healthy backup that started with the primary runs out at the same
	// moment as the stopped primary, and the domain goes all-down instead of
	// failing over.
	startAgent := func(n int) *process {
		return startProcess(t, bin.agent, []string{
			"-dry-run", "-orchestrator", base,
			"-fqdn", fmt.Sprintf("edge%d.sandbox.test", n),
			"-api-port", fmt.Sprintf("%d", freePort(t)),
			"-data-dir", filepath.Join(dataRoot, fmt.Sprintf("agent%d", n)),
		}, "NP_DRY_RUN_HEARTBEAT_INTERVAL=5s")
	}
	adopt := func(n int) string {
		fqdn := fmt.Sprintf("edge%d.sandbox.test", n)
		var id string
		waitFor(t, 15*time.Second, func() bool {
			var agents []struct {
				ID   string `json:"id"`
				FQDN string `json:"fqdn"`
			}
			api.get("/api/v1/agents", &agents)
			for _, a := range agents {
				if a.FQDN == fqdn {
					id = a.ID
					return true
				}
			}
			return false
		})
		api.put("/api/v1/agents/"+id+"/adopt", map[string]any{"name": fmt.Sprintf("edge%d", n), "zone_ids": []string{zone.ID}}, nil)
		return id
	}
	agent1 := startAgent(1)
	defer func() { agent1.stop() }()
	agent1ID := adopt(1)
	agent2 := startAgent(2)
	defer agent2.stop()
	agent2ID := adopt(2)

	var srv1, srv2 struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/agents/"+agent1ID+"/servers", map[string]string{"name": "app-a", "address": "10.0.0.5"}, &srv1)
	api.post("/api/v1/agents/"+agent2ID+"/servers", map[string]string{"name": "app-b", "address": "10.0.0.6"}, &srv2)
	var domain struct {
		ID int64 `json:"id"`
	}
	api.post("/api/v1/domains", map[string]any{
		"subdomain": "ha", "zone_id": zone.ID, "server_id": srv1.ID, "port": 8080, "ssl_mode": "central",
	}, &domain)
	api.put(fmt.Sprintf("/api/v1/domains/%d/backups", domain.ID), map[string]any{"server_ids": []string{srv2.ID}}, nil)

	type failoverStatus struct {
		ActiveServerID string `json:"active_server_id"`
		Switches       int    `json:"switches"`
		Candidates     []struct {
			ServerID string `json:"server_id"`
			Healthy  bool   `json:"healthy"`
		} `json:"candidates"`
	}
	status := func() failoverStatus {
		var st failoverStatus
		api.get(fmt.Sprintf("/api/v1/domains/%d/failover", domain.ID), &st)
		return st
	}
	// sawAudit reports whether the audit log has an entry with action whose
	// details contain want.
	sawAudit := func(action, want string) bool {
		var audit struct {
			Entries []struct {
				Action  string `json:"action"`
				Details string `json:"details"`
			} `json:"entries"`
		}
		api.get("/api/v1/audit-log?limit=200", &audit)
		for _, e := range audit.Entries {
			if e.Action == action && strings.Contains(e.Details, want) {
				return true
			}
		}
		return false
	}

	// Converged: the CNAME points at edge1, and edge2 holds the standby route.
	waitFor(t, 60*time.Second, func() bool {
		var d struct {
			DNSRecordID string `json:"dns_record_id"`
		}
		api.get(fmt.Sprintf("/api/v1/domains/%d", domain.ID), &d)
		return d.DNSRecordID != "" && sawAudit("dns_created", "ha.sandbox.test -> edge1.sandbox.test")
	})
	if st := status(); st.ActiveServerID != srv1.ID || len(st.Candidates) != 2 {
		t.Fatalf("before failover: %+v", st)
	}
	waitFor(t, 45*time.Second, func() bool {
		var arts []struct {
			ID      string `json:"id"`
			AgentID string `json:"agent_id"`
		}
		api.get("/api/v1/artifacts?agent_id="+agent2ID, &arts)
		for _, a := range arts {
			if a.AgentID == agent2ID && strings.HasPrefix(a.ID, fmt.Sprintf("dom-%d-sb-", domain.ID)) {
				return true
			}
		}
		return false
	})

	// Both candidates must be healthy, so the backup is able to take over
	// (standby route acknowledged with its certificate, heartbeat seen). The
	// start-up settle period (failover_settle, 10 s) is not waited for here:
	// the status reports settling only for an unhealthy target, and the
	// settle period ends long before the offline timeout below runs out.
	waitFor(t, 60*time.Second, func() bool {
		st := status()
		if len(st.Candidates) != 2 {
			return false
		}
		for _, c := range st.Candidates {
			if !c.Healthy {
				return false
			}
		}
		return true
	})

	// Primary down: after the offline timeout the record moves to edge2. The
	// wait allows a full cycle on top, so a late switch is measured and
	// reported rather than timing out.
	agent1.stop()
	stopped := time.Now()
	waitFor(t, 2*time.Minute, func() bool {
		return status().ActiveServerID == srv2.ID && sawAudit("dns_updated", "edge1.sandbox.test -> edge2.sandbox.test")
	})
	took := time.Since(stopped).Round(100 * time.Millisecond)
	t.Logf("reconciler_interval=%ss: CNAME moved to edge2 %s after edge1 stopped (offline timeout %s)", interval, took, sandboxOfflineTimeout)
	if limit := sandboxOfflineTimeout + sandboxFailoverSlack; took > limit {
		t.Fatalf("failover took %s, want at most %s", took, limit)
	}
	if !sawAudit("failover", "edge2.sandbox.test") {
		t.Fatal("no failover audit entry")
	}
	if !failback {
		return
	}

	// Primary back: after the failback delay the record returns to edge1.
	agent1 = startAgent(1)
	waitFor(t, 60*time.Second, func() bool {
		return status().ActiveServerID == srv1.ID && sawAudit("dns_updated", "edge2.sandbox.test -> edge1.sandbox.test")
	})
	if !sawAudit("failback", "edge1.sandbox.test") {
		t.Fatal("no failback audit entry")
	}
	if st := status(); st.Switches != 2 {
		t.Fatalf("switches = %d, want 2", st.Switches)
	}
}
