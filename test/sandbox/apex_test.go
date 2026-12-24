//go:build sandbox

package sandbox

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSandboxApexAddressRecords drives an apex domain on a DNS provider
// without CNAME flattening (the dry stack's fakedns, REQ-778) through the
// whole stack: the apex gets an A record with the primary agent's address
// instead of a CNAME, the record follows an address change of the agent
// (NP_DRY_RUN_PUBLIC_IP_FILE; the agent runs in DDNS mode, since a static
// agent's new address moves no record) and a failover to the backup agent,
// and it is deleted with the domain.
func TestSandboxApexAddressRecords(t *testing.T) {
	t.Parallel()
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

	// Short failover timings, as in TestSandboxFailover; the interval is
	// read at start, so the orchestrator restarts once with them.
	for key, value := range map[string]string{
		"reconciler_interval":     "5",
		"agent_offline_timeout":   fmt.Sprintf("%d", int(sandboxOfflineTimeout.Seconds())),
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
		"type": "fakedns", "name": "Plain DNS",
		"config": map[string]string{"server": "ns1.apex.test:53", "key_name": "nurproxy.", "secret": "sandbox"},
	}, &prov)
	var zone struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/zones", map[string]string{"provider_id": prov.ID, "name": "apex.test"}, &zone)

	writeIP := func(path, content string) {
		t.Helper()
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	startAgent := func(n int, ip string) (*process, string) {
		ipFile := filepath.Join(dataRoot, fmt.Sprintf("ip%d", n))
		writeIP(ipFile, "v4="+ip+"\n")
		p := startProcess(t, bin.agent, []string{
			"-dry-run", "-orchestrator", base,
			"-fqdn", fmt.Sprintf("edge%d.apex.test", n),
			"-api-port", fmt.Sprintf("%d", freePort(t)),
			"-data-dir", filepath.Join(dataRoot, fmt.Sprintf("agent%d", n)),
		}, "NP_DRY_RUN_PUBLIC_IP_FILE="+ipFile, "NP_DRY_RUN_HEARTBEAT_INTERVAL=5s")
		return p, ipFile
	}
	adopt := func(n int, ip, mode string) string {
		fqdn := fmt.Sprintf("edge%d.apex.test", n)
		var id string
		waitFor(t, 20*time.Second, func() bool {
			var agents []struct {
				ID       string `json:"id"`
				FQDN     string `json:"fqdn"`
				PublicIP string `json:"public_ip"`
			}
			api.get("/api/v1/agents", &agents)
			for _, a := range agents {
				if a.FQDN == fqdn && a.PublicIP == ip {
					id = a.ID
					return true
				}
			}
			return false
		})
		api.put("/api/v1/agents/"+id+"/adopt", map[string]any{"name": fmt.Sprintf("edge%d", n), "zone_ids": []string{zone.ID}, "dns_mode": mode}, nil)
		return id
	}
	agent1, ipFile1 := startAgent(1, "203.0.113.41")
	defer func() { agent1.stop() }()
	agent1ID := adopt(1, "203.0.113.41", "ddns")
	agent2, _ := startAgent(2, "203.0.113.42")
	defer agent2.stop()
	agent2ID := adopt(2, "203.0.113.42", "static")

	var srv1, srv2 struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/agents/"+agent1ID+"/servers", map[string]string{"name": "site-a", "address": "10.0.0.5"}, &srv1)
	api.post("/api/v1/agents/"+agent2ID+"/servers", map[string]string{"name": "site-b", "address": "10.0.0.6"}, &srv2)
	var domain struct {
		ID int64 `json:"id"`
	}
	api.post("/api/v1/domains", map[string]any{
		"subdomain": "@", "zone_id": zone.ID, "server_id": srv1.ID, "port": 8080, "ssl_mode": "off",
	}, &domain)
	api.put(fmt.Sprintf("/api/v1/domains/%d/backups", domain.ID), map[string]any{"server_ids": []string{srv2.ID}}, nil)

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
	type apexView struct {
		DNSRecordID string `json:"dns_record_id"`
		DNSError    string `json:"dns_error"`
		ApexRecords []struct {
			Type     string `json:"type"`
			RecordID string `json:"record_id"`
			Managed  bool   `json:"managed"`
		} `json:"apex_records"`
	}
	view := func() apexView {
		var v apexView
		api.get(fmt.Sprintf("/api/v1/domains/%d", domain.ID), &v)
		return v
	}

	// --- create: an A record with edge1's address, no CNAME.
	waitFor(t, 60*time.Second, func() bool { return sawAudit("dns_created", "created A apex.test -> 203.0.113.41") })
	if v := view(); v.DNSRecordID != "" || len(v.ApexRecords) != 1 || v.ApexRecords[0].Type != "A" || !v.ApexRecords[0].Managed {
		t.Fatalf("apex domain after create = %+v, want one managed A record and no CNAME", v)
	}
	if !logHasLine([]string{orch.logPath}, "would create record", "name=apex.test", "content=203.0.113.41") {
		t.Fatalf("no provider create for the apex A record:\n%s", orch.logTail(40))
	}

	// --- address change: the record follows within seconds.
	start := time.Now()
	writeIP(ipFile1, "v4=203.0.113.51\n")
	waitFor(t, 20*time.Second, func() bool { return sawAudit("dns_updated", "updated A apex.test: 203.0.113.41 -> 203.0.113.51") })
	t.Logf("apex A followed the address change in %s", time.Since(start).Round(10*time.Millisecond))

	// --- failover: edge1 stops, the apex moves to edge2's address.
	waitFor(t, 60*time.Second, func() bool {
		var st struct {
			Candidates []struct {
				Healthy bool `json:"healthy"`
			} `json:"candidates"`
		}
		api.get(fmt.Sprintf("/api/v1/domains/%d/failover", domain.ID), &st)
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
	agent1.stop()
	stopped := time.Now()
	waitFor(t, 2*time.Minute, func() bool { return sawAudit("dns_updated", "updated A apex.test: 203.0.113.51 -> 203.0.113.42") })
	t.Logf("apex A moved to edge2 %s after edge1 stopped", time.Since(stopped).Round(100*time.Millisecond))
	if v := view(); v.DNSError != "" || len(v.ApexRecords) != 1 {
		t.Fatalf("apex domain after failover = %+v", v)
	}

	// --- delete: the record NurProxy created goes with the domain.
	api.del(fmt.Sprintf("/api/v1/domains/%d", domain.ID))
	waitFor(t, 60*time.Second, func() bool { return sawAudit("dns_deleted", "deleted A record") })
}
