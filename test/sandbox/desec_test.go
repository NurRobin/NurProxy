//go:build sandbox

package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider/desec/desectest"
)

// TestSandboxDeSEC runs the real deSEC provider code against the deSEC fake:
// the orchestrator has mock ACME but real DNS, pointed at the fake through
// NP_DNS_API_BASE_DESEC. A provider and zone are connected, a DDNS agent's
// anchor and a domain's CNAME land in the fake with deSEC's minimum TTL, the
// DNS-01 TXT value is written and removed again, and an apex domain gets an A
// record with the agent's address.
func TestSandboxDeSEC(t *testing.T) {
	t.Parallel()
	const token = "desec-sandbox-token-0123456789"
	fake := desectest.New(token)
	fake.AddDomain("sandbox.test", 3600)
	fake.AddDomain("other.test", 3600)
	api := httptest.NewServer(fake)
	t.Cleanup(api.Close)

	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	port := freePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	orch := startProcess(t, bin.orch,
		[]string{"-port", fmt.Sprint(port), "-data-dir", filepath.Join(root, "orch")},
		"NP_ACME_DRY_RUN=true", "NP_DISCOVERY_DRY_RUN=true",
		"NP_DNS_API_BASE_DESEC="+api.URL+"/api/v1")
	t.Cleanup(orch.stop)
	waitFor(t, 60*time.Second, func() bool { return httpOK(base + "/api/v1/health") })

	var health map[string]any
	mustGetJSON(t, &http.Client{}, base+"/api/v1/health", &health)
	if health["dns_dry_run"] != false || health["acme_dry_run"] != true {
		t.Fatalf("want real DNS and mock ACME, health = %v", health)
	}
	if !logHasLine([]string{orch.logPath}, "NP_DNS_API_BASE_DESEC is set") {
		t.Errorf("no startup warning about the redirected deSEC API:\n%s", orch.logTail(20))
	}

	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	setupAdmin(t, cli, base, filepath.Join(root, "orch"))
	var key struct {
		APIKey string `json:"api_key"`
	}
	postJSON(t, cli, base+"/api/v1/api-keys", map[string]string{"name": "sandbox"}, &key)
	c := &apiClient{base: base, key: key.APIKey, t: t}

	// The provider type is offered with its deSEC details.
	var types []struct {
		ID         string `json:"id"`
		MinTTL     int    `json:"min_ttl"`
		ListsZones bool   `json:"lists_zones"`
		ApexCNAME  bool   `json:"apex_cname"`
		HelpPage   string `json:"help_page"`
	}
	c.get("/api/v1/providers/types", &types)
	found := false
	for _, ty := range types {
		if ty.ID == "desec" {
			found = true
			if ty.MinTTL != 3600 || !ty.ListsZones || ty.ApexCNAME || ty.HelpPage != "desec-token" {
				t.Errorf("desec type = %+v", ty)
			}
		}
	}
	if !found {
		t.Fatalf("desec not offered: %+v", types)
	}

	// A wrong token is refused when the provider is created.
	if status, body := desecPost(t, c, "/api/v1/providers", map[string]any{
		"type": "desec", "name": "deSEC", "config": map[string]string{"api_token": "not-the-token"},
	}); status < 400 || strings.Contains(body, "not-the-token") {
		t.Fatalf("provider with a wrong token: status %d, body %s", status, body)
	}

	var prov struct {
		ID string `json:"id"`
	}
	c.post("/api/v1/providers", map[string]any{
		"type": "desec", "name": "deSEC", "config": map[string]string{"api_token": token},
	}, &prov)
	var stored map[string]any
	c.get("/api/v1/providers/"+prov.ID, &stored)
	if raw, _ := json.Marshal(stored); bytes.Contains(raw, []byte(token)) {
		t.Fatalf("provider API returns the token: %s", raw)
	}

	// Zone listing goes through the fake.
	var check struct {
		Valid bool `json:"valid"`
		Zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"zones"`
	}
	c.post("/api/v1/providers/"+prov.ID+"/test", map[string]any{}, &check)
	if !check.Valid || len(check.Zones) != 2 {
		t.Fatalf("provider test = %+v, want sandbox.test and other.test", check)
	}
	var zone struct {
		ID string `json:"id"`
	}
	c.post("/api/v1/zones", map[string]string{"provider_id": prov.ID, "external_id": "sandbox.test", "name": "sandbox.test"}, &zone)

	ipFile := filepath.Join(root, "public-ip")
	if err := os.WriteFile(ipFile, []byte("v4=203.0.113.30\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agent := startProcess(t, bin.agent, []string{
		"-dry-run", "-orchestrator", base,
		"-fqdn", "edge.sandbox.test",
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", filepath.Join(root, "agent"),
	}, "NP_DRY_RUN_PUBLIC_IP_FILE="+ipFile)
	t.Cleanup(agent.stop)

	var agentID string
	waitFor(t, 20*time.Second, func() bool {
		var agents []struct {
			ID       string `json:"id"`
			FQDN     string `json:"fqdn"`
			PublicIP string `json:"public_ip"`
		}
		c.get("/api/v1/agents", &agents)
		for _, a := range agents {
			if a.FQDN == "edge.sandbox.test" && a.PublicIP != "" {
				agentID = a.ID
				return true
			}
		}
		return false
	})
	// DDNS asks for TTL 60; deSEC's minimum raises it to 3600.
	c.put("/api/v1/agents/"+agentID+"/adopt", map[string]any{
		"name": "edge", "zone_ids": []string{zone.ID}, "dns_mode": "ddns",
	}, nil)

	var server struct {
		ID string `json:"id"`
	}
	c.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "app", "address": "10.0.0.5"}, &server)
	var domain struct {
		ID int `json:"id"`
	}
	c.post("/api/v1/domains", map[string]any{
		"subdomain": "app", "zone_id": zone.ID, "server_id": server.ID,
		"port": 8080, "ssl_mode": "central",
	}, &domain)
	desecWaitActive(t, c, domain.ID, orch, fake)

	waitFor(t, 75*time.Second, func() bool { return fake.RRset("sandbox.test", "edge", "A") != nil })
	anchor := fake.RRset("sandbox.test", "edge", "A")
	if anchor == nil || len(anchor.Records) != 1 || anchor.Records[0] != "203.0.113.30" || anchor.TTL != 3600 {
		t.Errorf("anchor A = %+v, want 203.0.113.30 with TTL 3600", anchor)
	}
	cname := fake.RRset("sandbox.test", "app", "CNAME")
	if cname == nil || len(cname.Records) != 1 || cname.Records[0] != "edge.sandbox.test." {
		t.Errorf("domain CNAME = %+v, want edge.sandbox.test.", cname)
	}

	// The DNS-01 TXT value was written and cleaned up again.
	history := fake.History()
	var setTXT, delTXT bool
	for _, h := range history {
		setTXT = setTXT || strings.HasPrefix(h, `set sandbox.test _acme-challenge.app/TXT "`)
		delTXT = delTXT || h == "delete sandbox.test _acme-challenge.app/TXT"
	}
	if !setTXT || !delTXT {
		t.Errorf("challenge TXT not written and removed; history:\n%s", strings.Join(history, "\n"))
	}
	if fake.RRset("sandbox.test", "_acme-challenge.app", "TXT") != nil {
		t.Error("challenge TXT still there after issuance")
	}

	// deSEC cannot hold a CNAME at the zone apex, so an apex domain gets the
	// agent's address as an A record, at deSEC's minimum TTL (REQ-778).
	status, body := desecPost(t, c, "/api/v1/domains", map[string]any{
		"subdomain": "@", "zone_id": zone.ID, "server_id": server.ID,
		"port": 8080, "ssl_mode": "off",
	})
	if status != http.StatusCreated {
		t.Fatalf("apex domain: status %d, body %s", status, body)
	}
	var apex struct {
		ID int `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &apex); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 75*time.Second, func() bool { return fake.RRset("sandbox.test", "", "A") != nil })
	if a := fake.RRset("sandbox.test", "", "A"); len(a.Records) != 1 || a.Records[0] != "203.0.113.30" || a.TTL != 3600 {
		t.Errorf("apex A = %+v, want 203.0.113.30 with TTL 3600", a)
	}
	c.del(fmt.Sprintf("/api/v1/domains/%d", apex.ID))
	waitFor(t, 75*time.Second, func() bool { return fake.RRset("sandbox.test", "", "A") == nil })

	// Deleting the domain removes its CNAME.
	c.del(fmt.Sprintf("/api/v1/domains/%d", domain.ID))
	waitFor(t, 75*time.Second, func() bool { return fake.RRset("sandbox.test", "app", "CNAME") == nil })

	if logHasLine([]string{orch.logPath}, token) {
		t.Error("the orchestrator log contains the deSEC token")
	}
}

// desecPost posts body and returns the status and response text, for calls
// that may fail.
func desecPost(t *testing.T, c *apiClient, path string, body any) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(text)
}

func desecWaitActive(t *testing.T, c *apiClient, id int, orch *process, fake *desectest.Fake) {
	t.Helper()
	var last string
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		var d struct {
			Status      string `json:"status"`
			ErrorMsg    string `json:"error_msg"`
			DNSManaged  bool   `json:"dns_managed"`
			DNSRecordID string `json:"dns_record_id"`
		}
		c.get(fmt.Sprintf("/api/v1/domains/%d", id), &d)
		if d.Status == "active" && d.DNSManaged && d.DNSRecordID != "" {
			return
		}
		last = d.Status + " " + d.ErrorMsg
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("domain %d never became active (last: %s)\nfake history:\n%s\norchestrator:\n%s",
		id, last, strings.Join(fake.History(), "\n"), orch.logTail(40))
}
