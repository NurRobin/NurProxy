//go:build sandbox

package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider/powerdns/pdnsfake"
)

// TestSandboxPowerDNS runs the real PowerDNS provider code against the
// PowerDNS API fake: the orchestrator has mock ACME but real DNS, and the
// provider's api_url points at the fake on loopback. A provider and zone are
// connected, a DDNS agent's anchor and a domain's CNAME land in the fake as
// absolute names, the DNS-01 TXT value is written quoted and removed again,
// and an apex domain gets an A record next to the SOA and NS.
func TestSandboxPowerDNS(t *testing.T) {
	t.Parallel()
	const key = "pdns-sandbox-key-0123456789"
	fake := pdnsfake.New(key)
	fake.AddZone("pdns.test", "Native")
	fake.AddZone("other.test", "Master")
	fake.AddZone("transfer.test", "Slave")
	api := httptest.NewServer(fake)
	t.Cleanup(api.Close)

	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	port := freePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	orch := startProcess(t, bin.orch,
		[]string{"-port", fmt.Sprint(port), "-data-dir", filepath.Join(root, "orch")},
		"NP_ACME_DRY_RUN=true", "NP_DISCOVERY_DRY_RUN=true")
	t.Cleanup(orch.stop)
	waitFor(t, 60*time.Second, func() bool { return httpOK(base + "/api/v1/health") })

	var health map[string]any
	mustGetJSON(t, &http.Client{}, base+"/api/v1/health", &health)
	if health["dns_dry_run"] != false || health["acme_dry_run"] != true {
		t.Fatalf("want real DNS and mock ACME, health = %v", health)
	}

	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	setupAdmin(t, cli, base, filepath.Join(root, "orch"))
	var apiKey struct {
		APIKey string `json:"api_key"`
	}
	postJSON(t, cli, base+"/api/v1/api-keys", map[string]string{"name": "sandbox"}, &apiKey)
	c := &apiClient{base: base, key: apiKey.APIKey, t: t}

	// The provider type is offered with its form and its permissions.
	var types []struct {
		ID           string   `json:"id"`
		ListsZones   bool     `json:"lists_zones"`
		ApexCNAME    bool     `json:"apex_cname"`
		HelpPage     string   `json:"help_page"`
		Permissions  []string `json:"permissions"`
		ConfigFields []struct {
			Key      string `json:"key"`
			Secret   bool   `json:"secret"`
			Required bool   `json:"required"`
		} `json:"config_fields"`
	}
	c.get("/api/v1/providers/types", &types)
	found := false
	for _, ty := range types {
		if ty.ID != "powerdns" {
			continue
		}
		found = true
		if !ty.ListsZones || ty.ApexCNAME || ty.HelpPage != "powerdns" || len(ty.Permissions) == 0 {
			t.Errorf("powerdns type = %+v", ty)
		}
		keys := []string{}
		for _, f := range ty.ConfigFields {
			keys = append(keys, fmt.Sprintf("%s:%t:%t", f.Key, f.Secret, f.Required))
		}
		if got := strings.Join(keys, " "); got != "api_url:false:true api_key:true:true server_id:false:false" {
			t.Errorf("config fields = %s", got)
		}
	}
	if !found {
		t.Fatalf("powerdns not offered: %+v", types)
	}

	// A wrong key is refused when the provider is created.
	if status, body := desecPost(t, c, "/api/v1/providers", map[string]any{
		"type": "powerdns", "name": "PowerDNS", "config": map[string]string{"api_url": api.URL, "api_key": "not-the-key"},
	}); status < 400 || strings.Contains(body, "not-the-key") {
		t.Fatalf("provider with a wrong key: status %d, body %s", status, body)
	}

	var prov struct {
		ID string `json:"id"`
	}
	c.post("/api/v1/providers", map[string]any{
		"type": "powerdns", "name": "PowerDNS", "config": map[string]string{"api_url": api.URL, "api_key": key},
	}, &prov)
	var stored map[string]any
	c.get("/api/v1/providers/"+prov.ID, &stored)
	if raw, _ := json.Marshal(stored); bytes.Contains(raw, []byte(key)) {
		t.Fatalf("provider API returns the key: %s", raw)
	}

	// Zone listing goes through the fake; the secondary zone is left out.
	var check struct {
		Valid bool `json:"valid"`
		Zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"zones"`
	}
	c.post("/api/v1/providers/"+prov.ID+"/test", map[string]any{}, &check)
	if !check.Valid || len(check.Zones) != 2 {
		t.Fatalf("provider test = %+v, want pdns.test and other.test", check)
	}
	var zone struct {
		ID string `json:"id"`
	}
	c.post("/api/v1/zones", map[string]string{"provider_id": prov.ID, "external_id": "pdns.test.", "name": "pdns.test"}, &zone)

	ipFile := filepath.Join(root, "public-ip")
	if err := os.WriteFile(ipFile, []byte("v4=203.0.113.31\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agent := startProcess(t, bin.agent, []string{
		"-dry-run", "-orchestrator", base,
		"-fqdn", "edge.pdns.test",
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
			if a.FQDN == "edge.pdns.test" && a.PublicIP != "" {
				agentID = a.ID
				return true
			}
		}
		return false
	})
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
	pdnsWaitActive(t, c, domain.ID, orch, fake)

	waitFor(t, 75*time.Second, func() bool { return fake.RRset("pdns.test", "edge.pdns.test", "A") != nil })
	anchor := fake.RRset("pdns.test", "edge.pdns.test", "A")
	if anchor == nil || anchor.Name != "edge.pdns.test." || len(anchor.Records) != 1 || anchor.Records[0].Content != "203.0.113.31" {
		t.Errorf("anchor A = %+v, want edge.pdns.test. with 203.0.113.31", anchor)
	}
	cname := fake.RRset("pdns.test", "app.pdns.test", "CNAME")
	if cname == nil || len(cname.Records) != 1 || cname.Records[0].Content != "edge.pdns.test." {
		t.Errorf("domain CNAME = %+v, want edge.pdns.test.", cname)
	}

	// The DNS-01 TXT value was written quoted and cleaned up again.
	history := fake.History()
	var setTXT, delTXT bool
	for _, h := range history {
		setTXT = setTXT || strings.HasPrefix(h, `REPLACE _acme-challenge.app.pdns.test. TXT 120 "`)
		delTXT = delTXT || h == "DELETE _acme-challenge.app.pdns.test. TXT"
	}
	if !setTXT || !delTXT {
		t.Errorf("challenge TXT not written and removed; history:\n%s", strings.Join(history, "\n"))
	}
	if fake.RRset("pdns.test", "_acme-challenge.app.pdns.test", "TXT") != nil {
		t.Error("challenge TXT still there after issuance")
	}

	// PowerDNS cannot hold a CNAME next to the apex SOA and NS, so an apex
	// domain gets the agent's address as an A record (REQ-778).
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
	waitFor(t, 75*time.Second, func() bool {
		a := fake.RRset("pdns.test", "pdns.test", "A")
		return a != nil && len(a.Records) == 1 && a.Records[0].Content == "203.0.113.31"
	})
	if fake.RRset("pdns.test", "pdns.test", "SOA") == nil {
		t.Error("the apex SOA is gone")
	}
	c.del(fmt.Sprintf("/api/v1/domains/%d", apex.ID))
	waitFor(t, 75*time.Second, func() bool { return fake.RRset("pdns.test", "pdns.test", "A") == nil })

	// Deleting the domain removes its CNAME.
	c.del(fmt.Sprintf("/api/v1/domains/%d", domain.ID))
	waitFor(t, 75*time.Second, func() bool { return fake.RRset("pdns.test", "app.pdns.test", "CNAME") == nil })

	if logHasLine([]string{orch.logPath}, key) {
		t.Error("the orchestrator log contains the PowerDNS API key")
	}
}

func pdnsWaitActive(t *testing.T, c *apiClient, id int, orch *process, fake *pdnsfake.Fake) {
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
