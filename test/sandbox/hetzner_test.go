//go:build sandbox

package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/provider/hetzner"
	"github.com/NurRobin/NurProxy/internal/provider/hetzner/hetznerfake"
)

// hetznerCredential is the token the fake accepts. Not shaped like a real one.
const hetznerCredential = "sandbox-hetzner-credential"

// TestSandboxHetznerProvider runs the real Hetzner provider code inside a real
// orchestrator against an in-process fake of the Hetzner Cloud API: DNS is
// not dry, only ACME is (NP_ACME_DRY_RUN), so the provider writes the agent
// anchor, the domain CNAME and the DNS-01 TXT into the fake. It also checks
// that the token never comes back from the API and that an apex domain gets
// A records with the agent's address, since Hetzner cannot hold a CNAME there.
func TestSandboxHetznerProvider(t *testing.T) {
	t.Parallel()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()

	fake := hetznerfake.New(hetznerCredential)
	fake.AddZone("hz.test", "primary")
	fake.AddZone("transfer.test", "secondary")
	fake.PerPageMax = 1 // every listing pages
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
	var health map[string]any
	mustGetJSON(t, &http.Client{}, base+"/api/v1/health", &health)
	if health["dns_dry_run"] != false || health["acme_dry_run"] != true {
		t.Fatalf("want real DNS and dry ACME, health = %v", health)
	}

	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	setupAdmin(t, cli, base, filepath.Join(root, "orch"))
	var key struct {
		APIKey string `json:"api_key"`
	}
	postJSON(t, cli, base+"/api/v1/api-keys", map[string]string{"name": "sandbox"}, &key)
	stack := &sandboxStack{base: base, api: &apiClient{base: base, key: key.APIKey, t: t}}
	api := stack.api

	// --- provider: the token is checked against the fake and never returned.
	var prov struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/providers", map[string]any{
		"type": "hetzner", "name": "Hetzner",
		"config": map[string]string{"api_token": hetznerCredential},
	}, &prov)
	for _, path := range []string{"/api/v1/providers", "/api/v1/providers/" + prov.ID} {
		if body := hetznerAPIGet(t, api, path); strings.Contains(body, hetznerCredential) {
			t.Fatalf("GET %s returns the API token", path)
		}
	}
	if !logHasLine(orch.logs, "test endpoint instead of Hetzner") {
		t.Errorf("the API redirect was not logged as a warning:\n%s", orch.proc.logTail(20))
	}

	// --- zones: listed through the API, the secondary zone left out.
	var check struct {
		Valid bool `json:"valid"`
		Zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"zones"`
	}
	api.post("/api/v1/providers/"+prov.ID+"/test", nil, &check)
	zones := check.Zones
	if !check.Valid || len(zones) != 1 || zones[0].Name != "hz.test" {
		t.Fatalf("provider check = %+v, want valid with only hz.test", check)
	}
	api.post("/api/v1/zones", map[string]string{"provider_id": prov.ID, "external_id": zones[0].ID, "name": "hz.test"}, &stack.zone)

	// --- agent anchor: an A record (and AAAA when the agent has v6).
	agent := startProcess(t, bin.agent, []string{
		"-dry-run", "-orchestrator", base,
		"-fqdn", "edge.hz.test",
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", filepath.Join(root, "agent"),
	})
	t.Cleanup(agent.stop)
	agentID := stack.adoptAgent(t, "edge.hz.test", "edge")
	waitFor(t, 75*time.Second, func() bool {
		_, _, ok := fake.RRSet("hz.test", "edge", "A")
		return ok
	})

	// --- domain with central TLS: CNAME in the fake, DNS-01 TXT presented and
	// removed through the provider, certificate issued.
	var server struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "app", "address": "10.0.0.5"}, &server)
	var domain struct {
		ID int `json:"id"`
	}
	api.post("/api/v1/domains", map[string]any{
		"subdomain": "app", "zone_id": stack.zone.ID, "server_id": server.ID, "port": 8080, "ssl_mode": "central",
	}, &domain)
	stack.waitDomainActive(t, domain.ID)
	if v, _, ok := fake.RRSet("hz.test", "app", "CNAME"); !ok || len(v) != 1 || v[0] != "edge.hz.test." {
		t.Fatalf("app CNAME in the fake = %v (exists %v), want edge.hz.test.", v, ok)
	}
	waitFor(t, 75*time.Second, func() bool {
		var audit struct {
			Entries []struct {
				Action   string `json:"action"`
				EntityID string `json:"entity_id"`
			} `json:"entries"`
		}
		api.get("/api/v1/audit-log?limit=200", &audit)
		for _, e := range audit.Entries {
			if isIssuance(e.Action) && e.EntityID == "app.hz.test" {
				return true
			}
		}
		return false
	})
	var added, removed bool
	for _, r := range fake.Requests() {
		added = added || strings.Contains(r, "/rrsets/_acme-challenge.app/TXT/actions/add_records")
		removed = removed || strings.Contains(r, "/rrsets/_acme-challenge.app/TXT/actions/remove_records")
	}
	if !added || !removed {
		t.Errorf("DNS-01 TXT not presented and cleaned up through the provider (added %v, removed %v)", added, removed)
	}
	t.Logf("fake saw %d requests", len(fake.Requests()))
	if _, _, ok := fake.RRSet("hz.test", "_acme-challenge.app", "TXT"); ok {
		t.Error("challenge TXT left behind in the zone")
	}

	// --- apex: Hetzner has no CNAME flattening, so the domain gets an A
	// record with the agent's address instead (REQ-778).
	var agents []struct {
		ID       string `json:"id"`
		PublicIP string `json:"public_ip"`
	}
	api.get("/api/v1/agents", &agents)
	var edge struct{ PublicIP string }
	for _, a := range agents {
		if a.ID == agentID {
			edge.PublicIP = a.PublicIP
		}
	}
	if edge.PublicIP == "" {
		t.Fatalf("agent %s has no public address: %+v", agentID, agents)
	}
	status, body := hetznerAPIPost(t, api, "/api/v1/domains", map[string]any{
		"subdomain": "@", "zone_id": stack.zone.ID, "server_id": server.ID, "port": 8080, "ssl_mode": "off",
	})
	if status != http.StatusCreated {
		t.Fatalf("apex domain on Hetzner: status %d, body %s", status, body)
	}
	var apex struct {
		ID int `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &apex); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 75*time.Second, func() bool {
		v, _, ok := fake.RRSet("hz.test", "@", "A")
		return ok && len(v) == 1 && v[0] == edge.PublicIP
	})
	if _, _, ok := fake.RRSet("hz.test", "@", "CNAME"); ok {
		t.Error("CNAME at the apex of hz.test")
	}
	api.del(fmt.Sprintf("/api/v1/domains/%d", apex.ID))
	waitFor(t, 75*time.Second, func() bool {
		_, _, ok := fake.RRSet("hz.test", "@", "A")
		return !ok
	})

	// --- delete: the CNAME goes from the zone.
	api.del(fmt.Sprintf("/api/v1/domains/%d", domain.ID))
	waitFor(t, 75*time.Second, func() bool {
		_, _, ok := fake.RRSet("hz.test", "app", "CNAME")
		return !ok
	})
}

func hetznerAPIGet(t *testing.T, c *apiClient, path string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, c.base+path, nil)
	req.Header.Set("Authorization", "Bearer "+c.key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func hetznerAPIPost(t *testing.T, c *apiClient, path string, body any) (int, string) {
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
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}
