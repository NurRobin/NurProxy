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

	"github.com/NurRobin/NurProxy/internal/provider/rfc2136/rfc2136test"
)

// TestSandboxRFC2136 runs the real RFC 2136 provider against a TSIG-checking
// DNS server in this test process. DNS is NOT dry here (only ACME is), so
// every record the orchestrator writes goes out as a signed DNS UPDATE: the
// agent anchor, the domain CNAME and the DNS-01 challenge TXT.
func TestSandboxRFC2136(t *testing.T) {
	t.Parallel()
	const zoneName = "rfc.test"
	dns := rfc2136test.New(zoneName)
	secret := rfc2136test.NewSecret()
	dns.AddKey("nurproxy", secret, false)
	if err := dns.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dns.Close)

	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	port := freePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	orch := &orchProcess{
		t: t, bin: bin.orch, base: base,
		args: []string{"-port", fmt.Sprint(port), "-data-dir", filepath.Join(root, "orch")},
		env:  []string{"NP_ACME_DRY_RUN=true", "NP_DISCOVERY_DRY_RUN=true"},
	}
	orch.start()
	var health map[string]any
	mustGetJSON(t, &http.Client{}, base+"/api/v1/health", &health)
	if health["dns_dry_run"] != false || health["acme_dry_run"] != true {
		t.Fatalf("health = %v, want real DNS and dry ACME", health)
	}
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	setupAdmin(t, cli, base, filepath.Join(root, "orch"))
	var key struct {
		APIKey string `json:"api_key"`
	}
	postJSON(t, cli, base+"/api/v1/api-keys", map[string]string{"name": "sandbox"}, &key)
	api := &apiClient{base: base, key: key.APIKey, t: t}

	config := func(secret string) map[string]string {
		return map[string]string{"server": dns.Addr(), "tsig_key_name": "nurproxy", "tsig_secret": secret}
	}

	// A wrong secret is refused with the reason, and the message carries
	// neither secret.
	wrong := rfc2136test.NewSecret()
	var test struct {
		Valid   bool   `json:"valid"`
		Message string `json:"message"`
	}
	api.post("/api/v1/providers/test", map[string]any{"type": "rfc2136", "config": config(wrong)}, &test)
	if test.Valid || !strings.Contains(test.Message, "BADSIG") {
		t.Fatalf("test with a wrong secret = %+v, want a BADSIG refusal", test)
	}
	if strings.Contains(test.Message, wrong) || strings.Contains(test.Message, secret) {
		t.Fatalf("test message contains a secret: %q", test.Message)
	}
	api.post("/api/v1/providers/test", map[string]any{"type": "rfc2136", "config": config(secret)}, &test)
	if !test.Valid {
		t.Fatalf("test with the right secret = %+v", test)
	}

	var prov struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/providers", map[string]any{"type": "rfc2136", "name": "bind", "config": config(secret)}, &prov)
	var stored map[string]any
	api.get("/api/v1/providers/"+prov.ID, &stored)
	if raw := fmt.Sprint(stored); strings.Contains(raw, secret) {
		t.Fatalf("provider API returns the secret: %s", raw)
	}
	var zone struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/zones", map[string]string{"provider_id": prov.ID, "name": zoneName}, &zone)

	ipFile := filepath.Join(root, "public-ip")
	if err := os.WriteFile(ipFile, []byte("v4=203.0.113.20\nv6=2a01:4f8::20\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agent := startProcess(t, bin.agent, []string{
		"-dry-run", "-orchestrator", base,
		"-fqdn", "edge1." + zoneName,
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", filepath.Join(root, "agent"),
	}, "NP_DRY_RUN_PUBLIC_IP_FILE="+ipFile)
	t.Cleanup(agent.stop)
	var agentID string
	waitFor(t, 15*time.Second, func() bool {
		var agents []struct {
			ID   string `json:"id"`
			FQDN string `json:"fqdn"`
		}
		api.get("/api/v1/agents", &agents)
		for _, a := range agents {
			if a.FQDN == "edge1."+zoneName {
				agentID = a.ID
				return true
			}
		}
		return false
	})
	api.put("/api/v1/agents/"+agentID+"/adopt", map[string]any{"name": "edge1", "zone_ids": []string{zone.ID}, "dns_mode": "ddns"}, nil)

	var server struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "app", "address": "10.0.0.5"}, &server)
	var domain struct {
		ID int `json:"id"`
	}
	api.post("/api/v1/domains", map[string]any{
		"subdomain": "app", "zone_id": zone.ID, "server_id": server.ID, "port": 8080, "ssl_mode": "central",
	}, &domain)

	stack := &sandboxStack{base: base, api: api}
	stack.waitDomainActive(t, domain.ID)
	if got := dns.Lookup("app."+zoneName, "CNAME"); len(got) != 1 || got[0] != "edge1."+zoneName {
		t.Fatalf("CNAME app.%s = %v, want edge1.%s", zoneName, got, zoneName)
	}
	// The anchor pass runs on the reconcile cycle (60 s by default).
	waitFor(t, 90*time.Second, func() bool {
		v4, v6 := dns.Lookup("edge1."+zoneName, "A"), dns.Lookup("edge1."+zoneName, "AAAA")
		return len(v4) == 1 && v4[0] == "203.0.113.20" && len(v6) == 1 && v6[0] == "2a01:4f8::20"
	})

	// DNS-01 went through the server: the challenge TXT was added and
	// removed again.
	waitFor(t, 30*time.Second, func() bool {
		var added, removed bool
		for _, c := range dns.History() {
			if strings.HasPrefix(c.RR, "_acme-challenge.app."+zoneName+" TXT ") {
				added = added || c.Op == "add"
				removed = removed || c.Op == "del"
			}
		}
		return added && removed
	})
	if got := dns.Lookup("_acme-challenge.app."+zoneName, "TXT"); len(got) != 0 {
		t.Fatalf("challenge TXT left behind: %v", got)
	}
	var certs []struct {
		Host string `json:"host"`
	}
	api.get("/api/v1/certificates", &certs)
	found := false
	for _, c := range certs {
		found = found || c.Host == "app."+zoneName
	}
	if !found {
		t.Fatalf("no certificate for app.%s: %+v", zoneName, certs)
	}

	api.del(fmt.Sprintf("/api/v1/domains/%d", domain.ID))
	waitFor(t, 75*time.Second, func() bool { return len(dns.Lookup("app."+zoneName, "CNAME")) == 0 })
	for _, p := range orch.logs {
		if b, _ := os.ReadFile(p); strings.Contains(string(b), secret) || strings.Contains(string(b), wrong) {
			t.Fatalf("orchestrator log %s contains a TSIG secret", p)
		}
	}
}
