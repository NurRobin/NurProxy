//go:build sandbox

package sandbox

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestSandboxTunnelAccess: a dry orchestrator simulates the tunnel types, so
// a Cloudflare tunnel access with a dummy token can be created, tested and
// deleted, and no answer ever carries the token (REQ-766, AC-766.2).
func TestSandboxTunnelAccess(t *testing.T) {
	bin := buildBinaries(t, repoRoot(t))
	stack := startDryOrchestrator(t, bin, t.TempDir())
	api := stack.api

	var health map[string]any
	api.get("/api/v1/health", &health)
	if health["tunnel_dry_run"] != true {
		t.Fatalf("health does not report the tunnel sandbox: %v", health)
	}

	var types []struct {
		ID        string `json:"id"`
		DNS       string `json:"dns"`
		Connector string `json:"connector"`
	}
	api.get("/api/v1/tunnel-providers/types", &types)
	found := false
	for _, ty := range types {
		found = found || (ty.ID == "cloudflare" && ty.DNS == "cname_proxied_same_account" && ty.Connector == "tunnel_cloudflared")
	}
	if !found {
		t.Fatalf("cloudflare tunnel type missing: %+v", types)
	}

	const token = "sandbox-tunnel-token-dummy"
	cfg := map[string]string{"account_id": "0123456789abcdef0123456789abcdef", "api_token": token}
	var created struct {
		ID string `json:"id"`
	}
	api.post("/api/v1/tunnel-providers", map[string]any{"type": "cloudflare", "name": "sandbox tunnel", "config": cfg}, &created)
	if created.ID == "" {
		t.Fatal("no id")
	}

	var test map[string]any
	api.post("/api/v1/tunnel-providers/"+created.ID+"/test", nil, &test)
	if test["valid"] != true {
		t.Fatalf("test = %v", test)
	}
	for _, path := range []string{"/api/v1/tunnel-providers", "/api/v1/tunnel-providers/" + created.ID} {
		var raw json.RawMessage
		api.get(path, &raw)
		if strings.Contains(string(raw), token) {
			t.Fatalf("%s returned the token: %s", path, raw)
		}
	}

	api.del("/api/v1/tunnel-providers/" + created.ID)
	if got := api.status(http.MethodGet, "/api/v1/tunnel-providers/"+created.ID); got != http.StatusNotFound {
		t.Fatalf("after delete: status %d", got)
	}
}
