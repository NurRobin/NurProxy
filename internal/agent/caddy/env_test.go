package caddy

import (
	"context"
	"strings"
	"testing"
)

// TestCaddyCommandDropsProxyEnv checks that the built-in Caddy does not inherit
// the agent's --proxy variables (its reverse_proxy transport would route
// backend traffic through them) but keeps the rest of the environment.
func TestCaddyCommandDropsProxyEnv(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(k, "http://proxy.example.test:3128")
	}
	t.Setenv("NP_CADDY_ENV_PROBE", "kept")

	cmd := caddyCommand(context.Background(), "/usr/bin/caddy", []byte("{}"))
	if cmd.Env == nil {
		t.Fatal("cmd.Env is nil, so Caddy inherits the whole agent environment")
	}
	kept := false
	for _, kv := range cmd.Env {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasSuffix(strings.ToUpper(name), "_PROXY") {
			t.Errorf("Caddy environment still has %s", kv)
		}
		if kv == "NP_CADDY_ENV_PROBE=kept" {
			kept = true
		}
	}
	if !kept {
		t.Error("Caddy environment lost an unrelated variable")
	}
}
