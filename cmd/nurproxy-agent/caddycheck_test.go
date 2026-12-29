package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBindFailureMessageNamesCaddyService(t *testing.T) {
	err := errors.New("listen tcp :80: bind: address already in use")
	withService := bindFailureMessage(err, true)
	if !strings.Contains(withService, "caddy.service") || !strings.Contains(withService, "systemctl mask caddy") || !strings.Contains(withService, err.Error()) {
		t.Fatalf("with caddy.service: %q", withService)
	}
	without := bindFailureMessage(err, false)
	if strings.Contains(without, "caddy.service") || !strings.Contains(without, err.Error()) {
		t.Fatalf("without caddy.service: %q", without)
	}
}

func TestCheckBuiltinCaddyReportsService(t *testing.T) {
	if !checkBuiltinCaddy(context.Background(), func(context.Context) bool { return true }) {
		t.Fatal("active caddy.service not reported")
	}
	if checkBuiltinCaddy(context.Background(), func(context.Context) bool { return false }) {
		t.Fatal("inactive caddy.service reported")
	}
}

func TestReportBuiltinCaddy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		facts  caddyFacts
		want   []string
		reject []string
	}{
		{name: "missing", facts: caddyFacts{FindErr: errors.New("caddy binary not found")},
			want: []string{"no Caddy for the built-in proxy", "caddyserver.com/docs/install", "NP_PROXY_MODE=existing"}},
		{name: "too old", facts: caddyFacts{Binary: "/usr/bin/caddy", Version: "2.6.2"},
			want: []string{"Caddy 2.6.2 at /usr/bin/caddy is older than 2.7.0"}},
		{name: "fine", facts: caddyFacts{Binary: "/usr/lib/nurproxy-agent/caddy", Version: "2.10.2"},
			want: []string{"✓ Caddy 2.10.2"}, reject: []string{"!"}},
		{name: "service", facts: caddyFacts{Binary: "/usr/bin/caddy", Version: "2.8.4", ServiceActive: true},
			want: []string{"caddy.service is running", "systemctl mask caddy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			reportBuiltinCaddy(&b, tc.facts)
			for _, w := range tc.want {
				if !strings.Contains(b.String(), w) {
					t.Errorf("missing %q in:\n%s", w, b.String())
				}
			}
			for _, r := range tc.reject {
				if strings.Contains(b.String(), r) {
					t.Errorf("unexpected %q in:\n%s", r, b.String())
				}
			}
		})
	}
}

func TestEnvFileValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.env")
	if err := os.WriteFile(path, []byte("NP_ORCHESTRATOR=http://x\n# NP_CADDY_BINARY=/old\nNP_CADDY_BINARY=\"/opt/caddy/bin/caddy\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := envFileValue(path, "NP_CADDY_BINARY"); got != "/opt/caddy/bin/caddy" {
		t.Fatalf("got %q", got)
	}
	if got := envFileValue(path, "NP_MISSING"); got != "" {
		t.Fatalf("missing key: %q", got)
	}
	if got := envFileValue(filepath.Join(t.TempDir(), "none"), "NP_CADDY_BINARY"); got != "" {
		t.Fatalf("missing file: %q", got)
	}
}
