package main

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestAgentListRowProxyColumn(t *testing.T) {
	nginx := &models.ProxyDetection{Installed: true, Kind: "nginx"}
	okPerms := &models.ProxyPermissions{Checked: true, OK: true, CanWrite: true, CanReload: true}
	tests := []struct {
		name  string
		agent models.Agent
		want  string
	}{
		{"built-in running", models.Agent{ProxyMode: "built-in", CaddyRunning: true}, "built-in (running)"},
		{"built-in stopped", models.Agent{ProxyMode: "built-in"}, "built-in (stopped)"},
		{"mode not reported yet counts as built-in", models.Agent{CaddyRunning: true}, "built-in (running)"},
		// CaddyRunning is false for every existing-mode agent: the host proxy
		// serves, not the built-in Caddy. It must not read as "no".
		{"existing ok", models.Agent{ProxyMode: "existing", ProxyDetection: nginx, ProxyPermissions: okPerms}, "nginx (ok)"},
		{"existing ignores caddy flag", models.Agent{ProxyMode: "existing", CaddyRunning: true, ProxyDetection: nginx, ProxyPermissions: okPerms}, "nginx (ok)"},
		{"existing cannot reload", models.Agent{ProxyMode: "existing", ProxyDetection: &models.ProxyDetection{Kind: "apache"},
			ProxyPermissions: &models.ProxyPermissions{Checked: true, CanWrite: true}}, "apache (cannot reload)"},
		{"existing cannot write", models.Agent{ProxyMode: "existing", ProxyDetection: nginx,
			ProxyPermissions: &models.ProxyPermissions{Checked: true, CanReload: true}}, "nginx (cannot write config)"},
		{"existing not probed yet", models.Agent{ProxyMode: "existing", ProxyDetection: nginx}, "nginx (not checked)"},
		{"existing without detection", models.Agent{ProxyMode: "existing", ProxyPermissions: okPerms}, "existing (ok)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.agent.ID, tt.agent.Name, tt.agent.FQDN, tt.agent.Status = "a-1", "edge1", "edge1.example.com", "adopted"
			row := agentListRow(tt.agent)
			want := []string{"a-1", "edge1", "edge1.example.com", "adopted", "-", tt.want}
			if strings.Join(row, "|") != strings.Join(want, "|") {
				t.Fatalf("row = %q, want %q", row, want)
			}
		})
	}
}

func TestAgentStatusProxyLine(t *testing.T) {
	out := formatAgentStatus(models.Agent{ID: "a-1", ProxyMode: "existing",
		ProxyDetection:   &models.ProxyDetection{Kind: "nginx"},
		ProxyPermissions: &models.ProxyPermissions{Checked: true, OK: true, CanWrite: true, CanReload: true}})
	if !strings.Contains(out, "nginx (ok)") || strings.Contains(out, "Proxy running") {
		t.Fatalf("status output does not describe the host proxy:\n%s", out)
	}
}
