package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestDomainToolsRedactBasicAuth: the bcrypt hash of a domain's basic-auth
// password must not reach an MCP client; like REST, the tools report
// password_set instead.
func TestDomainToolsRedactBasicAuth(t *testing.T) {
	const hash = "$2a$10$abcdefghijklmnopqrstuuJ0v6M0aZ3eXfS0mB1kT9Qe7xY2cW3dS"
	h, d := testHandler(t)
	enable(t, d)
	zoneID, serverID, _ := seed(t, d)

	var created models.Domain
	if callTool(t, h, "create_domain", map[string]any{
		"subdomain": "app", "zone_id": zoneID, "server_id": serverID, "port": 8080,
	}, &created) {
		t.Fatal("create_domain returned isError")
	}
	dom, err := d.GetDomain(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	dom.ProxyConfig.BasicAuth = &models.BasicAuthConfig{Username: "ops", Password: hash}
	if err := d.UpdateDomain(dom); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"list_domains", "list_domains", map[string]any{}},
		{"update_domain", "update_domain", map[string]any{"id": created.ID, "websocket": true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var raw json.RawMessage
			if callTool(t, h, tt.tool, tt.args, &raw) {
				t.Fatalf("%s returned isError", tt.tool)
			}
			if strings.Contains(string(raw), hash) || strings.Contains(string(raw), `"password":`) {
				t.Fatalf("%s leaks the basic-auth hash: %s", tt.tool, raw)
			}
			if !strings.Contains(string(raw), `"password_set":true`) || !strings.Contains(string(raw), `"username":"ops"`) {
				t.Fatalf("%s result lacks username and password_set: %s", tt.tool, raw)
			}
			// The stored hash is untouched by the redacted answer.
			stored, err := d.GetDomain(created.ID)
			if err != nil {
				t.Fatal(err)
			}
			if ba := stored.ProxyConfig.BasicAuth; ba == nil || ba.Password != hash {
				t.Fatalf("stored basic auth changed: %+v", ba)
			}
		})
	}
}

func TestDomainWithWarningsRedacts(t *testing.T) {
	tests := []struct {
		name     string
		warnings []string
	}{
		{"plain domain", nil},
		{"domain with warnings", []string{"old certificate could not be removed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dom := &models.Domain{ID: 7, Subdomain: "app"}
			dom.ProxyConfig.BasicAuth = &models.BasicAuthConfig{Username: "ops", Password: "$2a$hash"}
			raw, err := json.Marshal(domainWithWarnings(dom, tt.warnings))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "$2a$hash") || !strings.Contains(string(raw), `"password_set":true`) {
				t.Fatalf("result = %s, want password_set without the hash", raw)
			}
			if dom.ProxyConfig.BasicAuth.Password != "$2a$hash" {
				t.Fatal("the caller's domain was modified")
			}
		})
	}
}
