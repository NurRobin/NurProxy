package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestValidateServerAddress(t *testing.T) {
	tests := []struct {
		addr    string
		wantErr string
	}{
		{"10.0.0.5", ""},
		{"app.internal", ""},
		{"app.internal.", ""},
		{"localhost", ""},
		{"fd00::5", ""},
		{"[fd00::5]", ""},
		{"10.0.0.5:8080", "must not include a port"},
		{"app.internal:443", "must not include a port"},
		{"[fd00::5]:8080", "must not include a port"},
		{"10.0.0.5:", "must not include a port"},
		{"http://10.0.0.5", "without scheme"},
		{"10.0.0.5/app", "without scheme"},
		{"app internal", "without scheme"},
		{"*.internal", "not a valid"},
		{"-bad.internal", "not a valid"},
		{"a..b", "not a valid"},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			err := validateServerAddress(tt.addr)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validateServerAddress(%q) = %v, want nil", tt.addr, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validateServerAddress(%q) = %v, want error containing %q", tt.addr, err, tt.wantErr)
			}
		})
	}
}

func TestServerAddressRejectsPort(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	if err := database.CreateAgent(&models.Agent{
		ID: "agent-1", Name: "Agent", FQDN: "agent.example.com",
		DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted,
	}); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		method   string
		path     func(id string) string
		body     map[string]string
		wantCode int
	}{
		{"create with port", "POST", func(string) string { return "/api/v1/agents/agent-1/servers" },
			map[string]string{"name": "a", "address": "10.0.0.5:8080"}, http.StatusBadRequest},
		{"create bare, trimmed", "POST", func(string) string { return "/api/v1/agents/agent-1/servers" },
			map[string]string{"name": "b", "address": " 10.0.0.5 "}, http.StatusCreated},
		{"update with port", "PUT", func(id string) string { return "/api/v1/servers/" + id },
			map[string]string{"address": "10.0.0.6:9000"}, http.StatusBadRequest},
		{"update empty", "PUT", func(id string) string { return "/api/v1/servers/" + id },
			map[string]string{"address": "  "}, http.StatusBadRequest},
		{"update bare", "PUT", func(id string) string { return "/api/v1/servers/" + id },
			map[string]string{"address": "app.internal"}, http.StatusOK},
	}

	id := ""
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := doRequest(t, handler, tt.method, tt.path(id), tt.body, cookie)
			if w.Code != tt.wantCode {
				t.Fatalf("%s %s: got %d, want %d: %s", tt.method, tt.path(id), w.Code, tt.wantCode, w.Body.String())
			}
			if w.Code == http.StatusBadRequest && !strings.Contains(w.Body.String(), "address") {
				t.Fatalf("400 body does not explain the address problem: %s", w.Body.String())
			}
		})
		if id == "" {
			if servers, _ := database.ListServersByAgent("agent-1"); len(servers) == 1 {
				id = servers[0].ID
				if servers[0].Address != "10.0.0.5" {
					t.Fatalf("stored address %q, want trimmed %q", servers[0].Address, "10.0.0.5")
				}
			}
		}
	}
	got, err := database.GetServer(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != "app.internal" {
		t.Fatalf("address after updates = %q, want %q", got.Address, "app.internal")
	}
}
