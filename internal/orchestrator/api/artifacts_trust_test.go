package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestValidateArtifactContent(t *testing.T) {
	tests := []struct {
		name    string
		backend string
		content string
		wantErr string // substring; empty means valid
	}{
		{"caddy route object", "caddy", `{"handle":[]}`, ""},
		{"caddy pretty-printed", "caddy", "{\n  \"handle\": []\n}\n", ""},
		{"caddy truncated", "caddy", "{\n  \"handle\": [\n", "ends early"},
		{"caddy syntax error has line", "caddy", "{\n  \"handle\": [],\n  oops\n}", "line 3"},
		{"caddy array is not a route", "caddy", `[]`, "one JSON object"},
		{"empty", "caddy", "  \n", "empty"},
		{"nginx balanced", "nginx", "server {\n  location / { proxy_pass http://a; }\n}\n", ""},
		{"nginx brace in comment and string", "nginx", "server { # }\n  return 200 \"}\";\n}\n", ""},
		{"nginx unclosed", "nginx", "server {\n  location / {\n}\n", "line 1"},
		{"nginx stray close", "nginx", "server {}\n}\n", "unexpected }"},
		{"apache balanced", "apache", "<VirtualHost *:80>\n  ServerName a\n</VirtualHost>\n", ""},
		{"apache unclosed", "apache", "<VirtualHost *:80>\n  ServerName a\n", "never closed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateArtifactContent(tc.backend, tc.content)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestEditArtifactContent_rejectsBrokenJSON(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedDomainArtifact(t, srv, "agent-1", "dom-1", `{"handle":[]}`)

	w := doRequest(t, h, "PUT", "/api/v1/artifacts/dom-1/content",
		map[string]string{"content": `{"handle":[`}, cookie)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d %s", w.Code, w.Body.String())
	}
	got, _ := srv.db.GetConfigArtifact("dom-1")
	if got.LiveVersion != 1 || got.Source != models.ArtifactSourceGenerated {
		t.Errorf("broken edit was stored: %+v", got)
	}
}

func TestEditArtifactContent_goesApplying(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedDomainArtifact(t, srv, "agent-1", "dom-1", `{"handle":[]}`)

	w := doRequest(t, h, "PUT", "/api/v1/artifacts/dom-1/content",
		map[string]string{"content": "{\n  \"handle\": [{\"handler\": \"static_response\"}]\n}"}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", w.Code, w.Body.String())
	}
	got, _ := srv.db.GetConfigArtifact("dom-1")
	if got.ApplyState != models.ArtifactStateApplying {
		t.Errorf("state = %s, want applying until the agent ACKs", got.ApplyState)
	}
}

func TestAccept_checksumOnlyDriftIsRefused(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedArtifact(t, srv, "agent-1", "dom-1", `{"handle":[]}`)
	if err := srv.db.MarkConfigArtifactDrifted("dom-1"); err != nil {
		t.Fatal(err)
	}

	w := doRequest(t, h, "POST", "/api/v1/artifacts/dom-1/accept", nil, cookie)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 without host content, got %d %s", w.Code, w.Body.String())
	}
	got, _ := srv.db.GetConfigArtifact("dom-1")
	if !got.Drifted {
		t.Error("drift flag was cleared although nothing was kept")
	}
}

func TestRollback_generatedDomainArtifactIsPinned(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	art := seedDomainArtifact(t, srv, "agent-1", "dom-1", `{"handle":[]}`)
	_ = art
	if _, err := srv.db.AppendConfigArtifactVersion("dom-1", `{"handle":["redirect"]}`, models.ArtifactSourceGenerated, "agent:agent-1", "apply"); err != nil {
		t.Fatal(err)
	}

	w := doRequest(t, h, "POST", "/api/v1/artifacts/dom-1/rollback", map[string]int{"version": 1}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("rollback: %d %s", w.Code, w.Body.String())
	}
	got, _ := srv.db.GetConfigArtifact("dom-1")
	if got.Source != models.ArtifactSourceManual || got.Content != `{"handle":[]}` || got.LiveVersion != 3 {
		t.Errorf("rollback not pinned: %+v", got)
	}
}

func TestBulk_selectedIDsAndSkipsChecksumOnly(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	for _, id := range []string{"dom-1", "dom-2", "dom-3"} {
		seedArtifact(t, srv, "agent-1", id, `{"handle":[]}`)
	}
	// dom-1 and dom-2 carry host content, dom-3 only a checksum.
	for _, id := range []string{"dom-1", "dom-2"} {
		if _, _, err := srv.db.ReconcileArtifactChecksum(id, "agent-1", "other", `{"handle":["host"]}`); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.db.MarkConfigArtifactDrifted("dom-3"); err != nil {
		t.Fatal(err)
	}

	w := doRequest(t, h, "POST", "/api/v1/artifacts/bulk",
		map[string]any{"action": "accept", "ids": []string{"dom-1", "dom-3"}}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("bulk: %d %s", w.Code, w.Body.String())
	}
	var resp map[string]float64
	_ = json.NewDecoder(w.Body).Decode(&resp)
	if resp["resolved"] != 1 || resp["skipped"] != 1 || resp["total"] != 2 {
		t.Errorf("bulk response = %v, want resolved 1, skipped 1, total 2", resp)
	}
	for id, wantDrift := range map[string]bool{"dom-1": false, "dom-2": true, "dom-3": true} {
		got, _ := srv.db.GetConfigArtifact(id)
		if got.Drifted != wantDrift {
			t.Errorf("%s drifted = %t, want %t", id, got.Drifted, wantDrift)
		}
	}
}

// TestDomainConfig_manualArtifactIsReportedManual: after a raw edit on the
// Config page the domain dialog must learn that its settings no longer apply,
// and a later settings change must say it had no effect.
func TestDomainConfig_manualArtifactIsReportedManual(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	domainID, fqdn := seedDomainTopology(t, srv, cookie)
	id := strconv.FormatInt(domainID, 10)
	art := &models.ConfigArtifact{
		ID: "dom-" + id, AgentID: "agent-1", Backend: "nginx",
		Target:   models.Target{Kind: models.TargetKindFile, Path: "/etc/nginx/sites-available/" + fqdn + ".conf"},
		Source:   models.ArtifactSourceGenerated,
		DomainID: &domainID,
		Content:  "server { server_name " + fqdn + "; }\n",
	}
	if err := database.CreateConfigArtifact(art, "test", "apply"); err != nil {
		t.Fatal(err)
	}

	// Generated: settings changes apply, no warning.
	w := doRequest(t, h, "PUT", "/api/v1/domains/"+id, map[string]any{"force_https": true}, cookie)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "manual_override") {
		t.Fatalf("generated domain PUT: %d %s", w.Code, w.Body.String())
	}

	w = doRequest(t, h, "PUT", "/api/v1/artifacts/dom-"+id+"/content",
		map[string]string{"content": "server { server_name " + fqdn + "; listen 8443; }\n"}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("raw edit: %d %s", w.Code, w.Body.String())
	}

	w = doRequest(t, h, "GET", "/api/v1/domains/"+id+"/config", nil, cookie)
	var cfg struct {
		Manual       bool   `json:"manual"`
		ManualSource string `json:"manual_source"`
		ArtifactID   string `json:"artifact_id"`
	}
	_ = json.NewDecoder(w.Body).Decode(&cfg)
	if !cfg.Manual || cfg.ManualSource != "artifact" || cfg.ArtifactID != "dom-"+id {
		t.Errorf("domain config after raw edit = %+v, want manual from artifact", cfg)
	}

	w = doRequest(t, h, "PUT", "/api/v1/domains/"+id, map[string]any{"force_https": false}, cookie)
	var upd struct {
		ID             int64  `json:"id"`
		ManualOverride bool   `json:"manual_override"`
		Warning        string `json:"warning"`
	}
	_ = json.NewDecoder(w.Body).Decode(&upd)
	if w.Code != http.StatusOK || !upd.ManualOverride || upd.Warning == "" || upd.ID != domainID {
		t.Errorf("manual domain PUT = %d %+v, want 200 with manual_override + warning + domain fields", w.Code, upd)
	}

	// Changing only the DNS proxied flag still reaches Cloudflare: no warning.
	w = doRequest(t, h, "PUT", "/api/v1/domains/"+id, map[string]any{"proxied": true}, cookie)
	if strings.Contains(w.Body.String(), "manual_override") {
		t.Errorf("proxied-only PUT warned: %s", w.Body.String())
	}

	// Reset to generated clears the manual state.
	w = doRequest(t, h, "POST", "/api/v1/domains/"+id+"/config/reset", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", w.Code, w.Body.String())
	}
	w = doRequest(t, h, "GET", "/api/v1/domains/"+id+"/config", nil, cookie)
	cfg.Manual = true
	_ = json.NewDecoder(w.Body).Decode(&cfg)
	if cfg.Manual {
		t.Error("still manual after reset")
	}
}
