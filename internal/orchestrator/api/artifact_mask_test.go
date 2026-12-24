package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// seedNginxArtifact inserts an agent + a manual nginx file artifact for the
// mask / edit / reset tests.
func seedNginxArtifact(t *testing.T, srv *Server, agentID, artifactID, content string) *models.ConfigArtifact {
	t.Helper()
	if _, err := srv.db.GetAgent(agentID); err != nil {
		a := &models.Agent{ID: agentID, Name: agentID, FQDN: agentID + ".example.com", Status: models.AgentStatusAdopted}
		if cErr := srv.db.CreateAgent(a); cErr != nil {
			t.Fatalf("CreateAgent: %v", cErr)
		}
	}
	art := &models.ConfigArtifact{
		ID:      artifactID,
		AgentID: agentID,
		Backend: "nginx",
		Target:  models.Target{Kind: models.TargetKindFile, Path: "/etc/nginx/sites-available/" + artifactID + ".conf"},
		Source:  models.ArtifactSourceManual,
		Content: content,
	}
	if err := srv.db.CreateConfigArtifact(art, "tester", "seed"); err != nil {
		t.Fatalf("CreateConfigArtifact: %v", err)
	}
	return art
}

// TestArtifactMask_cleanNginx_returnsStructuredRoute parses a clean nginx vhost
// into the structured mask and asserts OK + recovered fields.
func TestArtifactMask_cleanNginx_returnsStructuredRoute(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	content := `server {
    listen 80;
    server_name app.example.com;
    location / {
        proxy_pass http://10.0.0.4:8080;
        proxy_set_header Host $host;
    }
}`
	seedNginxArtifact(t, srv, "agent-1", "art-1", content)

	w := doRequest(t, h, "GET", "/api/v1/artifacts/art-1/mask", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("mask: %d %s", w.Code, w.Body.String())
	}
	var resp maskResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK {
		t.Fatalf("expected OK mask; notes=%v unparsed=%v", resp.Notes, resp.Unparsed)
	}
	if resp.Route.Host != "app.example.com" || resp.Route.Upstream.Port != 8080 {
		t.Errorf("recovered route = %+v", resp.Route)
	}
}

// TestArtifactMask_unparseableNginx_preservesRawNotOK asserts the mask never
// destroys text: an unknown directive comes back in Unparsed with OK=false.
func TestArtifactMask_unparseableNginx_preservesRawNotOK(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	content := `server {
    listen 80;
    server_name x.example.com;
    gzip on;
    location / { proxy_pass http://10.0.0.1:80; }
}`
	seedNginxArtifact(t, srv, "agent-1", "art-2", content)

	w := doRequest(t, h, "GET", "/api/v1/artifacts/art-2/mask", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("mask: %d", w.Code)
	}
	var resp maskResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.OK {
		t.Error("expected OK=false for unparseable content")
	}
	found := false
	for _, u := range resp.Unparsed {
		if u == "gzip on" {
			found = true
		}
	}
	if !found {
		t.Errorf("unparseable text not preserved: %v", resp.Unparsed)
	}
}

// TestArtifactMask_caddyBackend_rawOnly asserts the caddy backend returns a
// raw-only mask (no structured caddy parser yet) without erroring.
func TestArtifactMask_caddyBackend_rawOnly(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedArtifact(t, srv, "agent-1", "dom-1", `{"handle":[]}`)

	w := doRequest(t, h, "GET", "/api/v1/artifacts/dom-1/mask", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("mask: %d", w.Code)
	}
	var resp maskResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.OK {
		t.Error("expected caddy mask to be raw-only (OK=false)")
	}
	if resp.Backend != "caddy" {
		t.Errorf("backend = %q", resp.Backend)
	}
}

// TestEditArtifactContent_generatedFlipsToManual asserts a raw edit of a
// generated artifact flips its source to manual and records a new version.
func TestEditArtifactContent_generatedFlipsToManual(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedDomainArtifact(t, srv, "agent-1", "dom-1", `{"handle":[]}`)

	w := doRequest(t, h, "PUT", "/api/v1/artifacts/dom-1/content",
		map[string]string{"content": `{"handle":[{"handler":"static_response","body":"edited"}]}`}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", w.Code, w.Body.String())
	}

	art, err := srv.db.GetConfigArtifact("dom-1")
	if err != nil {
		t.Fatal(err)
	}
	if art.Source != models.ArtifactSourceManual {
		t.Errorf("source = %q, want manual after raw edit", art.Source)
	}
	if art.Content != `{"handle":[{"handler":"static_response","body":"edited"}]}` {
		t.Errorf("content not updated: %q", art.Content)
	}
}

// TestResetArtifactToModel_requiresDomain asserts reset-to-model refuses an
// artifact with no backing domain.
func TestResetArtifactToModel_requiresDomain(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedNginxArtifact(t, srv, "agent-1", "art-1", "server {}")

	w := doRequest(t, h, "POST", "/api/v1/artifacts/art-1/reset-to-model", nil, cookie)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-model-backed artifact, got %d", w.Code)
	}
}

func TestValidateCaddyRouteJSON_types(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr string // substring; "" = valid
	}{
		{"minimal", `{"handle":[]}`, ""},
		{"proxy", `{"match":[{"host":["a.example.com"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:3000"}]}],"terminal":true}`, ""},
		{"placeholder dial", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"{http.vars.up}"}]}]}`, ""},
		{"unix socket dial", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"unix//run/app.sock"}]}]}`, ""},
		{"unix h2c socket dial", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"unix+h2c//run/app.sock"}]}]}`, ""},
		{"unix socket without path", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"unix/"}]}]}`, "needs host and port"},
		{"dynamic upstreams only", `{"handle":[{"handler":"reverse_proxy","dynamic_upstreams":{"source":"srv","name":"_app._tcp.example.com"}}]}`, ""},
		{"dynamic upstreams with empty static list", `{"handle":[{"handler":"reverse_proxy","upstreams":[],"dynamic_upstreams":{"source":"a","name":"app.internal","port":"8080"}}]}`, ""},
		{"dynamic upstreams still check static dials", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5"}],"dynamic_upstreams":{"source":"a"}}]}`, "needs host and port"},
		{"empty upstreams", `{"handle":[{"handler":"reverse_proxy","upstreams":[]}]}`, "handle[0].upstreams must be a list"},
		{"unknown handler left alone", `{"handle":[{"handler":"file_server","root":5}]}`, ""},
		{"dial number", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":3001}]}]}`, "handle[0].upstreams[0].dial must be a string"},
		{"dial without port", `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5"}]}]}`, "needs host and port"},
		{"no upstreams", `{"handle":[{"handler":"reverse_proxy"}]}`, "needs \"upstreams\""},
		{"nested subroute", `{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":true}]}]}]}]}`, "handle[0].routes[0].handle[0].upstreams[0].dial"},
		{"host not list", `{"match":[{"host":"a.example.com"}],"handle":[]}`, "match[0].host must be a list of strings"},
		{"terminal string", `{"terminal":"yes","handle":[]}`, "terminal must be true or false"},
		{"handler missing", `{"handle":[{"upstreams":[]}]}`, "needs a \"handler\" name"},
		{"handle string", `{"handle":["x"]}`, "handle[0] must be a handler object"},
		{"header value string", `{"handle":[{"handler":"headers","response":{"set":{"X-A":"b"}}}]}`, "handle[0].response.set.X-A must be a list of strings"},
		{"body limit in bytes", `{"handle":[{"handler":"request_body","max_size":10485760}]}`, ""},
		{"body limit with unit", `{"handle":[{"handler":"request_body","max_size":"10MB"}]}`, "handle[0].max_size must be a size in bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateCaddyRouteJSON(tt.content)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateCaddyRouteJSON_generatedRoutesPass(t *testing.T) {
	for _, f := range []string{"full.golden.json", "full_path_routes.golden.json"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "shared", "caddygen", "testdata", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := validateCaddyRouteJSON(string(b)); err != nil {
			t.Errorf("%s: generated route refused: %v", f, err)
		}
	}
}

func TestVersionNote(t *testing.T) {
	tests := []struct {
		code   string
		params map[string]string
		pinned bool
		want   string
	}{
		{noteRawEdit, nil, false, "raw_edit"},
		{noteRawEdit, nil, true, "raw_edit?pinned=1"},
		{noteRollback, map[string]string{"version": "3"}, true, "rollback?pinned=1&version=3"},
	}
	for _, tt := range tests {
		if got := versionNote(tt.code, tt.params, tt.pinned); got != tt.want {
			t.Errorf("versionNote(%s) = %q, want %q", tt.code, got, tt.want)
		}
	}
}

func TestEditArtifactContent_notePinsDomainRoute(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	domID, _ := seedDomainTopology(t, srv, cookie)
	art := &models.ConfigArtifact{
		ID: "dom-x", AgentID: "agent-1", DomainID: &domID, Backend: "caddy",
		Target:  models.Target{Kind: models.TargetKindCaddyRoute, Path: "caddy:route:dom-x"},
		Source:  models.ArtifactSourceGenerated,
		Content: `{"handle":[]}`,
	}
	if err := srv.db.CreateConfigArtifact(art, "tester", "seed"); err != nil {
		t.Fatal(err)
	}
	w := doRequest(t, h, "PUT", "/api/v1/artifacts/dom-x/content",
		map[string]string{"content": `{"handle":[{"handler":"static_response"}]}`}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", w.Code, w.Body.String())
	}
	var ver models.ConfigArtifactVersion
	if err := json.NewDecoder(w.Body).Decode(&ver); err != nil {
		t.Fatal(err)
	}
	if ver.Note != "raw_edit?pinned=1" {
		t.Errorf("note = %q, want raw_edit?pinned=1", ver.Note)
	}
}

func TestResetArtifactToModel_dryRunPreviewsWithoutStaging(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	domID, _ := seedDomainTopology(t, srv, cookie)
	// The preview follows the agent's current proxy: run it built-in, so the
	// route is rendered here byte for byte.
	if err := srv.db.UpdateAgentHealth("agent-1", "", "", "", true, "built-in"); err != nil {
		t.Fatal(err)
	}
	art := &models.ConfigArtifact{
		ID: "dom-y", AgentID: "agent-1", DomainID: &domID, Backend: "caddy",
		Target:  models.Target{Kind: models.TargetKindCaddyRoute, Path: "caddy:route:dom-y"},
		Source:  models.ArtifactSourceManual,
		Content: `{"handle":[]}`,
	}
	if err := srv.db.CreateConfigArtifact(art, "tester", "seed"); err != nil {
		t.Fatal(err)
	}
	before, _ := srv.db.GetConfigArtifact("dom-y")

	w := doRequest(t, h, "POST", "/api/v1/artifacts/dom-y/reset-to-model?dry=1", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("dry reset: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Content string `json:"content"`
		Exact   bool   `json:"exact"`
	}
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Exact || !strings.Contains(resp.Content, "10.0.0.1:8080") {
		t.Errorf("preview = %+v, want exact caddy route dialing 10.0.0.1:8080", resp)
	}
	after, _ := srv.db.GetConfigArtifact("dom-y")
	if after.LiveVersion != before.LiveVersion || after.Source != models.ArtifactSourceManual {
		t.Errorf("dry run changed the artifact: %+v", after)
	}
}

// TestArtifactEdit_validatesWithCurrentBackend covers an artifact whose stored
// backend label no longer matches the agent serving its domain: raw edits and
// the mask follow the agent's current proxy (backendForDomain), as the domain
// config editor does, not the stale label.
func TestArtifactEdit_validatesWithCurrentBackend(t *testing.T) {
	const nginxText = "server {\n    listen 80;\n    server_name health.example.com;\n    location / { proxy_pass http://10.0.0.1:8080; }\n}\n"
	const caddyRoute = `{"match":[{"host":["health.example.com"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.1:8080"}]}]}`
	tests := []struct {
		name        string
		proxyMode   string // the agent's live mode
		label       string // the (wrong) backend stored on the artifact
		content     string
		wantCode    int
		wantBackend string
	}{
		{"existing nginx, labeled caddy: nginx text accepted", "existing", "caddy", nginxText, http.StatusOK, "nginx"},
		{"existing nginx, labeled caddy: broken nginx refused", "existing", "caddy", "server {\n listen 80;\n", http.StatusBadRequest, "nginx"},
		{"built-in, labeled nginx: route JSON accepted", "built-in", "nginx", caddyRoute, http.StatusOK, "caddy"},
		{"built-in, labeled nginx: nginx text refused", "built-in", "nginx", nginxText, http.StatusBadRequest, "caddy"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := testServer(t)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			domainID, _ := seedDomainTopology(t, srv, cookie)
			if err := srv.db.UpdateAgentHealth("agent-1", "", "", "", true, tc.proxyMode); err != nil {
				t.Fatal(err)
			}
			id := artifactIDForDomainID(domainID)
			if _, err := srv.db.GetConfigArtifact(id); err == nil {
				if err := srv.db.DeleteConfigArtifact(id); err != nil {
					t.Fatalf("DeleteConfigArtifact: %v", err)
				}
			}
			art := &models.ConfigArtifact{
				ID: id, AgentID: "agent-1", Backend: tc.label, DomainID: &domainID,
				Target:  models.Target{Kind: models.TargetKindFile, Path: "/etc/nginx/sites-available/health.conf"},
				Source:  models.ArtifactSourceGenerated,
				Content: "# old\n",
			}
			if err := srv.db.CreateConfigArtifact(art, "tester", "seed"); err != nil {
				t.Fatalf("CreateConfigArtifact: %v", err)
			}

			w := doRequest(t, h, "GET", "/api/v1/artifacts/"+id+"/mask", nil, cookie)
			var mask maskResponse
			if err := json.NewDecoder(w.Body).Decode(&mask); err != nil {
				t.Fatal(err)
			}
			if mask.Backend != tc.wantBackend {
				t.Errorf("mask backend = %q, want %q", mask.Backend, tc.wantBackend)
			}

			w = doRequest(t, h, "PUT", "/api/v1/artifacts/"+id+"/content", map[string]string{"content": tc.content}, cookie)
			if w.Code != tc.wantCode {
				t.Errorf("edit: got %d (%s), want %d", w.Code, strings.TrimSpace(w.Body.String()), tc.wantCode)
			}
		})
	}
}
