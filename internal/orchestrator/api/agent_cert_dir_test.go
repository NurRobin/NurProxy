package api

import (
	"encoding/json"
	"net/http"
	"path"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestReportedCertDir(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"/var/lib/nurproxy-agent/state/certs", "/var/lib/nurproxy-agent/state/certs"},
		{"/var/lib/nurproxy-agent/state/../certs/", "/var/lib/nurproxy-agent/certs"},
		{"relative/certs", ""},
		{"/var/lib/a b/certs", ""},
		{"/var/lib/certs;\nssl_certificate /etc/shadow", ""},
		{"/" + strings.Repeat("a", maxAgentCertDirLen), ""},
	}
	for _, tt := range tests {
		if got := reportedCertDir(tt.in); got != tt.want {
			t.Errorf("reportedCertDir(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// The heartbeat stores the reported cert dir and instance after validation;
// an agent that sends neither (older agent) leaves both empty.
func TestHeartbeatStoresCertDirAndInstance(t *testing.T) {
	tests := []struct {
		name         string
		body         map[string]any
		wantCertDir  string
		wantInstance string
	}{
		{
			name:        "older agent sends neither",
			body:        map[string]any{"public_ip": "1.2.3.4"},
			wantCertDir: "", wantInstance: "",
		},
		{
			name:        "named instance",
			body:        map[string]any{"cert_dir": "/var/lib/nurproxy-agent/instances/edge2/certs", "instance": "edge2"},
			wantCertDir: "/var/lib/nurproxy-agent/instances/edge2/certs", wantInstance: "edge2",
		},
		{
			name:        "default spelled out",
			body:        map[string]any{"cert_dir": "/var/lib/nurproxy-agent/state/certs", "instance": "default"},
			wantCertDir: "/var/lib/nurproxy-agent/state/certs", wantInstance: "",
		},
		{
			name:        "invalid instance is dropped",
			body:        map[string]any{"cert_dir": "/srv/certs", "instance": "edge2; rm -rf /"},
			wantCertDir: "/srv/certs", wantInstance: "",
		},
		{
			name:        "reserved instance is dropped",
			body:        map[string]any{"instance": "helper"},
			wantCertDir: "", wantInstance: "",
		},
		{
			name:        "relative cert dir is dropped",
			body:        map[string]any{"cert_dir": "certs", "instance": "edge2"},
			wantCertDir: "", wantInstance: "edge2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := testServer(t)
			seedLiveTopology(t, srv)
			w := doRequestWithAuth(t, srv.Handler(), "POST", "/api/v1/agents/agent-1/heartbeat", tt.body, liveTestToken)
			if w.Code != http.StatusOK {
				t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
			}
			agent, err := srv.db.GetAgent("agent-1")
			if err != nil {
				t.Fatal(err)
			}
			if agent.CertDir != tt.wantCertDir || agent.Instance != tt.wantInstance {
				t.Errorf("stored cert_dir=%q instance=%q, want %q %q", agent.CertDir, agent.Instance, tt.wantCertDir, tt.wantInstance)
			}
		})
	}
}

// A later beat without the fields (a downgraded agent) clears them again.
func TestHeartbeatWithoutCertDirClearsIt(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	seedLiveTopology(t, srv)
	for _, body := range []map[string]any{
		{"cert_dir": "/srv/certs", "instance": "edge2"},
		{"public_ip": "1.2.3.4"},
	} {
		if w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", body, liveTestToken); w.Code != http.StatusOK {
			t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
		}
	}
	agent, err := srv.db.GetAgent("agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if agent.CertDir != "" || agent.Instance != "" {
		t.Errorf("cert_dir=%q instance=%q after a beat without them, want both empty", agent.CertDir, agent.Instance)
	}
}

// reportAgentSelf stores what agent agentID reported about itself.
func reportAgentSelf(t *testing.T, srv *Server, agentID string, u db.HeartbeatUpdate) {
	t.Helper()
	prev, err := srv.db.GetAgent(agentID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.ApplyHeartbeat(prev, u); err != nil {
		t.Fatal(err)
	}
}

// A cert-only domain's paths point into the directory its agent reports;
// without a report they use the default directory.
func TestCertOnlyPathsFollowAgentCertDir(t *testing.T) {
	tests := []struct {
		name    string
		certDir string
		wantDir string
	}{
		{"older agent", "", defaultAgentCertDir},
		{"reported", "/var/lib/nurproxy-agent/instances/edge2/certs", "/var/lib/nurproxy-agent/instances/edge2/certs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, srv := seedCertFixture(t, nil, true)
			reportAgentSelf(t, srv, "agent-1", db.HeartbeatUpdate{CertDir: tt.certDir})
			c, ok := listCerts(t, f)["co.example.com"]
			if !ok {
				t.Fatal("cert-only host missing")
			}
			if want := tt.wantDir + "/co.example.com.crt"; c.CertPath != want {
				t.Errorf("cert_path = %q, want %q", c.CertPath, want)
			}
			if want := tt.wantDir + "/co.example.com.key.plain"; c.KeyPath != want {
				t.Errorf("key_path = %q, want %q", c.KeyPath, want)
			}
		})
	}
}

// The config preview uses the agent's reported cert dir.
func TestRenderDomainPreviewUsesReportedCertDir(t *testing.T) {
	srv, _ := testServer(t)
	dom := makePreviewDomain(t, srv, "existing", "nginx")
	reportAgentSelf(t, srv, "a1", db.HeartbeatUpdate{ProxyMode: "existing", CertDir: "/var/lib/nurproxy-agent/instances/edge2/certs"})
	server, _ := srv.db.GetServer(dom.ServerID)

	_, cfg, err := srv.renderDomainPreview(dom, server, "app.example.com")
	if err != nil {
		t.Fatalf("renderDomainPreview: %v", err)
	}
	text, _ := cfg.(string)
	for _, want := range []string{
		"ssl_certificate /var/lib/nurproxy-agent/instances/edge2/certs/app.example.com.crt",
		"ssl_certificate_key /var/lib/nurproxy-agent/instances/edge2/certs/app.example.com.key.plain",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("preview missing %q:\n%s", want, text)
		}
	}
}

// The preview shows the custom error page exactly when the reconciler would
// push one: a page is set and the agent serves error pages.
func TestRenderDomainPreviewErrorPage(t *testing.T) {
	ownHTML := "<html><body>own page</body></html>"
	tests := []struct {
		name     string
		backend  string // "nginx" (existing mode) or "caddy" (built-in)
		capable  bool
		own      bool
		global   bool
		wantPage string // digest source HTML of the page shown, "" = none
	}{
		{name: "nginx, own page, capable agent", backend: "nginx", capable: true, own: true, wantPage: ownHTML},
		{name: "nginx, global page, capable agent", backend: "nginx", capable: true, global: true, wantPage: errorpage.Default()},
		{name: "nginx, own page wins over global", backend: "nginx", capable: true, own: true, global: true, wantPage: ownHTML},
		{name: "nginx, page set, agent without the capability", backend: "nginx", own: true},
		{name: "nginx, capable agent, no page", backend: "nginx", capable: true},
		{name: "caddy, own page, capable agent", backend: "caddy", capable: true, own: true, wantPage: ownHTML},
		{name: "caddy, page set, agent without the capability", backend: "caddy", own: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := testServer(t)
			mode, kind := "existing", "nginx"
			if tt.backend == "caddy" {
				mode, kind = "built-in", ""
			}
			dom := makePreviewDomain(t, srv, mode, kind)
			reportAgentSelf(t, srv, "a1", db.HeartbeatUpdate{ProxyMode: mode, Capabilities: &models.ProxyCapabilities{ErrorPage: tt.capable}})
			if tt.own {
				if _, err := srv.db.SetDomainErrorPage(dom.ID, ownHTML); err != nil {
					t.Fatal(err)
				}
			}
			if tt.global {
				raw, err := errorpage.Setting{Enabled: true, Mode: errorpage.ModeBuiltin}.Encode()
				if err != nil {
					t.Fatal(err)
				}
				if err := srv.db.SetSetting(errorpage.SettingKey, raw); err != nil {
					t.Fatal(err)
				}
			}
			server, _ := srv.db.GetServer(dom.ServerID)

			backend, cfg, err := srv.renderDomainPreview(dom, server, "app.example.com")
			if err != nil {
				t.Fatalf("renderDomainPreview: %v", err)
			}
			if backend != tt.backend {
				t.Fatalf("backend = %q, want %q", backend, tt.backend)
			}
			var text string
			switch c := cfg.(type) {
			case string:
				text = c
			case json.RawMessage:
				text = string(c)
			default:
				t.Fatalf("preview config is %T", cfg)
			}
			hasPage := strings.Contains(text, proxymodel.ErrorPageURI) || strings.Contains(text, "errorpage-")
			if tt.wantPage == "" {
				if hasPage {
					t.Errorf("preview shows an error page, want none:\n%s", text)
				}
				return
			}
			dirName := "errorpages"
			if tt.backend == "caddy" {
				dirName = "errorpages-caddy"
			}
			wantPath := "/var/lib/nurproxy-agent/" + dirName + "/" + proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest(tt.wantPage))
			// Caddy serves the file from its directory (file_server root), the
			// file backends name the whole path.
			for _, want := range []string{path.Dir(wantPath), path.Base(wantPath)} {
				if !strings.Contains(text, want) {
					t.Errorf("preview missing error page file part %s:\n%s", want, text)
				}
			}
			if tt.backend == "nginx" && !strings.Contains(text, "error_page ") {
				t.Errorf("nginx preview missing error_page:\n%s", text)
			}
		})
	}
}

// An empty instance means the default instance only when the agent announced
// the instance report and sent a valid name; otherwise the list says it is
// unknown, so the dashboard never hands the default agent's group to it.
func TestHeartbeatInstanceReported(t *testing.T) {
	feature := []string{models.AgentFeatureInstance}
	tests := []struct {
		name string
		body map[string]any
		want bool
	}{
		{"older agent", map[string]any{"public_ip": "1.2.3.4"}, false},
		{"older agent with cert dir", map[string]any{"cert_dir": "/var/lib/nurproxy-agent/certs"}, false},
		{"default instance", map[string]any{"features": feature}, true},
		{"default spelled out", map[string]any{"features": feature, "instance": "default"}, true},
		{"named instance", map[string]any{"features": feature, "instance": "edge2"}, true},
		{"invalid name", map[string]any{"features": feature, "instance": "edge2; rm -rf /"}, false},
		{"reserved name", map[string]any{"features": feature, "instance": "helper"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := testServer(t)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			seedLiveTopology(t, srv)
			if got := listedInstanceReported(t, h, cookie); got {
				t.Fatal("instance_reported before any beat, want false")
			}
			if w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", tt.body, liveTestToken); w.Code != http.StatusOK {
				t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
			}
			if got := listedInstanceReported(t, h, cookie); got != tt.want {
				t.Errorf("instance_reported = %v, want %v", got, tt.want)
			}
		})
	}

	// A downgraded agent stops announcing it, and the next beat says so.
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedLiveTopology(t, srv)
	for i, body := range []map[string]any{{"features": feature}, {"public_ip": "1.2.3.4"}} {
		if w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", body, liveTestToken); w.Code != http.StatusOK {
			t.Fatalf("heartbeat %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	if listedInstanceReported(t, h, cookie) {
		t.Error("instance_reported after a beat without the feature, want false")
	}
}

// listedInstanceReported returns agent-1's instance_reported from the agent list.
func listedInstanceReported(t *testing.T, h http.Handler, cookie *http.Cookie) bool {
	t.Helper()
	w := doRequest(t, h, "GET", "/api/v1/agents", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("list agents: %d %s", w.Code, w.Body.String())
	}
	var list []struct {
		ID               string `json:"id"`
		InstanceReported *bool  `json:"instance_reported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.ID == "agent-1" {
			return a.InstanceReported != nil && *a.InstanceReported
		}
	}
	t.Fatal("agent-1 not listed")
	return false
}
