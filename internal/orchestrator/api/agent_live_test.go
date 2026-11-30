package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestBackendPorts(t *testing.T) {
	domains := []models.Domain{
		{ServerID: "a", Port: 3000},
		{ServerID: "a", Port: 3000}, // a second domain on the same port
		{ServerID: "a", Port: 8080, BackupServerIDs: []string{"b"}},
		{ServerID: "a", Port: 9000, CertOnly: true},
		{ServerID: "a", Port: 9001, Status: models.DomainStatusDeleting},
		{ServerID: "c", Port: 80, ProxyConfig: models.ProxyConfig{Routes: []models.PathRoute{{Path: "/api", ServerID: "d", Port: 4000}}}},
		{ServerID: "e", Port: 0},
	}
	want := map[string][]int{"a": {3000, 8080}, "b": {8080}, "c": {80}, "d": {4000}}
	if got := backendPorts(domains); !reflect.DeepEqual(got, want) {
		t.Errorf("backendPorts = %v, want %v", got, want)
	}
}

const liveTestToken = "np_ag_livetoken1234567890123456789012345678901234567890123456789"

// seedLiveTopology creates a built-in agent that can authenticate, one server
// and one domain on port 8080.
func seedLiveTopology(t *testing.T, srv *Server) {
	t.Helper()
	database := srv.db
	if err := database.CreateProvider(&models.Provider{ID: "prov-1", Type: "cloudflare", Name: "CF", Config: `{"api_token":"test"}`}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", ExternalID: "ext-1", Name: "example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAgent(&models.Agent{
		ID: "agent-1", Name: "edge1", FQDN: "edge1.example.com", TokenHash: auth.HashToken(liveTestToken),
		DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted,
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "app", Address: "10.0.0.5"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateServer(&models.Server{ID: "srv-idle", AgentID: "agent-1", Name: "idle", Address: "10.0.0.6"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateDomain(&models.Domain{Subdomain: "app", ZoneID: "zone-1", ServerID: "srv-1", Port: 8080, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}); err != nil {
		t.Fatal(err)
	}
}

type listedServer struct {
	ID     string                `json:"id"`
	Probes *[]models.ServerProbe `json:"probes"`
}

func listServers(t *testing.T, h http.Handler, cookie *http.Cookie) map[string]listedServer {
	t.Helper()
	w := doRequest(t, h, "GET", "/api/v1/agents/agent-1/servers", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("list servers: %d %s", w.Code, w.Body.String())
	}
	var list []listedServer
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	out := map[string]listedServer{}
	for _, s := range list {
		out[s.ID] = s
	}
	return out
}

// The heartbeat answer names what to check; the results come back on a later
// beat and show up per server. An agent that sends no results (it predates
// the feature) leaves its servers unknown, never "reachable".
func TestHeartbeat_backendProbes(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedLiveTopology(t, srv)
	checked := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	// Beat of an agent without backend checks.
	w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", map[string]any{"public_ip": "1.2.3.4"}, liveTestToken)
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	var answer struct {
		ProbeTargets []models.ProbeTarget `json:"probe_targets"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	if want := []models.ProbeTarget{{Address: "10.0.0.5", Port: 8080}}; !reflect.DeepEqual(answer.ProbeTargets, want) {
		t.Fatalf("probe_targets = %v, want %v", answer.ProbeTargets, want)
	}
	if got := listServers(t, h, cookie); got["srv-1"].Probes != nil || got["srv-idle"].Probes != nil {
		t.Fatalf("an agent without checks must leave servers unknown, got %+v", got)
	}

	steps := []struct {
		name     string
		probes   []models.BackendProbe
		wantUsed *[]models.ServerProbe // srv-1
		wantIdle bool                  // srv-idle has a (then empty) list
	}{
		{
			name:     "asked, not checked yet",
			probes:   []models.BackendProbe{},
			wantUsed: nil,
			wantIdle: true,
		},
		{
			name:     "unreachable",
			probes:   []models.BackendProbe{{Address: "10.0.0.5", Port: 8080, OK: false, Since: &checked, CheckedAt: checked, Error: "connection refused"}},
			wantUsed: &[]models.ServerProbe{{Port: 8080, OK: false, Since: &checked, CheckedAt: checked, Error: "connection refused"}},
			wantIdle: true,
		},
		{
			name:     "reachable again",
			probes:   []models.BackendProbe{{Address: "10.0.0.5", Port: 8080, OK: true, Since: &checked, CheckedAt: checked}, {Address: "10.9.9.9", Port: 1, OK: false, CheckedAt: checked}},
			wantUsed: &[]models.ServerProbe{{Port: 8080, OK: true, Since: &checked, CheckedAt: checked}},
			wantIdle: true,
		},
	}
	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", map[string]any{"backend_probes": st.probes}, liveTestToken)
			if w.Code != http.StatusOK {
				t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
			}
			got := listServers(t, h, cookie)
			if !reflect.DeepEqual(got["srv-1"].Probes, st.wantUsed) {
				t.Errorf("srv-1 probes = %+v, want %+v", got["srv-1"].Probes, st.wantUsed)
			}
			if idle := got["srv-idle"].Probes; (idle != nil) != st.wantIdle || (idle != nil && len(*idle) != 0) {
				t.Errorf("srv-idle probes = %+v, want an empty list", idle)
			}
		})
	}

	// A report older than the TTL says nothing about now.
	srv.live.mu.Lock()
	stale := srv.live.agents["agent-1"]
	stale.at = time.Now().Add(-liveReportTTL - time.Second)
	srv.live.agents["agent-1"] = stale
	srv.live.mu.Unlock()
	if got := listServers(t, h, cookie); got["srv-1"].Probes != nil {
		t.Errorf("a stale report must leave the server unknown, got %+v", got["srv-1"].Probes)
	}
}

func TestListAgents_proxyRetry(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedLiveTopology(t, srv)
	next := time.Date(2026, 11, 30, 12, 0, 20, 0, time.UTC)

	tests := []struct {
		name      string
		running   bool
		retry     *models.ProxyRetry
		wantRetry bool
	}{
		{name: "down and retrying", running: false, retry: &models.ProxyRetry{Attempts: 3, NextAt: &next, LastError: "bind: address already in use"}, wantRetry: true},
		{name: "down, older agent reports nothing", running: false, retry: nil, wantRetry: false},
		{name: "running drops a leftover report", running: true, retry: &models.ProxyRetry{Attempts: 1}, wantRetry: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", map[string]any{
				"caddy_running": tc.running, "proxy_retry": tc.retry, "features": []string{models.AgentFeatureProxyRestart},
			}, liveTestToken)
			if w.Code != http.StatusOK {
				t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
			}
			w = doRequest(t, h, "GET", "/api/v1/agents", nil, cookie)
			var agents []models.Agent
			if err := json.Unmarshal(w.Body.Bytes(), &agents); err != nil || len(agents) != 1 {
				t.Fatalf("list agents: %v %s", err, w.Body.String())
			}
			if (agents[0].ProxyRetry != nil) != tc.wantRetry {
				t.Errorf("proxy_retry = %+v, want present=%v", agents[0].ProxyRetry, tc.wantRetry)
			}
			if tc.wantRetry && (agents[0].ProxyRetry.Attempts != 3 || !agents[0].ProxyRetry.NextAt.Equal(next)) {
				t.Errorf("proxy_retry = %+v", agents[0].ProxyRetry)
			}
			if !reflect.DeepEqual(agents[0].Features, []string{models.AgentFeatureProxyRestart}) {
				t.Errorf("features = %v", agents[0].Features)
			}
		})
	}
}

func TestRestartAgentProxy(t *testing.T) {
	tests := []struct {
		name       string
		existing   bool
		connected  bool
		features   []string
		wantCode   int
		wantReason string
	}{
		{name: "restart is sent down the stream", connected: true, features: []string{models.AgentFeatureProxyRestart}, wantCode: http.StatusAccepted},
		{name: "existing proxy is not ours to restart", existing: true, connected: true, features: []string{models.AgentFeatureProxyRestart}, wantCode: http.StatusConflict, wantReason: proxyRestartNotBuiltIn},
		{name: "no stream", connected: false, features: []string{models.AgentFeatureProxyRestart}, wantCode: http.StatusConflict, wantReason: proxyRestartDisconnected},
		{name: "older agent", connected: true, features: nil, wantCode: http.StatusConflict, wantReason: proxyRestartUnsupported},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			hub := agenthub.New()
			srv.SetAgentHub(hub, nil)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			seedLiveTopology(t, srv)
			if tc.existing {
				if err := database.UpdateAgentHealth("agent-1", "", "", "", false, "existing"); err != nil {
					t.Fatal(err)
				}
			}
			srv.live.record("agent-1", time.Now(), nil, nil, tc.features)
			var events <-chan agenthub.Event
			if tc.connected {
				ch, unsubscribe := hub.Subscribe("agent-1")
				defer unsubscribe()
				events = ch
			}

			w := doRequest(t, h, "POST", "/api/v1/agents/agent-1/proxy/restart", nil, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("restart: %d %s, want %d", w.Code, w.Body.String(), tc.wantCode)
			}
			var body struct {
				Reason string `json:"reason"`
			}
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			if body.Reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", body.Reason, tc.wantReason)
			}
			if tc.wantCode != http.StatusAccepted {
				return
			}
			for {
				select {
				case ev := <-events:
					if ev.Type == agenthub.EventProxyRestart {
						assertAuditEntry(t, database, "agent", "agent-1", "proxy_restart")
						return
					}
				case <-time.After(2 * time.Second):
					t.Fatal("no proxy_restart event reached the agent's stream")
				}
			}
		})
	}

	t.Run("unknown agent", func(t *testing.T) {
		srv, _ := testServer(t)
		h := srv.Handler()
		cookie := setupAdmin(t, h)
		if w := doRequest(t, h, "POST", "/api/v1/agents/nope/proxy/restart", nil, cookie); w.Code != http.StatusNotFound {
			t.Fatalf("restart of an unknown agent: %d", w.Code)
		}
	})
}
