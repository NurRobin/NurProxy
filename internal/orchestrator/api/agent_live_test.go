package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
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

func TestBackendWatch(t *testing.T) {
	t0 := time.Date(2026, 11, 30, 13, 0, 0, 0, time.UTC)
	at := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	pair := backendPair{serverID: "srv-1", target: models.ProbeTarget{Address: "10.0.0.5", Port: 9000}}
	const downText = "10.0.0.5:9000 unreachable from edge1: dial tcp 10.0.0.5:9000: connect: connection refused"

	// A beat is one heartbeat: the time it arrives, the check result (nil = the
	// target is no longer in use) and when the agent says the result began
	// (0 = it does not say).
	type beat struct {
		at        int
		ok        *bool
		sinceSec  int
		wantEvent string
	}
	yes, no := true, false
	tests := []struct {
		name string
		// lastAudit is the newest backend event already in the audit log,
		// written at t=70.
		lastAudit string
		// skew is how far the agent's clock is off the orchestrator's.
		skew  time.Duration
		beats []beat
	}{
		{name: "down for 30 s is not an outage", beats: []beat{
			{at: 100, ok: &no, sinceSec: 100},
			{at: 130, ok: &no, sinceSec: 100},
			{at: 160, ok: &yes, sinceSec: 131},
		}},
		{name: "down for 60 s is reported once, then the recovery after 60 s", beats: []beat{
			{at: 100, ok: &no, sinceSec: 100},
			{at: 130, ok: &no, sinceSec: 100},
			{at: 160, ok: &no, sinceSec: 100, wantEvent: "backend_down|" + downText},
			{at: 190, ok: &no, sinceSec: 100},
			{at: 280, ok: &no, sinceSec: 100},
			{at: 370, ok: &no, sinceSec: 100},
			{at: 400, ok: &yes, sinceSec: 370},
			{at: 430, ok: &yes, sinceSec: 370, wantEvent: "backend_recovered|10.0.0.5:9000 reachable again from edge1 (down for 4m30s)"},
			{at: 460, ok: &yes, sinceSec: 370},
		}},
		{name: "without since the first beat with the result counts", beats: []beat{
			{at: 100, ok: &no},
			{at: 130, ok: &no},
			{at: 160, ok: &no, wantEvent: "backend_down|" + downText},
		}},
		{name: "flapping every 10 to 20 s reports nothing", beats: []beat{
			{at: 100, ok: &no, sinceSec: 95},
			{at: 130, ok: &yes, sinceSec: 110},
			{at: 160, ok: &no, sinceSec: 150},
			{at: 190, ok: &no, sinceSec: 180},
			{at: 220, ok: &yes, sinceSec: 200},
		}},
		{name: "a short recovery during a reported outage reports nothing", beats: []beat{
			{at: 100, ok: &no, sinceSec: 30, wantEvent: "backend_down|" + downText},
			{at: 130, ok: &yes, sinceSec: 120},
			{at: 160, ok: &no, sinceSec: 140},
			{at: 250, ok: &no, sinceSec: 140},
		}},
		{name: "an outage reported before a restart is not reported again", lastAudit: "backend_down", beats: []beat{
			{at: 100, ok: &no, sinceSec: 10},
			{at: 130, ok: &no, sinceSec: 10},
			{at: 220, ok: &no, sinceSec: 10},
			{at: 310, ok: &yes, sinceSec: 310},
			{at: 400, ok: &yes, sinceSec: 310, wantEvent: "backend_recovered|10.0.0.5:9000 reachable again from edge1 (down for 5m0s)"},
		}},
		{name: "a recovery written before a restart does not hide a new outage", lastAudit: "backend_recovered", beats: []beat{
			{at: 100, ok: &no, sinceSec: 10, wantEvent: "backend_down|" + downText},
		}},
		{name: "an agent clock five minutes behind does not skip the delay", skew: -5 * time.Minute, beats: []beat{
			{at: 100, ok: &no, sinceSec: 100},
			{at: 130, ok: &no, sinceSec: 100},
			{at: 160, ok: &no, sinceSec: 100, wantEvent: "backend_down|" + downText},
			{at: 190, ok: &yes, sinceSec: 190},
			{at: 220, ok: &yes, sinceSec: 190},
			{at: 250, ok: &yes, sinceSec: 190, wantEvent: "backend_recovered|10.0.0.5:9000 reachable again from edge1 (down for 1m30s)"},
		}},
		{name: "an agent clock five minutes ahead still counts what the agent saw", skew: 5 * time.Minute, beats: []beat{
			{at: 100, ok: &no, sinceSec: 70},
			{at: 130, ok: &no, sinceSec: 70, wantEvent: "backend_down|" + downText},
		}},
		{name: "a reported target that is no longer in use closes its outage", beats: []beat{
			{at: 100, ok: &no, sinceSec: 10, wantEvent: "backend_down|" + downText},
			{at: 130, wantEvent: "backend_recovered|10.0.0.5:9000 no longer checked from edge1 (was down for 2m0s)"},
			{at: 160},
			// In use again and fine: the watch starts over; the audit log has
			// no open outage in this case.
			{at: 300, ok: &yes, sinceSec: 10},
		}},
		{name: "after a gap in the heartbeats the watch starts over", beats: []beat{
			{at: 100, ok: &no, sinceSec: 10, wantEvent: "backend_down|" + downText},
			{at: 100 + 600, ok: &yes, sinceSec: 500},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var bw backendWatch
			lookups := 0
			last := func(backendPair) (bool, time.Time) {
				lookups++
				return tt.lastAudit == "backend_down", at(70)
			}
			for i, b := range tt.beats {
				var pairs []backendPair
				probes := []models.BackendProbe{}
				if b.ok != nil {
					pairs = []backendPair{pair}
					p := models.BackendProbe{Address: "10.0.0.5", Port: 9000, OK: *b.ok, CheckedAt: at(b.at).Add(tt.skew)}
					if b.sinceSec != 0 {
						since := at(b.sinceSec).Add(tt.skew)
						p.Since = &since
					}
					if !*b.ok {
						p.Error = "dial tcp 10.0.0.5:9000: connect: connection refused"
					}
					probes = append(probes, p)
				}
				got := ""
				for _, ev := range bw.observe("agent-1", "edge1", at(b.at), pairs, &probes, last) {
					if ev.serverID != "srv-1" || got != "" {
						t.Fatalf("beat %d: unexpected events", i)
					}
					got = ev.action + "|" + ev.details
				}
				if got != b.wantEvent {
					t.Errorf("beat %d (t=%ds): event = %q, want %q", i, b.at, got, b.wantEvent)
				}
			}
			if tt.name != "a reported target that is no longer in use closes its outage" &&
				tt.name != "after a gap in the heartbeats the watch starts over" && lookups != 1 {
				t.Errorf("audit log asked %d times, want once per new target", lookups)
			}
		})
	}
}

// Two servers with the same address each get their own entry, and only for
// the ports in use on them.
func TestBackendWatch_perServer(t *testing.T) {
	now := time.Date(2026, 11, 30, 13, 0, 0, 0, time.UTC)
	since := now.Add(-2 * time.Minute)
	target := models.ProbeTarget{Address: "10.0.0.5", Port: 9000}
	pairs := []backendPair{{"srv-a", target}, {"srv-b", target}, {"srv-a", models.ProbeTarget{Address: "10.0.0.5", Port: 8080}}}
	probes := []models.BackendProbe{
		{Address: "10.0.0.5", Port: 9000, OK: false, Since: &since, CheckedAt: now, Error: "timeout\nline two"},
		{Address: "10.0.0.5", Port: 8080, OK: true, Since: &since, CheckedAt: now},
	}
	var bw backendWatch
	events := bw.observe("agent-1", "edge1", now, pairs, &probes, func(backendPair) (bool, time.Time) { return false, time.Time{} })
	if len(events) != 2 || events[0].serverID != "srv-a" || events[1].serverID != "srv-b" {
		t.Fatalf("events = %+v, want one backend_down for srv-a and one for srv-b", events)
	}
	if want := "10.0.0.5:9000 unreachable from edge1: timeout line two"; events[0].details != want {
		t.Errorf("details = %q, want %q", events[0].details, want)
	}
	// An agent that stops sending checks leaves nothing to compare with.
	if ev := bw.observe("agent-1", "edge1", now.Add(30*time.Second), pairs, nil, nil); len(ev) != 0 {
		t.Errorf("no checks: events = %+v", ev)
	}
}

// End to end through the heartbeat: the entry is a server's, from the agent,
// an error, and it is not written twice by an orchestrator that restarted.
func TestHeartbeat_backendDownAudited(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedLiveTopology(t, srv)
	since := time.Now().Add(-5 * time.Minute).UTC()
	down := []models.BackendProbe{{Address: "10.0.0.5", Port: 8080, OK: false, Since: &since, CheckedAt: time.Now().UTC(), Error: "connection refused"}}
	beat := func(probes []models.BackendProbe) {
		t.Helper()
		if w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", map[string]any{"backend_probes": probes}, liveTestToken); w.Code != http.StatusOK {
			t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
		}
	}
	entries := func() []models.AuditLogEntry {
		t.Helper()
		w := doRequest(t, h, "GET", "/api/v1/audit-log?entity_type=server&entity_id=srv-1", nil, cookie)
		var got struct {
			Entries []models.AuditLogEntry `json:"entries"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got.Entries
	}

	beat(down)
	beat(down)
	got := entries()
	if len(got) != 1 {
		t.Fatalf("entries = %+v, want exactly one backend_down", got)
	}
	e := got[0]
	if e.Action != "backend_down" || e.Severity != "error" || e.Source != models.AuditSourceAgent || e.EntityName != "app" ||
		e.Details != "10.0.0.5:8080 unreachable from edge1: connection refused" {
		t.Errorf("entry = %+v", e)
	}

	// A restarted orchestrator has an empty watch and the outage goes on.
	srv2 := NewServer(database, "test")
	h = srv2.Handler()
	beat(down)
	if got := entries(); len(got) != 1 {
		t.Fatalf("after a restart: %d entries, want still one", len(got))
	}
	okSince := time.Now().Add(-90 * time.Second).UTC()
	beat([]models.BackendProbe{{Address: "10.0.0.5", Port: 8080, OK: true, Since: &okSince, CheckedAt: time.Now().UTC()}})
	got = entries()
	if len(got) != 2 || got[0].Action != "backend_recovered" || got[0].Severity != "info" ||
		got[0].Details != "10.0.0.5:8080 reachable again from edge1 (down for 3m30s)" {
		t.Fatalf("after the recovery: %+v", got)
	}
}

// caddy_state is the built-in proxy's health. An agent on an existing proxy
// has it off on purpose, so its flag is not audited.
func TestHeartbeat_caddyStateOnlyForBuiltIn(t *testing.T) {
	tests := []struct {
		name       string
		storedMode string
		beatMode   string
		want       bool
	}{
		{"built-in proxy stops", "builtin", "", true},
		{"switch to an existing proxy", "builtin", "existing", false},
		{"existing proxy, mode not repeated", "existing", "", false},
		{"back to built-in while stopped", "existing", "builtin", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, database := testServer(t)
			h := srv.Handler()
			seedLiveTopology(t, srv)
			if err := database.UpdateAgentHealth("agent-1", "1.2.3.4", "", "", true, tt.storedMode); err != nil {
				t.Fatal(err)
			}
			body := map[string]any{"caddy_running": false}
			if tt.beatMode != "" {
				body["proxy_mode"] = tt.beatMode
			}
			if w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", body, liveTestToken); w.Code != http.StatusOK {
				t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
			}
			entries, _, err := database.QueryAuditLog(db.AuditFilter{EntityTypes: []string{"agent"}, EntityID: "agent-1"})
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, e := range entries {
				if e.Action == "caddy_state" {
					got = true
					if e.Details != "caddy_running=false" {
						t.Errorf("details = %q", e.Details)
					}
				}
			}
			if got != tt.want {
				t.Errorf("caddy_state written = %v, want %v", got, tt.want)
			}
		})
	}
}
