package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	tunneldry "github.com/NurRobin/NurProxy/internal/tunnel/dryrun"
)

// fakeTunnels records what the API asks of the reconciler's tunnel side.
type fakeTunnels struct {
	mu        sync.Mutex
	calls     []string
	removeErr error
	d         *db.DB
}

func (f *fakeTunnels) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeTunnels) TunnelModeEntered(id string)     { f.note("entered " + id) }
func (f *fakeTunnels) TunnelModeLeft(id string)        { f.note("left " + id) }
func (f *fakeTunnels) ReconcileTunnelNow(id string)    { f.note("routes " + id) }
func (f *fakeTunnels) TunnelStreamConnected(id string) { f.note("stream " + id) }
func (f *fakeTunnels) ForgetTunnelAgent(id string)     { f.note("forget " + id) }
func (f *fakeTunnels) RemoveAgentTunnel(_ context.Context, id string) error {
	f.note("remove " + id)
	if f.removeErr != nil {
		return f.removeErr
	}
	if err := f.d.DeleteAgentTunnel(id); err != nil && !errors.Is(err, db.ErrAgentTunnelNotFound) {
		return err
	}
	return nil
}

// waitCall waits for a background call the handler started.
func (f *fakeTunnels) waitCall(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		for _, c := range f.calls {
			if c == want {
				f.mu.Unlock()
				return
			}
		}
		f.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no call %q; calls: %v", want, f.calls)
}

// tunnelTopology is seedLiveTopology on a Cloudflare zone example.com plus a
// zone example.org at another DNS provider, a tunnel access in the dry
// tunnel sandbox and a second agent without domains.
func tunnelTopology(t *testing.T) (*Server, *db.DB, http.Handler, *http.Cookie, *fakeTunnels) {
	t.Helper()
	srv, database := testServer(t)
	srv.SetTunnelDryRun(true)
	ft := &fakeTunnels{d: database}
	srv.SetTunnelReconciler(ft)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedLiveTopology(t, srv)
	if err := database.CreateProvider(&models.Provider{ID: "prov-h", Type: "hetzner", Name: "H", Config: `{"api_token":"x"}`}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateZone(&models.Zone{ID: "zone-h", ProviderID: "prov-h", ExternalID: "ext-h", Name: "example.org"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAgent(&models.Agent{
		ID: "agent-2", Name: "edge2", FQDN: "edge2.example.com", TokenHash: auth.HashToken("other-token"),
		DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted,
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateServer(&models.Server{ID: "srv-2", AgentID: "agent-2", Name: "b", Address: "10.0.0.9"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateTunnelProvider(&models.TunnelProvider{ID: "tp-1", Type: "cloudflare", Name: "CF tunnel",
		Config: `{"account_id":"` + tunnelTestAccount + `","api_token":"` + t.Name() + `"}`}); err != nil {
		t.Fatal(err)
	}
	return srv, database, h, cookie, ft
}

func errorCode(t *testing.T, body []byte) string {
	t.Helper()
	var got struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &got)
	return got.Code
}

// TestPutAgentTunnel: an agent becomes a tunnel edge, dns_mode follows and
// the reconciler is started; the answer says the connector is missing when
// the agent's heartbeat does not announce it.
func TestPutAgentTunnel(t *testing.T) {
	_, database, h, cookie, ft := tunnelTopology(t)
	w := doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-1/tunnel", map[string]string{"tunnel_provider_id": "tp-1"}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), tunnelTestSecret) || strings.Contains(w.Body.String(), `"token"`) {
		t.Fatalf("answer leaks a secret: %s", w.Body.String())
	}
	a, _ := database.GetAgent("agent-1")
	if a.DNSMode != models.DNSModeTunnel {
		t.Fatalf("dns_mode = %q", a.DNSMode)
	}
	if _, err := database.GetAgentTunnel("agent-1"); err != nil {
		t.Fatal(err)
	}
	ft.waitCall(t, "entered agent-1")

	w = doRequest(t, h, http.MethodGet, "/api/v1/agents/agent-1/tunnel", nil, cookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"tunnel_type":"cloudflare"`) {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}

	// dns_mode cannot be switched around the tunnel endpoints.
	w = doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-1", map[string]string{"dns_mode": "static"}, cookie)
	if w.Code != http.StatusConflict || errorCode(t, w.Body.Bytes()) != codeTunnelModeRequired {
		t.Fatalf("put agent: %d %s", w.Code, w.Body.String())
	}
	w = doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-2", map[string]string{"dns_mode": "tunnel"}, cookie)
	if w.Code != http.StatusConflict || errorCode(t, w.Body.Bytes()) != codeTunnelModeRequired {
		t.Fatalf("put agent 2: %d %s", w.Code, w.Body.String())
	}

	// Leaving: dns_mode back, the reconciler removes the tunnel.
	w = doRequest(t, h, http.MethodDelete, "/api/v1/agents/agent-1/tunnel?dns_mode=ddns", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if a, _ := database.GetAgent("agent-1"); a.DNSMode != models.DNSModeDDNS {
		t.Fatalf("dns_mode = %q", a.DNSMode)
	}
	ft.waitCall(t, "left agent-1")
}

// TestPutAgentTunnelRefused: an agent whose domains the tunnel cannot route
// stays as it is, with the reason code.
func TestPutAgentTunnelRefused(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, d *db.DB)
		code  string
	}{
		{"zone in another account", func(t *testing.T, _ *db.DB) {
			tunneldry.SetFailMode(tunneldry.FailZoneAccount)
			t.Cleanup(func() { tunneldry.SetFailMode("") })
		}, "tunnel_zone_not_in_account"},
		{"zone at another DNS provider", func(t *testing.T, d *db.DB) {
			if err := d.CreateDomain(&models.Domain{Subdomain: "web", ZoneID: "zone-h", ServerID: "srv-1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}); err != nil {
				t.Fatal(err)
			}
		}, "tunnel_zone_provider_unsupported"},
		{"explicitly DNS only", func(t *testing.T, d *db.DB) {
			doms, _ := d.ListDomains(db.DomainFilter{AgentID: "agent-1"})
			no := false
			doms[0].Proxied = &no
			if err := d.UpdateDomain(&doms[0]); err != nil {
				t.Fatal(err)
			}
		}, codeTunnelProxiedRequired},
		{"failover backups", func(t *testing.T, d *db.DB) {
			if err := d.AddAgentZone("agent-2", "zone-1"); err != nil {
				t.Fatal(err)
			}
			doms, _ := d.ListDomains(db.DomainFilter{AgentID: "agent-1"})
			if _, err := d.SetDomainBackups(doms[0].ID, []string{"srv-2"}, time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
		}, codeTunnelFailover},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, database, h, cookie, _ := tunnelTopology(t)
			tc.setup(t, database)
			w := doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-1/tunnel", map[string]string{"tunnel_provider_id": "tp-1"}, cookie)
			if w.Code != http.StatusConflict || errorCode(t, w.Body.Bytes()) != tc.code {
				t.Fatalf("status = %d, want 409 %s: %s", w.Code, tc.code, w.Body.String())
			}
			if a, _ := database.GetAgent("agent-1"); a.DNSMode != models.DNSModeStatic {
				t.Fatalf("dns_mode changed to %q", a.DNSMode)
			}
			if _, err := database.GetAgentTunnel("agent-1"); err == nil {
				t.Fatal("tunnel row created")
			}
		})
	}
}

// TestTunnelDomainChecks: domains created on or moved to a tunnel edge are
// checked; a multi-level name is allowed with a warning.
func TestTunnelDomainChecks(t *testing.T) {
	_, database, h, cookie, ft := tunnelTopology(t)
	if _, err := database.AssignAgentTunnel("agent-2", "tp-1"); err != nil {
		t.Fatal(err)
	}
	create := func(body map[string]any) (int, string) {
		t.Helper()
		w := doRequest(t, h, http.MethodPost, "/api/v1/domains", body, cookie)
		return w.Code, w.Body.String()
	}
	if code, body := create(map[string]any{"subdomain": "a.b", "zone_id": "zone-1", "server_id": "srv-2", "port": 80}); code != http.StatusCreated ||
		!strings.Contains(body, warnTunnelMultiLevel) {
		t.Fatalf("multi-level: %d %s", code, body)
	}
	ft.waitCall(t, "routes agent-2")
	if code, body := create(map[string]any{"subdomain": "dnsonly", "zone_id": "zone-1", "server_id": "srv-2", "port": 80, "proxied": false}); code != http.StatusConflict ||
		errorCode(t, []byte(body)) != codeTunnelProxiedRequired {
		t.Fatalf("proxied false: %d %s", code, body)
	}
	if code, body := create(map[string]any{"subdomain": "plain", "zone_id": "zone-1", "server_id": "srv-2", "port": 80, "ssl_mode": "off", "force_https": true}); code != http.StatusConflict ||
		errorCode(t, []byte(body)) != "tunnel_force_https_without_tls" {
		t.Fatalf("force https without tls: %d %s", code, body)
	}
	if code, body := create(map[string]any{"subdomain": "web", "zone_id": "zone-h", "server_id": "srv-2", "port": 80}); code != http.StatusConflict ||
		errorCode(t, []byte(body)) != "tunnel_zone_provider_unsupported" {
		t.Fatalf("hetzner zone: %d %s", code, body)
	}
	// An anchored agent's domain needs none of this.
	if code, body := create(map[string]any{"subdomain": "web", "zone_id": "zone-h", "server_id": "srv-1", "port": 80}); code != http.StatusCreated {
		t.Fatalf("anchored: %d %s", code, body)
	}

	// Moving a domain onto the tunnel edge checks the zone account.
	doms, _ := database.ListDomains(db.DomainFilter{AgentID: "agent-1"})
	var app int64
	for _, d := range doms {
		if d.Subdomain == "app" {
			app = d.ID
		}
	}
	tunneldry.SetFailMode(tunneldry.FailZoneAccount)
	t.Cleanup(func() { tunneldry.SetFailMode("") })
	w := doRequest(t, h, http.MethodPut, "/api/v1/domains/"+strconv.FormatInt(app, 10), map[string]any{"server_id": "srv-2"}, cookie)
	if w.Code != http.StatusConflict || errorCode(t, w.Body.Bytes()) != "tunnel_zone_not_in_account" {
		t.Fatalf("move: %d %s", w.Code, w.Body.String())
	}
	tunneldry.SetFailMode("")

	// Backups involving a tunnel edge are refused.
	if err := database.AddAgentZone("agent-2", "zone-1"); err != nil {
		t.Fatal(err)
	}
	w = doRequest(t, h, http.MethodPut, "/api/v1/domains/"+strconv.FormatInt(app, 10)+"/backups", map[string]any{"server_ids": []string{"srv-2"}}, cookie)
	if w.Code != http.StatusConflict || errorCode(t, w.Body.Bytes()) != codeTunnelFailover {
		t.Fatalf("backups: %d %s", w.Code, w.Body.String())
	}
}

// TestDeleteAgentWithTunnel: the tunnel is deleted before the agent; when
// the provider refuses, the agent stays and the answer says why instead of
// the misleading "still referenced by domains".
func TestDeleteAgentWithTunnel(t *testing.T) {
	_, database, h, cookie, ft := tunnelTopology(t)
	if _, err := database.AssignAgentTunnel("agent-2", "tp-1"); err != nil {
		t.Fatal(err)
	}
	ft.removeErr = errors.New("provider unavailable")
	w := doRequest(t, h, http.MethodDelete, "/api/v1/agents/agent-2", nil, cookie)
	if w.Code != http.StatusBadGateway || errorCode(t, w.Body.Bytes()) != "tunnel_delete_failed" {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	if _, err := database.GetAgent("agent-2"); err != nil {
		t.Fatal("agent deleted although its tunnel was not")
	}
	ft.removeErr = nil
	w = doRequest(t, h, http.MethodDelete, "/api/v1/agents/agent-2", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	if _, err := database.GetAgent("agent-2"); err == nil {
		t.Fatal("agent kept")
	}
}

// TestHeartbeatTunnelReport: a tunnel edge's connector report becomes the
// stored tunnel state; without the connector feature nothing is written.
func TestHeartbeatTunnelReport(t *testing.T) {
	_, database, h, _, _ := tunnelTopology(t)
	row, err := database.AssignAgentTunnel("agent-1", "tp-1")
	if err != nil {
		t.Fatal(err)
	}
	row.ExternalID, row.Target, row.Token, row.Status = "tun-1", "tun-1.cfargotunnel.com", "tok", models.AgentTunnelDown
	if err := database.UpsertAgentTunnel(row); err != nil {
		t.Fatal(err)
	}
	beat := func(body map[string]any) *models.AgentTunnel {
		t.Helper()
		if w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", body, liveTestToken); w.Code != http.StatusOK {
			t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
		}
		got, err := database.GetAgentTunnel("agent-1")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	connected := map[string]any{"type": "cloudflare", "tunnel_id": "tun-1", "state": "connected", "connections": 4}
	if got := beat(map[string]any{"tunnel": connected}); got.Status != models.AgentTunnelDown {
		t.Fatalf("without the feature: status %q", got.Status)
	}
	feat := []string{models.AgentFeatureTunnelCloudflared}
	if got := beat(map[string]any{"features": feat, "tunnel": connected}); got.Status != models.AgentTunnelActive || got.Connections != 4 {
		t.Fatalf("connected: %+v", got)
	}
	if got := beat(map[string]any{"features": feat}); got.Status != models.AgentTunnelDown || got.StatusDetail == "" {
		t.Fatalf("no report: %+v", got)
	}
	// A tunnel in error keeps it until the reconciler clears it.
	if err := database.SetAgentTunnelStatus("agent-1", models.AgentTunnelError, "set routes failed", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := beat(map[string]any{"features": feat, "tunnel": connected}); got.Status != models.AgentTunnelError {
		t.Fatalf("error overwritten: %+v", got)
	}
}

// TestTunnelWatch: tunnel_down and tunnel_recovered are written only after
// the state held for a minute, once each, and an orchestrator restart during
// an outage neither repeats the down nor misses the recovery.
func TestTunnelWatch(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	never := func() (bool, time.Time) { return false, time.Time{} }
	var tw tunnelWatchState
	step := func(at time.Duration, up bool, last func() (bool, time.Time)) string {
		action, _ := tw.observe("a", "edge", t0.Add(at), up, "x", nil, last)
		return action
	}
	seq := []struct {
		at   time.Duration
		up   bool
		want string
	}{
		{0, true, ""},
		{30 * time.Second, false, ""},  // down starts
		{60 * time.Second, false, ""},  // 30 s down
		{80 * time.Second, true, ""},   // blip over: nothing
		{110 * time.Second, false, ""}, // down again
		{170 * time.Second, false, "tunnel_down"},
		{200 * time.Second, false, ""},
		{230 * time.Second, true, ""},
		{290 * time.Second, true, "tunnel_recovered"},
		{320 * time.Second, true, ""},
	}
	for _, s := range seq {
		if got := step(s.at, s.up, never); got != s.want {
			t.Fatalf("at %s up=%v: %q, want %q", s.at, s.up, got, s.want)
		}
	}

	// Restart during an outage: the stored tunnel_down counts.
	var restarted tunnelWatchState
	downAt := t0.Add(-10 * time.Minute)
	last := func() (bool, time.Time) { return true, downAt }
	if a, _ := restarted.observe("a", "edge", t0, false, "x", nil, last); a != "" {
		t.Fatalf("restart repeated %q", a)
	}
	if a, _ := restarted.observe("a", "edge", t0.Add(70*time.Second), false, "x", nil, last); a != "" {
		t.Fatalf("restart repeated %q", a)
	}
	if a, _ := restarted.observe("a", "edge", t0.Add(80*time.Second), true, "x", nil, last); a != "" {
		t.Fatalf("recovered too early: %q", a)
	}
	a, details := restarted.observe("a", "edge", t0.Add(150*time.Second), true, "x", nil, last)
	if a != "tunnel_recovered" || !strings.Contains(details, "down for 11m20s") {
		t.Fatalf("after restart: %q %q", a, details)
	}
}

func TestTunnelStatusFromReport(t *testing.T) {
	tests := []struct {
		name   string
		rep    *models.TunnelReport
		status string
		conns  int
	}{
		{"no report", nil, models.AgentTunnelDown, 0},
		{"connected", &models.TunnelReport{State: "connected", Connections: 4, TunnelID: "t1"}, models.AgentTunnelActive, 4},
		{"degraded", &models.TunnelReport{State: "degraded", Connections: 1}, models.AgentTunnelDegraded, 1},
		{"starting", &models.TunnelReport{State: "starting"}, models.AgentTunnelDown, 0},
		{"stopped", &models.TunnelReport{State: "stopped"}, models.AgentTunnelDown, 0},
		{"other tunnel", &models.TunnelReport{State: "connected", Connections: 4, TunnelID: "old"}, models.AgentTunnelDown, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, detail, conns := tunnelStatusFromReport(tc.rep, "t1")
			if status != tc.status || conns != tc.conns {
				t.Fatalf("got %s/%d (%q), want %s/%d", status, conns, detail, tc.status, tc.conns)
			}
			if status == models.AgentTunnelDown && detail == "" {
				t.Fatal("down without a detail")
			}
		})
	}
}

// TestTunnelWatchShortDelay: the sandbox's shorter debounce replaces the
// minute, and nothing else changes.
func TestTunnelWatchShortDelay(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	never := func() (bool, time.Time) { return false, time.Time{} }
	tw := tunnelWatchState{delay: 2 * time.Second}
	for _, c := range []struct {
		at   time.Duration
		up   bool
		want string
	}{
		{0, false, ""},
		{time.Second, false, ""},
		{2 * time.Second, false, "tunnel_down"},
		{3 * time.Second, true, ""},
		{5 * time.Second, true, "tunnel_recovered"},
	} {
		if got, _ := tw.observe("a", "edge", t0.Add(c.at), c.up, "x", nil, never); got != c.want {
			t.Fatalf("at %s up=%v: %q, want %q", c.at, c.up, got, c.want)
		}
	}
}

// TestListAgentsTunnelState: a dead tunnel takes every domain of its agent
// down, so the agent list must say so. An error at the provider's API with
// the connector still connected does not.
func TestListAgentsTunnelState(t *testing.T) {
	_, database, h, cookie, _ := tunnelTopology(t)
	row, err := database.AssignAgentTunnel("agent-1", "tp-1")
	if err != nil {
		t.Fatal(err)
	}
	connected := &models.TunnelReport{Type: "cloudflare", TunnelID: "tun-1", State: models.TunnelConnectorConnected, Connections: 4}
	for _, tc := range []struct {
		name        string
		status      string
		connections int
		report      *models.TunnelReport
		wantDown    bool
	}{
		{"pending", models.AgentTunnelPending, 0, nil, false},
		{"active", models.AgentTunnelActive, 4, connected, false},
		{"down", models.AgentTunnelDown, 0, nil, true},
		{"down after a cleared error, connected", models.AgentTunnelDown, 0, connected, false},
		{"error, never connected", models.AgentTunnelError, 0, nil, true},
		{"error, was connected", models.AgentTunnelError, 4, nil, false},
		{"error, connected", models.AgentTunnelError, 0, connected, false},
	} {
		row.ExternalID, row.Target, row.Token = "tun-1", "tun-1.cfargotunnel.com", tunnelTestSecret
		row.Status, row.StatusDetail, row.Connections = tc.status, "detail", tc.connections
		if err := database.UpsertAgentTunnel(row); err != nil {
			t.Fatal(err)
		}
		if tc.report != nil {
			doRequestWithAuth(t, h, http.MethodPost, "/api/v1/agents/agent-1/heartbeat",
				map[string]any{"features": []string{models.AgentFeatureTunnelCloudflared}, "tunnel": tc.report}, liveTestToken)
		} else {
			doRequestWithAuth(t, h, http.MethodPost, "/api/v1/agents/agent-1/heartbeat", map[string]any{}, liveTestToken)
		}
		// The reconciler writes the row between two heartbeats.
		if err := database.SetAgentTunnelStatus("agent-1", tc.status, "detail", tc.connections, time.Now()); err != nil {
			t.Fatal(err)
		}
		w := doRequest(t, h, http.MethodGet, "/api/v1/agents", nil, cookie)
		if strings.Contains(w.Body.String(), tunnelTestSecret) {
			t.Fatal("the agent list leaks the tunnel token")
		}
		var agents []struct {
			ID     string            `json:"id"`
			Tunnel *agentTunnelState `json:"tunnel"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &agents); err != nil {
			t.Fatal(err)
		}
		for _, a := range agents {
			if a.ID != "agent-1" {
				if a.Tunnel != nil {
					t.Errorf("%s: %s has a tunnel state", tc.name, a.ID)
				}
				continue
			}
			if a.Tunnel == nil || a.Tunnel.Status != tc.status || a.Tunnel.Down != tc.wantDown {
				t.Errorf("%s: tunnel = %+v, want down = %t", tc.name, a.Tunnel, tc.wantDown)
			}
		}
	}
}
