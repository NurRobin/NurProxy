package reconciler

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/tunnel"
	_ "github.com/NurRobin/NurProxy/internal/tunnel/cloudflare" // registers "cloudflare"
	tunneldry "github.com/NurRobin/NurProxy/internal/tunnel/dryrun"
)

// eventHub is a mockHub that also records plain stream events.
type eventHub struct {
	*mockHub
	evMu   sync.Mutex
	events map[string][]agenthub.Event
}

func newEventHub() *eventHub {
	return &eventHub{mockHub: newMockHub(), events: map[string][]agenthub.Event{}}
}

func (h *eventHub) Publish(agentID string, ev agenthub.Event) bool {
	if !h.Connected(agentID) {
		return false
	}
	h.evMu.Lock()
	defer h.evMu.Unlock()
	h.events[agentID] = append(h.events[agentID], ev)
	return true
}

// assignments returns the tunnel assignments sent to an agent, in order.
func (h *eventHub) assignments(t *testing.T, agentID string) []models.TunnelAssignment {
	t.Helper()
	h.evMu.Lock()
	defer h.evMu.Unlock()
	var out []models.TunnelAssignment
	for _, ev := range h.events[agentID] {
		if ev.Type != agenthub.EventTunnel {
			continue
		}
		var a models.TunnelAssignment
		if err := json.Unmarshal(ev.Data, &a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

// tunnelFixture is the scenario agent on a Cloudflare zone, with a tunnel
// access in the dry tunnel sandbox.
type tunnelFixture struct {
	d     *db.DB
	cf    *mockDNSProvider
	r     *Reconciler
	hub   *eventHub
	agent *models.Agent
	dom   *models.Domain
}

// newTunnelFixture sets up the scenario: domain app.example.net on agent-1,
// whose anchor A record exists. The tunnel access config is unique per test,
// so the shared dry store keeps each test's tunnels apart.
func newTunnelFixture(t *testing.T) *tunnelFixture {
	t.Helper()
	d := testDB(t)
	registerMockProvider(t)
	cf := newMockDNSProvider()
	cf.id = "cloudflare"
	provider.Register(cf)
	_, _, agent, _, dom := setupScenario(t, d)
	if err := d.CreateProvider(&models.Provider{ID: "prov-cf", Type: "cloudflare", Name: "CF", Config: `{"api_token":"dns"}`}); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateZone(&models.Zone{ID: "zone-cf", ProviderID: "prov-cf", ExternalID: "ext-cf", Name: "example.net"}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddAgentZone(agent.ID, "zone-cf"); err != nil {
		t.Fatal(err)
	}
	agent.FQDN = "edge1.example.net"
	agent.PublicIP = "203.0.113.7"
	if err := d.UpdateAgent(agent); err != nil {
		t.Fatal(err)
	}
	dom.ZoneID = "zone-cf"
	if err := d.UpdateDomain(dom); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`{"account_id":"0123456789abcdef0123456789abcdef","api_token":%q}`, t.Name())
	if err := d.CreateTunnelProvider(&models.TunnelProvider{ID: "tp-1", Type: "cloudflare", Name: "CF tunnel", Config: cfg}); err != nil {
		t.Fatal(err)
	}
	hub := newEventHub()
	r := New(d, newMockAgentClient(), time.Minute)
	r.SetHub(hub)
	r.SetDryRunTunnel(true)
	r.tunnelAsync = func(f func()) { f() }
	f := &tunnelFixture{d: d, cf: cf, r: r, hub: hub, agent: agent, dom: dom}
	// The anchor as it was before the agent became a tunnel edge.
	f.agentDNS(t)
	if a, _ := d.GetAgent(agent.ID); a.DNSRecordID == "" {
		t.Fatal("setup: no anchor A record")
	}
	f.domainDNS(t)
	return f
}

func (f *tunnelFixture) agentDNS(t *testing.T) {
	t.Helper()
	if err := f.r.reconcileAgentDNS(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (f *tunnelFixture) domainDNS(t *testing.T) {
	t.Helper()
	f.r.reconcileDomainDNSByID(context.Background(), f.dom.ID)
}

// enter makes the agent a tunnel edge the way the API does.
func (f *tunnelFixture) enter(t *testing.T) *models.AgentTunnel {
	t.Helper()
	if _, err := f.d.AssignAgentTunnel(f.agent.ID, "tp-1"); err != nil {
		t.Fatal(err)
	}
	f.r.TunnelModeEntered(f.agent.ID)
	row, err := f.d.GetAgentTunnel(f.agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func (f *tunnelFixture) domainRecord(t *testing.T) provider.Record {
	t.Helper()
	dom, err := f.d.GetDomain(f.dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := f.cf.getRecord(dom.DNSRecordID)
	if !ok {
		t.Fatalf("domain has no record (id %q, dns error %q)", dom.DNSRecordID, dom.DNSError)
	}
	return rec
}

// TestTunnelEdgeEnter: becoming a tunnel edge creates the tunnel, routes the
// domain to the local proxy over HTTPS with its own name as TLS server name,
// points the domain's CNAME at the tunnel target, proxied, and releases the
// anchor record into the cleanup queue instead of keeping it.
func TestTunnelEdgeEnter(t *testing.T) {
	f := newTunnelFixture(t)
	if rec := f.domainRecord(t); rec.Content != "edge1.example.net" || rec.Proxied {
		t.Fatalf("before: record = %+v", rec)
	}
	// A certificate-only domain on the same agent gets no route.
	if err := f.d.CreateDomain(&models.Domain{Subdomain: "mail", ZoneID: "zone-cf", ServerID: f.dom.ServerID, SSLMode: models.SSLModeAuto, CertOnly: true, Status: models.DomainStatusPending}); err != nil {
		t.Fatal(err)
	}
	row := f.enter(t)
	if row.ExternalID == "" || !strings.HasSuffix(row.Target, ".cfargotunnel.com") || row.Token == "" {
		t.Fatalf("tunnel row = %+v", row)
	}
	if row.Status != models.AgentTunnelDown {
		t.Fatalf("status = %q, want down until the connector reports", row.Status)
	}
	routes := tunneldry.Default().Routes(row.ExternalID)
	want := []tunnel.Route{{Hostname: "app.example.net", Service: "https://localhost:443", OriginServerName: "app.example.net"}}
	if fmt.Sprint(routes) != fmt.Sprint(want) {
		t.Fatalf("routes = %+v, want %+v", routes, want)
	}
	if rec := f.domainRecord(t); rec.Content != row.Target || !rec.Proxied {
		t.Fatalf("record = %+v, want CNAME on %s, proxied", rec, row.Target)
	}
	a, _ := f.d.GetAgent(f.agent.ID)
	if a.DNSRecordID != "" {
		t.Fatalf("tunnel edge still has anchor %s", a.DNSRecordID)
	}
	queued, err := f.d.ListAgentAnchorCleanups()
	if err != nil {
		t.Fatal(err)
	}
	if len(queued) != 1 || queued[0].Reason != db.AnchorReleaseTunnel || !queued[0].Owned {
		t.Fatalf("cleanup queue = %+v", queued)
	}
	// A second pass creates nothing new.
	f.agentDNS(t)
	if a, _ := f.d.GetAgent(f.agent.ID); a.DNSRecordID != "" {
		t.Fatal("anchor re-created for a tunnel edge")
	}
}

// TestTunnelAnchorCleanupWaits: the released anchor is deleted only after the
// grace period and once no domain record points at it any more.
func TestTunnelAnchorCleanupWaits(t *testing.T) {
	f := newTunnelFixture(t)
	f.enter(t)
	queued, _ := f.d.ListAgentAnchorCleanups()
	if len(queued) != 1 {
		t.Fatalf("queue = %+v", queued)
	}
	recordID := queued[0].RecordID

	// Within the grace period nothing is deleted.
	if err := f.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.cf.getRecord(recordID); !ok {
		t.Fatal("anchor deleted during the grace period")
	}
	// After it, the domain record no longer points at the anchor: deleted.
	f.r.anchorRenameGrace = 0
	if err := f.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.cf.getRecord(recordID); ok {
		t.Fatal("anchor kept although nothing points at it")
	}
}

// TestTunnelAnchorCleanupWaitsForDomainRecord: a domain record that still
// points at the anchor (its DNS failed) keeps the anchor alive.
func TestTunnelAnchorCleanupWaitsForDomainRecord(t *testing.T) {
	f := newTunnelFixture(t)
	if _, err := f.d.AssignAgentTunnel(f.agent.ID, "tp-1"); err != nil {
		t.Fatal(err)
	}
	// Only the anchor phase runs: the domain record still points at it.
	f.agentDNS(t)
	queued, _ := f.d.ListAgentAnchorCleanups()
	if len(queued) != 1 {
		t.Fatalf("queue = %+v", queued)
	}
	f.r.anchorRenameGrace = 0
	if err := f.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.cf.getRecord(queued[0].RecordID); !ok {
		t.Fatal("anchor deleted while a domain record still points at it")
	}
}

// TestTunnelRoutesByDomain: which domains get a route, and to where.
func TestTunnelRoutesByDomain(t *testing.T) {
	tests := []struct {
		name  string
		edit  func(*models.Domain)
		want  string // "" = no route
		https bool
	}{
		{"https default", func(*models.Domain) {}, "https://localhost:443", true},
		{"tls off goes to plain http", func(d *models.Domain) { d.SSLMode = models.SSLModeOff }, "http://localhost:80", false},
		{"force https without tls is left out", func(d *models.Domain) { d.SSLMode, d.ForceHTTPS = models.SSLModeOff, true }, "", false},
		{"wildcard is left out", func(d *models.Domain) { d.Subdomain = "*.apps" }, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newTunnelFixture(t)
			dom, _ := f.d.GetDomain(f.dom.ID)
			tc.edit(dom)
			if err := f.d.UpdateDomain(dom); err != nil {
				t.Fatal(err)
			}
			routes, _, err := f.r.tunnelRoutes(f.agent.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(routes) != 0 {
					t.Fatalf("routes = %+v, want none", routes)
				}
				return
			}
			if len(routes) != 1 || routes[0].Service != tc.want || (routes[0].OriginServerName != "") != tc.https {
				t.Fatalf("routes = %+v, want %s", routes, tc.want)
			}
		})
	}
}

// TestTunnelEdgeLeave: switching back writes the anchor again, points the
// domain back at it, and only then deletes the tunnel at the provider.
func TestTunnelEdgeLeave(t *testing.T) {
	f := newTunnelFixture(t)
	row := f.enter(t)
	if err := f.d.SetAgentDNSMode(f.agent.ID, models.DNSModeStatic); err != nil {
		t.Fatal(err)
	}
	if n, err := f.d.RestoreTunnelAnchors(f.agent.ID); err != nil || n != 1 {
		t.Fatalf("restored %d, %v", n, err)
	}
	f.r.TunnelModeLeft(f.agent.ID)
	if rec := f.domainRecord(t); rec.Content != "edge1.example.net" {
		t.Fatalf("record = %+v, want the anchor again", rec)
	}
	if _, err := f.d.GetAgentTunnel(f.agent.ID); err == nil {
		t.Fatal("tunnel row kept")
	}
	if tunneldry.Default().Routes(row.ExternalID) != nil {
		t.Fatal("tunnel not deleted at the provider")
	}
	a, _ := f.d.GetAgent(f.agent.ID)
	if a.DNSRecordID == "" {
		t.Fatal("anchor not restored")
	}
	if queued, _ := f.d.ListAgentAnchorCleanups(); len(queued) != 0 {
		t.Fatalf("restored anchor still queued: %+v", queued)
	}
}

// TestTunnelFailoverRefused: a domain with backups cannot point at a tunnel
// edge; its DNS fails with a reason instead of picking a target.
func TestTunnelFailoverRefused(t *testing.T) {
	f := newTunnelFixture(t)
	f.enter(t)
	other := &models.Agent{ID: "agent-2", Name: "Two", FQDN: "edge2.example.net", TokenHash: "h2", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}
	if err := f.d.CreateAgent(other); err != nil {
		t.Fatal(err)
	}
	if err := f.d.AddAgentZone(other.ID, "zone-cf"); err != nil {
		t.Fatal(err)
	}
	if err := f.d.CreateServer(&models.Server{ID: "srv-2", AgentID: other.ID, Name: "B", Address: "10.0.0.2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.SetDomainBackups(f.dom.ID, []string{"srv-2"}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	f.domainDNS(t)
	dom, _ := f.d.GetDomain(f.dom.ID)
	if !strings.Contains(dom.DNSError, "failover with tunnel edges is not supported") {
		t.Fatalf("dns error = %q", dom.DNSError)
	}
}

// TestTunnelAssignment: the connector assignment goes only to an agent that
// announced the connector feature, once per stream, empty when the agent has
// no tunnel, and again whenever it changes.
func TestTunnelAssignment(t *testing.T) {
	f := newTunnelFixture(t)
	id := f.agent.ID
	f.hub.setConnected(id, true)

	// Features unknown: nothing is sent on connect.
	f.r.TunnelStreamConnected(id)
	if got := f.hub.assignments(t, id); len(got) != 0 {
		t.Fatalf("sent before features were known: %+v", got)
	}
	// An agent without the connector never gets one.
	f.r.noteTunnelFeatures(id, []string{models.AgentFeatureBackendProbes})
	f.r.TunnelStreamConnected(id)
	if got := f.hub.assignments(t, id); len(got) != 0 {
		t.Fatalf("sent to an agent without connector: %+v", got)
	}
	// The first heartbeat with the connector sends the empty assignment on
	// the open stream, once.
	f.r.noteTunnelFeatures(id, []string{models.AgentFeatureTunnelCloudflared})
	f.r.noteTunnelFeatures(id, []string{models.AgentFeatureTunnelCloudflared})
	f.r.sendTunnelAssignment(id)
	got := f.hub.assignments(t, id)
	if len(got) != 1 || got[0].Type != "" {
		t.Fatalf("assignments = %+v, want one empty", got)
	}
	// Becoming a tunnel edge sends the tunnel.
	row := f.enter(t)
	got = f.hub.assignments(t, id)
	if len(got) != 2 || got[1] != (models.TunnelAssignment{Type: "cloudflare", TunnelID: row.ExternalID, Token: row.Token}) {
		t.Fatalf("assignments = %+v", got)
	}
	// A new stream gets it again; a disconnected agent gets nothing.
	f.r.TunnelStreamConnected(id)
	if got = f.hub.assignments(t, id); len(got) != 3 || got[2].TunnelID != row.ExternalID {
		t.Fatalf("assignments = %+v", got)
	}
	f.hub.setConnected(id, false)
	f.r.TunnelStreamConnected(id)
	f.hub.setConnected(id, true)
	// The next heartbeat delivers what the dead stream missed.
	f.r.noteTunnelFeatures(id, []string{models.AgentFeatureTunnelCloudflared})
	if got = f.hub.assignments(t, id); len(got) != 4 || got[3].TunnelID != row.ExternalID {
		t.Fatalf("assignments = %+v", got)
	}
	// Leaving tunnel mode tells the agent to stop.
	if err := f.d.SetAgentDNSMode(id, models.DNSModeStatic); err != nil {
		t.Fatal(err)
	}
	f.r.TunnelModeLeft(id)
	if got = f.hub.assignments(t, id); len(got) != 5 || got[4].Type != "" {
		t.Fatalf("assignments = %+v, want a stop at the end", got)
	}
}

// TestTunnelConnectorMissingDetail: a tunnel whose agent does not announce
// the connector says so in its status detail.
func TestTunnelConnectorMissingDetail(t *testing.T) {
	f := newTunnelFixture(t)
	f.r.noteTunnelFeatures(f.agent.ID, []string{models.AgentFeatureBackendProbes})
	row := f.enter(t)
	if row.Status != models.AgentTunnelDown || !strings.HasPrefix(row.StatusDetail, connectorMissingPrefix) {
		t.Fatalf("row = %+v", row)
	}
	// The feature shows up: the detail changes to waiting.
	f.r.noteTunnelFeatures(f.agent.ID, []string{models.AgentFeatureTunnelCloudflared})
	f.r.ReconcileTunnelNow(f.agent.ID)
	row, _ = f.d.GetAgentTunnel(f.agent.ID)
	if strings.HasPrefix(row.StatusDetail, connectorMissingPrefix) {
		t.Fatalf("detail still says missing: %+v", row)
	}
}

// TestTunnelRemoveFailureKeepsRow: a tunnel whose provider delete fails stays
// (with status error) and is retried, so its token is never forgotten.
func TestTunnelRemoveFailureKeepsRow(t *testing.T) {
	f := newTunnelFixture(t)
	f.enter(t)
	// An access whose type is not registered stands in for a failing
	// delete.
	if err := f.d.CreateTunnelProvider(&models.TunnelProvider{ID: "tp-gone", Type: "no-such-type", Name: "gone", Config: `{}`}); err != nil {
		t.Fatal(err)
	}
	row, _ := f.d.GetAgentTunnel(f.agent.ID)
	row.TunnelProviderID = "tp-gone"
	if err := f.d.UpsertAgentTunnel(row); err != nil {
		t.Fatal(err)
	}
	if err := f.r.RemoveAgentTunnel(context.Background(), f.agent.ID); err == nil {
		t.Fatal("remove succeeded with an unusable access")
	}
	row, err := f.d.GetAgentTunnel(f.agent.ID)
	if err != nil {
		t.Fatalf("row gone after a failed delete: %v", err)
	}
	if row.Status != models.AgentTunnelError {
		t.Fatalf("status = %q, want error", row.Status)
	}
}

// TestTunnelCascadeAgentDelete: a cascade delete of a tunnel edge deletes the
// tunnel at the provider before the agent row, instead of failing on the
// agent_tunnels foreign key.
func TestTunnelCascadeAgentDelete(t *testing.T) {
	f := newTunnelFixture(t)
	row := f.enter(t)
	if err := f.d.DeleteDomain(f.dom.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.d.AddPendingParentDeletion(db.PendingParentDeletion{EntityType: "agent", EntityID: f.agent.ID, Actor: "test"}); err != nil {
		t.Fatal(err)
	}
	f.r.finalizePendingParentDeletions()
	if _, err := f.d.GetAgent(f.agent.ID); err == nil {
		t.Fatal("agent kept")
	}
	if tunneldry.Default().Routes(row.ExternalID) != nil {
		t.Fatal("tunnel kept at the provider")
	}
}

// TestApplyAgentClientIP (AC-766.7): every generated route of a tunnel edge
// trusts the visitor header from the local connector only, a proxied domain
// elsewhere keeps the Cloudflare source, and an agent without the capability
// gets none.
func TestApplyAgentClientIP(t *testing.T) {
	capable := &models.ProxyCapabilities{ClientIPHeader: true}
	cloudflare := &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceCloudflare}
	tests := []struct {
		name  string
		agent *models.Agent
		route proxymodel.Route
		want  proxymodel.ClientIPSource // "" = no ClientIP
		// target is the agent's tunnel, record what the domain points at.
		target, record string
	}{
		{"left tunnel mode, record on the tunnel", &models.Agent{DNSMode: models.DNSModeStatic, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net"}, proxymodel.ClientIPSourceTunnel, "t.example.org", "t.example.org"},
		{"left tunnel mode, record on the tunnel, proxied", &models.Agent{DNSMode: models.DNSModeDDNS, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net", ClientIP: cloudflare}, proxymodel.ClientIPSourceTunnel, "t.example.org", "T.example.org."},
		{"left tunnel mode, record moved back, proxied", &models.Agent{DNSMode: models.DNSModeStatic, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net", ClientIP: cloudflare}, proxymodel.ClientIPSourceCloudflare, "t.example.org", "edge.example.net"},
		{"left tunnel mode, record unknown, proxied", &models.Agent{DNSMode: models.DNSModeStatic, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net", ClientIP: cloudflare}, proxymodel.ClientIPSourceTunnel, "t.example.org", ""},
		{"left tunnel mode without capability", &models.Agent{DNSMode: models.DNSModeStatic}, proxymodel.Route{Host: "a.example.net"}, "", "t.example.org", "t.example.org"},
		{"tunnel edge, unset proxy setting", &models.Agent{DNSMode: models.DNSModeTunnel, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net"}, proxymodel.ClientIPSourceTunnel, "", ""},
		{"tunnel edge, proxied domain", &models.Agent{DNSMode: models.DNSModeTunnel, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net", ClientIP: cloudflare}, proxymodel.ClientIPSourceTunnel, "", ""},
		{"tunnel edge without capability", &models.Agent{DNSMode: models.DNSModeTunnel}, proxymodel.Route{Host: "a.example.net"}, "", "", ""},
		{"tunnel edge, raw route", &models.Agent{DNSMode: models.DNSModeTunnel, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net", Raw: proxymodel.RawConfig{Backend: "caddy", Content: "{}"}}, proxymodel.ClientIPSourceTunnel, "", ""},
		{"tunnel edge, raw nginx route", &models.Agent{DNSMode: models.DNSModeTunnel, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net", Raw: proxymodel.RawConfig{Backend: "nginx", Content: "server {}"}}, "", "", ""},
		{"left tunnel mode, raw route, record on the tunnel", &models.Agent{DNSMode: models.DNSModeStatic, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net", Raw: proxymodel.RawConfig{Backend: "caddy", Content: "{}"}}, proxymodel.ClientIPSourceTunnel, "t.example.org", "t.example.org"},
		{"anchored, proxied", &models.Agent{DNSMode: models.DNSModeStatic, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net", ClientIP: cloudflare}, proxymodel.ClientIPSourceCloudflare, "", ""},
		{"anchored, not proxied", &models.Agent{DNSMode: models.DNSModeStatic, ProxyCapabilities: capable}, proxymodel.Route{Host: "a.example.net"}, "", "", ""},
		{"anchored without capability", &models.Agent{DNSMode: models.DNSModeStatic}, proxymodel.Route{Host: "a.example.net", ClientIP: cloudflare}, "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			route := tc.route
			ApplyAgentClientIP(tc.agent, tc.target, &models.Domain{DNSRecordContent: tc.record}, &route)
			var got proxymodel.ClientIPSource
			if route.ClientIP != nil {
				got = route.ClientIP.Source
			}
			if got != tc.want {
				t.Fatalf("source = %q, want %q", got, tc.want)
			}
		})
	}
}
