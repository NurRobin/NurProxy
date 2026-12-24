package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/tls"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// ---------------------------------------------------------------------------
// Mock Agent Client
// ---------------------------------------------------------------------------

type mockAgentClient struct {
	mu               sync.Mutex
	routes           map[string][]json.RawMessage // agentURL -> routes
	healthy          map[string]bool              // agentURL -> reachable
	pushCalls        int
	deleteRouteCalls int              // inbound DeleteRoute invocations (must stay 0 for stream-connected agents)
	pushErrors       map[string]error // fqdn -> error
}

func TestBuildApplyIntentBindsDesiredRoutesToEnrolledHelper(t *testing.T) {
	set := proxymodel.IntentSet{Intents: []proxymodel.RouteIntent{{ArtifactID: "dom-7", Backend: "nginx", Route: proxymodel.Route{Host: "app.example", Upstream: proxymodel.Upstream{Addr: "10.0.0.7", Port: 8080}}}}}
	issued := time.Date(2026, 8, 29, 17, 0, 0, 0, time.UTC)
	intent, err := applyIntentFromSet("agent-1", "helper-1", set, issued)
	if err != nil {
		t.Fatal(err)
	}
	if intent.AgentID != "agent-1" || intent.HelperInstanceID != "helper-1" || intent.Resources[0] != "dom-7" || len(intent.Routes) != 1 || intent.AuthorizationKind != helperprotocol.AuthorizationStoredConvergence {
		t.Fatalf("unexpected apply intent: %+v", intent)
	}
	if len(intent.DesiredStateRevision) != 64 || !strings.HasPrefix(intent.OperationID, "apply-") {
		t.Fatalf("intent has no stable desired-state identity: %+v", intent)
	}
}

func newMockAgentClient() *mockAgentClient {
	return &mockAgentClient{
		routes:     make(map[string][]json.RawMessage),
		healthy:    make(map[string]bool),
		pushErrors: make(map[string]error),
	}
}

func (m *mockAgentClient) Health(_ context.Context, agentURL, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.healthy[agentURL]; ok && h {
		return nil
	}
	return fmt.Errorf("agent %s is unreachable", agentURL)
}

func (m *mockAgentClient) PushRoute(_ context.Context, agentURL, _ string, route json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pushCalls++

	fqdn := extractHostFromRoute(route)
	if err, ok := m.pushErrors[fqdn]; ok {
		return err
	}

	// Replace existing route with same host or append.
	existing := m.routes[agentURL]
	found := false
	for i, r := range existing {
		if extractHostFromRoute(r) == fqdn {
			existing[i] = route
			found = true
			break
		}
	}
	if !found {
		existing = append(existing, route)
	}
	m.routes[agentURL] = existing
	return nil
}

func (m *mockAgentClient) DeleteRoute(_ context.Context, agentURL, _, domain string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleteRouteCalls++
	var filtered []json.RawMessage
	for _, r := range m.routes[agentURL] {
		if extractHostFromRoute(r) != domain {
			filtered = append(filtered, r)
		}
	}
	m.routes[agentURL] = filtered
	return nil
}

func (m *mockAgentClient) SyncRoutes(_ context.Context, agentURL, _ string, routes []json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routes[agentURL] = routes
	return nil
}

func (m *mockAgentClient) GetRoutes(_ context.Context, agentURL, _ string) ([]json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.routes[agentURL], nil
}

func (m *mockAgentClient) setHealthy(agentURL string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.healthy[agentURL] = ok
}

func (m *mockAgentClient) setRoutes(agentURL string, routes []json.RawMessage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routes[agentURL] = routes
}

func (m *mockAgentClient) getRoutes(agentURL string) []json.RawMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.routes[agentURL]
}

func (m *mockAgentClient) getPushCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pushCalls
}

// ---------------------------------------------------------------------------
// Mock Route Hub
// ---------------------------------------------------------------------------

type mockHub struct {
	mu        sync.Mutex
	connected map[string]bool
	published map[string][][]proxymodel.RouteIntent
	sets      map[string][]proxymodel.IntentSet
}

func newMockHub() *mockHub {
	return &mockHub{
		connected: make(map[string]bool),
		published: make(map[string][][]proxymodel.RouteIntent),
		sets:      make(map[string][]proxymodel.IntentSet),
	}
}

func (m *mockHub) Connected(agentID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.connected[agentID]
}

func (m *mockHub) PublishIntents(agentID string, intents []proxymodel.RouteIntent) bool {
	return m.PublishIntentSet(agentID, proxymodel.IntentSet{Intents: intents})
}

func (m *mockHub) PublishIntentSet(agentID string, set proxymodel.IntentSet) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.published[agentID] = append(m.published[agentID], set.Intents)
	m.sets[agentID] = append(m.sets[agentID], set)
	return m.connected[agentID]
}

func (m *mockHub) lastSet(agentID string) (proxymodel.IntentSet, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sets := m.sets[agentID]
	if len(sets) == 0 {
		return proxymodel.IntentSet{}, false
	}
	return sets[len(sets)-1], true
}

func (m *mockHub) setConnected(agentID string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connected[agentID] = ok
}

func (m *mockHub) lastPublished(agentID string) []proxymodel.RouteIntent {
	m.mu.Lock()
	defer m.mu.Unlock()
	batches := m.published[agentID]
	if len(batches) == 0 {
		return nil
	}
	return batches[len(batches)-1]
}

// ---------------------------------------------------------------------------
// Mock DNS Provider
// ---------------------------------------------------------------------------

type mockDNSProvider struct {
	mu      sync.Mutex
	records map[string]provider.Record // recordID -> record
	nextID  int
	// deleteErr, when set, is returned by DeleteRecord instead of deleting — used
	// to simulate provider failures (transient errors, ErrRecordNotFound).
	deleteErr error
	// getErr, when set, is returned by GetRecord instead of the stored record —
	// used to simulate a transient read failure vs. a genuine ErrRecordNotFound.
	getErr error
	// createErr, when set, is returned by CreateRecord instead of creating.
	createErr error
	// deleteConfigs records the provider config of every DeleteRecord call, so
	// a test can tell which provider/zone a delete went through.
	deleteConfigs []string
	// id overrides the registry id ("mock"), e.g. to stand in for cloudflare.
	id string
}

func newMockDNSProvider() *mockDNSProvider {
	return &mockDNSProvider{
		records: make(map[string]provider.Record),
	}
}

func (p *mockDNSProvider) Info() provider.ProviderInfo {
	id := "mock"
	if p.id != "" {
		id = p.id
	}
	return provider.ProviderInfo{
		ID:          id,
		Name:        "Mock Provider",
		Description: "In-memory mock for testing",
		RecordTypes: []string{"A", "AAAA", "CNAME"},
		// Standing in for cloudflare, the mock can proxy records too.
		SupportsProxied: id == "cloudflare",
	}
}

func (p *mockDNSProvider) ConfigSchema() json.RawMessage {
	return json.RawMessage(`{}`)
}

func (p *mockDNSProvider) ValidateConfig(_ context.Context, _ json.RawMessage) error {
	return nil
}

func (p *mockDNSProvider) ListZones(_ context.Context, _ json.RawMessage) ([]provider.Zone, error) {
	return []provider.Zone{{ID: "zone-1", Name: "example.com"}}, nil
}

func (p *mockDNSProvider) CreateRecord(_ context.Context, _ json.RawMessage, rec provider.Record) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.createErr != nil {
		return "", p.createErr
	}
	p.nextID++
	id := fmt.Sprintf("rec-%d", p.nextID)
	p.records[id] = rec
	return id, nil
}

func (p *mockDNSProvider) UpdateRecord(_ context.Context, _ json.RawMessage, recordID string, rec provider.Record) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.records[recordID]; !ok {
		return fmt.Errorf("record not found: %s", recordID)
	}
	p.records[recordID] = rec
	return nil
}

func (p *mockDNSProvider) DeleteRecord(_ context.Context, config json.RawMessage, recordID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deleteConfigs = append(p.deleteConfigs, string(config))
	if p.deleteErr != nil {
		return p.deleteErr
	}
	delete(p.records, recordID)
	return nil
}

func (p *mockDNSProvider) GetRecord(_ context.Context, _ json.RawMessage, recordID string) (*provider.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.getErr != nil {
		return nil, p.getErr
	}
	rec, ok := p.records[recordID]
	if !ok {
		return nil, fmt.Errorf("record not found: %s", recordID)
	}
	return &rec, nil
}

func (p *mockDNSProvider) ListRecords(_ context.Context, _ json.RawMessage, name, recordType string) ([]provider.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []provider.Record
	for id, rec := range p.records {
		if name != "" && !strings.EqualFold(rec.Name, name) {
			continue
		}
		if recordType != "" && !strings.EqualFold(rec.Type, recordType) {
			continue
		}
		rec.ID = id
		out = append(out, rec)
	}
	return out, nil
}

// seedRecord injects a pre-existing record (simulating one created by a prior run
// or the operator), returning its ID — used by the check-before-create tests.
func (p *mockDNSProvider) seedRecord(rec provider.Record) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nextID++
	id := fmt.Sprintf("seed-%d", p.nextID)
	p.records[id] = rec
	return id
}

func (p *mockDNSProvider) getRecord(id string) (provider.Record, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.records[id]
	return r, ok
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

func testDB(t *testing.T) *db.DB {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(":memory:", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// setupScenario creates a provider, zone, agent, server, and domain for testing.
// It returns all entities for further assertions. The agent is marked adopted
// and the domain has status pending.
func setupScenario(t *testing.T, d *db.DB) (prov *models.Provider, zone *models.Zone, agent *models.Agent, srv *models.Server, dom *models.Domain) {
	t.Helper()

	prov = &models.Provider{
		ID:     "prov-1",
		Type:   "mock",
		Name:   "Mock CF",
		Config: `{"api_token":"secret"}`,
	}
	if err := d.CreateProvider(prov); err != nil {
		t.Fatalf("CreateProvider: %v", err)
	}

	zone = &models.Zone{
		ID:         "zone-1",
		ProviderID: prov.ID,
		ExternalID: "ext-zone-1",
		Name:       "example.com",
	}
	if err := d.CreateZone(zone); err != nil {
		t.Fatalf("CreateZone: %v", err)
	}

	// A freshly-heartbeating, live agent: last_seen is recent so staleness-based
	// liveness keeps it adopted.
	seen := time.Now().UTC()
	agent = &models.Agent{
		ID:        "agent-1",
		Name:      "Agent One",
		FQDN:      "agent1.example.com",
		APIURL:    "http://10.0.0.20:8780",
		TokenHash: "token-hash-1",
		DNSMode:   models.DNSModeStatic,
		Status:    models.AgentStatusAdopted,
		LastSeen:  &seen,
	}
	if err := d.CreateAgent(agent); err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	// An adopted, heartbeating agent has its inbound token backfilled (migration
	// 19): the reconciler's inbound route sync authenticates with the decrypted
	// plaintext, so without a stored token it skips the sync entirely.
	if err := d.SetAgentToken(agent.ID, "plain-token-1"); err != nil {
		t.Fatalf("SetAgentToken: %v", err)
	}
	// The inbound route tests below drive the fallback, which is off by
	// default (TestReconcileRoutes_InboundFallbackGate covers that).
	if err := d.SetSetting(InboundFallbackSetting, "true"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}

	srv = &models.Server{
		ID:      "srv-1",
		AgentID: agent.ID,
		Name:    "Backend",
		Address: "10.0.0.1",
	}
	if err := d.CreateServer(srv); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	dom = &models.Domain{
		Subdomain: "app",
		ZoneID:    zone.ID,
		ServerID:  srv.ID,
		Port:      8080,
		SSLMode:   models.SSLModeAuto,
		Status:    models.DomainStatusPending,
	}
	if err := d.CreateDomain(dom); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}

	return
}

// registerMockProvider registers the mock provider in the global registry.
// It returns a cleanup function that should be deferred.
func registerMockProvider(t *testing.T) *mockDNSProvider {
	t.Helper()
	mp := newMockDNSProvider()
	provider.Register(mp)
	return mp
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestReconcileRoutes_PushMissing(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)
	// A cert exists for the host, so a successful apply marks the domain active
	// (a central-TLS domain WITHOUT a cert would correctly be "degraded", §78).
	if err := d.UpsertCertificate(&models.Certificate{ID: "cert-app", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K"}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}

	mc := newMockAgentClient()
	mc.setHealthy(agent.APIURL, true)
	// Agent has no routes initially.

	r := New(d, mc, time.Minute)

	if err := r.reconcileRoutes(context.Background(), agent); err != nil {
		t.Fatalf("reconcileRoutes: %v", err)
	}

	// The route should have been pushed.
	routes := mc.getRoutes(agent.APIURL)
	if len(routes) != 1 {
		t.Fatalf("expected 1 route on agent, got %d", len(routes))
	}

	// The host should be app.example.com.
	host := extractHostFromRoute(routes[0])
	if host != "app.example.com" {
		t.Errorf("expected host app.example.com, got %s", host)
	}

	// Domain status should be active.
	got, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatalf("GetDomain: %v", err)
	}
	if got.Status != models.DomainStatusActive {
		t.Errorf("expected domain status %q, got %q", models.DomainStatusActive, got.Status)
	}

	// Audit log should have a push entry.
	entries, total, err := d.ListAuditLog(10, 0)
	if err != nil {
		t.Fatalf("ListAuditLog: %v", err)
	}
	if total == 0 {
		t.Fatal("expected at least one audit log entry")
	}
	found := false
	for _, e := range entries {
		if e.Action == "route_pushed" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected audit entry with action route_pushed")
	}
}

func TestReconcileRoutes_HubPushSkipsInbound(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)

	mc := newMockAgentClient()
	hub := newMockHub()
	hub.setConnected(agent.ID, true)

	r := New(d, mc, time.Minute)
	r.SetHub(hub)

	if err := r.reconcileRoutes(context.Background(), agent); err != nil {
		t.Fatalf("reconcileRoutes: %v", err)
	}

	// Routes should be delivered over the stream, NOT via the inbound client.
	pushed := hub.lastPublished(agent.ID)
	if len(pushed) != 1 {
		t.Fatalf("expected 1 intent published to hub, got %d", len(pushed))
	}
	if host := pushed[0].Route.Host; host != "app.example.com" {
		t.Errorf("published intent host = %q, want app.example.com", host)
	}
	if pushed[0].ArtifactID == "" {
		t.Error("published intent should carry a stable artifact id")
	}
	if mc.getPushCalls() != 0 {
		t.Errorf("inbound push should not be used for a connected agent, got %d calls", mc.getPushCalls())
	}
}

// TestBuildDesiredRoutes_SkipsDriftedArtifact verifies drift = review, not
// bulldoze (§11, invariant #3): a domain whose artifact is in an unresolved
// drifted state is NOT pushed, so the reconciler never overwrites the operator's
// on-disk change while it awaits review. Enabling the opt-in per-agent
// auto-reconcile policy restores the push (hands-off auto-correction).
func TestBuildDesiredRoutes_SkipsDriftedArtifact(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)

	// Create the domain's artifact and flag it drifted.
	artifactID := artifactIDForDomain(dom.ID)
	art := &models.ConfigArtifact{
		ID:      artifactID,
		AgentID: agent.ID,
		Backend: "caddy",
		Target:  models.Target{Kind: models.TargetKindCaddyRoute, Path: "caddy:route:" + artifactID},
		Source:  models.ArtifactSourceGenerated,
		Content: `{"handle":[]}`,
	}
	if err := d.CreateConfigArtifact(art, "tester", "seed"); err != nil {
		t.Fatalf("CreateConfigArtifact: %v", err)
	}
	if err := d.MarkConfigArtifactDrifted(artifactID); err != nil {
		t.Fatalf("MarkConfigArtifactDrifted: %v", err)
	}

	r := New(d, newMockAgentClient(), time.Minute)

	desired, keep, err := r.buildDesiredRoutes(agent)
	if err != nil {
		t.Fatalf("buildDesiredRoutes: %v", err)
	}
	if len(desired) != 0 {
		t.Errorf("drifted artifact should be skipped, got %d desired routes", len(desired))
	}
	// But the drifted file must be RETAINED (keep), so the agent's prune does not
	// mistake it for a deleted domain's orphan (invariant #3).
	if len(keep) != 1 {
		t.Errorf("drifted artifact path should be in keep, got %d keep paths", len(keep))
	}
	set := r.intentSetFor(agent, desired, keep)
	if !slices.Contains(set.CertKeep, "app.example.com") {
		t.Fatalf("drifted live vhost certificate was not retained: %+v", set.CertKeep)
	}

	// With auto-reconcile enabled, the domain is pushed again (and not in keep-extra).
	if err := d.SetAgentAutoReconcileConfig(agent.ID, true); err != nil {
		t.Fatalf("SetAgentAutoReconcileConfig: %v", err)
	}
	agent.AutoReconcileConfig = true
	desired, keep, err = r.buildDesiredRoutes(agent)
	if err != nil {
		t.Fatalf("buildDesiredRoutes (auto): %v", err)
	}
	if len(desired) != 1 {
		t.Errorf("auto-reconcile should push the artifact, got %d desired routes", len(desired))
	}
	if len(keep) != 0 {
		t.Errorf("auto-reconcile pushes the artifact, so keep-extra should be empty, got %d", len(keep))
	}
}

func TestPushAgentRoutes(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)

	hub := newMockHub()
	hub.setConnected(agent.ID, true)

	r := New(d, newMockAgentClient(), time.Minute)
	r.SetHub(hub)

	if err := r.PushAgentRoutes(agent.ID); err != nil {
		t.Fatalf("PushAgentRoutes: %v", err)
	}
	pushed := hub.lastPublished(agent.ID)
	if len(pushed) != 1 {
		t.Fatalf("expected 1 route pushed, got %d", len(pushed))
	}

	// Disconnected agent: no-op, no error.
	hub.setConnected(agent.ID, false)
	hub.published[agent.ID] = nil
	if err := r.PushAgentRoutes(agent.ID); err != nil {
		t.Fatalf("PushAgentRoutes (disconnected): %v", err)
	}
	if hub.lastPublished(agent.ID) != nil {
		t.Error("expected no publish to a disconnected agent")
	}
}

// TestPushAgentRoutes_includesCertsForPreflight verifies the push carries the
// agent's cert bundles alongside the intents (§5/§7), so the agent installs them
// before applying the referencing config (preflight ordering). The decrypted key
// must ride the bundle (re-encrypted at rest on the agent).
func TestPushAgentRoutes_includesCertsForPreflight(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)

	if err := d.UpsertCertificate(&models.Certificate{
		ID:      "cert-1",
		Host:    "app.example.com",
		Names:   []string{"app.example.com"},
		CertPEM: "LEAFCHAIN",
		KeyPEM:  "PRIVATEKEY",
	}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}

	hub := newMockHub()
	hub.setConnected(agent.ID, true)

	r := New(d, newMockAgentClient(), time.Minute)
	r.SetHub(hub)

	if err := r.PushAgentRoutes(agent.ID); err != nil {
		t.Fatalf("PushAgentRoutes: %v", err)
	}

	set, ok := hub.lastSet(agent.ID)
	if !ok {
		t.Fatal("expected an intent set to be published")
	}
	if len(set.Intents) != 1 {
		t.Fatalf("expected 1 intent, got %d", len(set.Intents))
	}
	if len(set.Certs) != 1 {
		t.Fatalf("expected 1 cert bundle in the push, got %d", len(set.Certs))
	}
	cb := set.Certs[0]
	if cb.Host != "app.example.com" {
		t.Errorf("cert host = %q, want app.example.com", cb.Host)
	}
	if cb.CertPEM != "LEAFCHAIN" || cb.KeyPEM != "PRIVATEKEY" {
		t.Errorf("cert bundle = %+v, want decrypted leaf+key", cb)
	}
}

// TestPushAgentRoutes_noCert_omitsBundles verifies that without a stored cert the
// push carries no cert material (the host falls back to self-ACME, §7) and never
// fails the push.
func TestPushAgentRoutes_noCert_omitsBundles(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)

	hub := newMockHub()
	hub.setConnected(agent.ID, true)

	r := New(d, newMockAgentClient(), time.Minute)
	r.SetHub(hub)

	if err := r.PushAgentRoutes(agent.ID); err != nil {
		t.Fatalf("PushAgentRoutes: %v", err)
	}
	set, ok := hub.lastSet(agent.ID)
	if !ok {
		t.Fatal("expected an intent set to be published")
	}
	if len(set.Certs) != 0 {
		t.Errorf("expected no cert bundles, got %d", len(set.Certs))
	}
}

func TestReconcileRoutes_IgnoreUnmanaged(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)

	mc := newMockAgentClient()
	mc.setHealthy(agent.APIURL, true)

	// Put an unmanaged route on the agent.
	unmanagedRoute := json.RawMessage(`{"@id":"unknown","match":[{"host":["rogue.example.com"]}],"terminal":true}`)
	mc.setRoutes(agent.APIURL, []json.RawMessage{unmanagedRoute})

	r := New(d, mc, time.Minute)

	if err := r.reconcileRoutes(context.Background(), agent); err != nil {
		t.Fatalf("reconcileRoutes: %v", err)
	}

	// The unmanaged route should still be there (not deleted).
	routes := mc.getRoutes(agent.APIURL)
	hasRogue := false
	for _, rt := range routes {
		if extractHostFromRoute(rt) == "rogue.example.com" {
			hasRogue = true
			break
		}
	}
	if !hasRogue {
		t.Error("unmanaged route was deleted — it should have been left intact")
	}

	// The audit log warns about the unmanaged route: once while it stays,
	// and again when it went away and came back.
	reported := func() int {
		t.Helper()
		entries, _, err := d.ListAuditLog(50, 0)
		if err != nil {
			t.Fatalf("ListAuditLog: %v", err)
		}
		n := 0
		for _, e := range entries {
			if e.Action == "unmanaged_route" {
				n++
			}
		}
		return n
	}
	pass := func() {
		t.Helper()
		if err := r.reconcileRoutes(context.Background(), agent); err != nil {
			t.Fatalf("reconcileRoutes: %v", err)
		}
	}
	steps := []struct {
		name   string
		routes []json.RawMessage
		want   int
	}{
		{"first pass", nil, 1}, // the pass above
		{"still there", []json.RawMessage{unmanagedRoute}, 1},
		{"gone", []json.RawMessage{}, 1},
		{"back", []json.RawMessage{unmanagedRoute}, 2},
		{"still back", []json.RawMessage{unmanagedRoute}, 2},
	}
	for _, st := range steps {
		if st.routes != nil {
			mc.setRoutes(agent.APIURL, st.routes)
			pass()
		}
		if got := reported(); got != st.want {
			t.Fatalf("%s: %d unmanaged_route entries, want %d", st.name, got, st.want)
		}
	}
}

func TestReconcileRoutes_FixDrift(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)
	// A cert exists for the host, so the drift-fix marks the domain active. The
	// drift-fix path now goes through MarkDomainApplied (not MarkDomainSynced), so
	// it honors the §78 degraded check — a central-TLS domain WITHOUT a cert would
	// correctly be "degraded" instead of a bare "active".
	if err := d.UpsertCertificate(&models.Certificate{ID: "cert-app", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K"}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}

	mc := newMockAgentClient()
	mc.setHealthy(agent.APIURL, true)

	// Put a stale/wrong route on the agent for the same host.
	staleRoute := json.RawMessage(`{"@id":"domain-app-example-com","match":[{"host":["app.example.com"]}],"handle":[{"handler":"subroute"}],"terminal":true}`)
	mc.setRoutes(agent.APIURL, []json.RawMessage{staleRoute})

	r := New(d, mc, time.Minute)

	if err := r.reconcileRoutes(context.Background(), agent); err != nil {
		t.Fatalf("reconcileRoutes: %v", err)
	}

	// The route should have been corrected (push called).
	if mc.getPushCalls() != 1 {
		t.Errorf("expected 1 push call, got %d", mc.getPushCalls())
	}

	// Domain should be active.
	got, _ := d.GetDomain(dom.ID)
	if got.Status != models.DomainStatusActive {
		t.Errorf("expected status %q, got %q", models.DomainStatusActive, got.Status)
	}

	// Audit log should record drift fix.
	entries, _, _ := d.ListAuditLog(10, 0)
	found := false
	for _, e := range entries {
		if e.Action == "drift_fixed" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected audit entry with action drift_fixed")
	}
}

// The drift-fix path routes through MarkDomainApplied, so a central-TLS domain
// with NO issued certificate is marked "degraded" (served over plaintext), not a
// bare "active". Under the old MarkDomainSynced this §78 check was bypassed and
// the domain wrongly showed "active".
func TestReconcileRoutes_FixDriftDegradedWhenNoCert(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d) // SSLModeAuto -> central TLS, no cert seeded

	mc := newMockAgentClient()
	mc.setHealthy(agent.APIURL, true)
	staleRoute := json.RawMessage(`{"@id":"domain-app-example-com","match":[{"host":["app.example.com"]}],"handle":[{"handler":"subroute"}],"terminal":true}`)
	mc.setRoutes(agent.APIURL, []json.RawMessage{staleRoute})

	r := New(d, mc, time.Minute)
	if err := r.reconcileRoutes(context.Background(), agent); err != nil {
		t.Fatalf("reconcileRoutes: %v", err)
	}

	got, _ := d.GetDomain(dom.ID)
	if got.Status != models.DomainStatusDegraded {
		t.Errorf("expected status %q (no cert, §78), got %q", models.DomainStatusDegraded, got.Status)
	}
}

func TestReconcileRoutes_RespectManualConfig(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)

	// Set manual config on the domain.
	dom.ManualConfig = true
	if err := d.UpdateDomain(dom); err != nil {
		t.Fatalf("UpdateDomain: %v", err)
	}

	mc := newMockAgentClient()
	mc.setHealthy(agent.APIURL, true)

	// Put a "wrong" route on the agent.
	wrongRoute := json.RawMessage(`{"@id":"domain-app-example-com","match":[{"host":["app.example.com"]}],"handle":[{"handler":"custom"}],"terminal":true}`)
	mc.setRoutes(agent.APIURL, []json.RawMessage{wrongRoute})

	r := New(d, mc, time.Minute)

	if err := r.reconcileRoutes(context.Background(), agent); err != nil {
		t.Fatalf("reconcileRoutes: %v", err)
	}

	// Push should NOT have been called — manual config is respected.
	if mc.getPushCalls() != 0 {
		t.Errorf("expected 0 push calls (manual config), got %d", mc.getPushCalls())
	}

	// The "wrong" route should still be on the agent unchanged.
	routes := mc.getRoutes(agent.APIURL)
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
	host := extractHostFromRoute(routes[0])
	if host != "app.example.com" {
		t.Errorf("route host changed unexpectedly to %s", host)
	}

	// Should have a drift_detected audit entry.
	entries, _, _ := d.ListAuditLog(10, 0)
	found := false
	for _, e := range entries {
		if e.Action == "drift_detected" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected audit entry with action drift_detected for manual config")
	}
}

func TestReconcileDNS_CreateMissingRecord(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, _, _, dom := setupScenario(t, d)

	mc := newMockAgentClient()
	r := New(d, mc, time.Minute)

	if err := r.reconcileDNS(context.Background()); err != nil {
		t.Fatalf("reconcileDNS: %v", err)
	}

	// Domain should now have a dns_record_id.
	got, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatalf("GetDomain: %v", err)
	}
	if got.DNSRecordID == "" {
		t.Fatal("expected dns_record_id to be set after DNS reconciliation")
	}

	// The mock provider should have the record.
	rec, ok := mp.getRecord(got.DNSRecordID)
	if !ok {
		t.Fatalf("record %s not found in mock provider", got.DNSRecordID)
	}
	if rec.Type != "CNAME" {
		t.Errorf("record type: got %q, want CNAME", rec.Type)
	}
	if rec.Content != "agent1.example.com" {
		t.Errorf("record content: got %q, want agent1.example.com", rec.Content)
	}
	if rec.Name != "app.example.com" {
		t.Errorf("record name: got %q, want app.example.com", rec.Name)
	}
}

func TestReconcileDNS_FixDrift(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, _, _, dom := setupScenario(t, d)

	// Pre-create a DNS record pointing to the wrong target.
	mp.mu.Lock()
	mp.nextID++
	recordID := fmt.Sprintf("rec-%d", mp.nextID)
	mp.records[recordID] = provider.Record{
		Type:    "CNAME",
		Name:    "app.example.com",
		Content: "old-agent.example.com", // Wrong target.
		Proxied: true,
	}
	mp.mu.Unlock()

	// Store the record ID on the domain.
	if err := d.UpdateDomainDNSRecord(dom.ID, recordID, true, ""); err != nil {
		t.Fatalf("UpdateDomainDNSRecord: %v", err)
	}

	mc := newMockAgentClient()
	r := New(d, mc, time.Minute)

	if err := r.reconcileDNS(context.Background()); err != nil {
		t.Fatalf("reconcileDNS: %v", err)
	}

	// The record should now point to the correct target.
	rec, ok := mp.getRecord(recordID)
	if !ok {
		t.Fatalf("record %s not found after reconciliation", recordID)
	}
	if rec.Content != "agent1.example.com" {
		t.Errorf("record content: got %q, want agent1.example.com", rec.Content)
	}
	if !rec.Proxied {
		t.Error("DNS drift correction changed a proxied record to DNS-only")
	}

	// Audit log should reflect the update.
	entries, _, _ := d.ListAuditLog(10, 0)
	found := false
	for _, e := range entries {
		if e.Action == "dns_updated" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected audit entry with action dns_updated")
	}
}

// A transient GetRecord failure (network/auth/rate-limit — NOT ErrRecordNotFound)
// for a NurProxy-managed CNAME must preserve the stored record id and the
// dns_managed=true flag, NOT re-resolve by name and adopt the record as
// managed=false (which would flip it to "adopted" and defeat teardown, #66/§79).
// A genuine ErrRecordNotFound, by contrast, IS treated as a real miss and the
// record is re-resolved/re-created.
func TestReconcileDNS_TransientGetRecordPreservesManaged(t *testing.T) {
	tests := []struct {
		name        string
		getErr      error
		wantManaged bool
		wantSameID  bool
	}{
		{
			name:        "transient error preserves managed and id",
			getErr:      errors.New("dial tcp: i/o timeout"),
			wantManaged: true,
			wantSameID:  true,
		},
		{
			name:        "record-not-found re-resolves and adopts",
			getErr:      provider.ErrRecordNotFound,
			wantManaged: false, // re-resolved by name, the live record is adopted
			wantSameID:  true,  // same record id (re-found by name)
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			mp := registerMockProvider(t)
			_, _, _, _, dom := setupScenario(t, d)

			// Seed a correct, NurProxy-created CNAME and record it as managed=true.
			recordID := mp.seedRecord(provider.Record{
				Type:    "CNAME",
				Name:    "app.example.com",
				Content: "agent1.example.com",
			})
			if err := d.UpdateDomainDNSRecord(dom.ID, recordID, true, ""); err != nil {
				t.Fatalf("UpdateDomainDNSRecord: %v", err)
			}

			// GetRecord fails this cycle; ListRecords (used by the re-resolve path)
			// still returns the live record, so a wrongful re-resolve WOULD adopt it
			// as managed=false — the regression we guard against.
			mp.getErr = tc.getErr

			r := New(d, newMockAgentClient(), time.Minute)
			if err := r.reconcileDNS(context.Background()); err != nil {
				t.Fatalf("reconcileDNS: %v", err)
			}

			got, err := d.GetDomain(dom.ID)
			if err != nil {
				t.Fatalf("GetDomain: %v", err)
			}
			if got.DNSManaged != tc.wantManaged {
				t.Errorf("dns_managed = %v, want %v", got.DNSManaged, tc.wantManaged)
			}
			if tc.wantSameID && got.DNSRecordID != recordID {
				t.Errorf("dns_record_id = %q, want preserved %q", got.DNSRecordID, recordID)
			}
		})
	}
}

// A transient read failure is only reported on the domain after
// dnsReadFailureLimit passes in a row, so a single provider blip does not put
// every domain in error; a successful read resets the count.
func TestReconcileDNS_TransientGetRecordReportedAfterLimit(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, _, _, dom := setupScenario(t, d)
	recordID := mp.seedRecord(provider.Record{Type: "CNAME", Name: "app.example.com", Content: "agent1.example.com"})
	if err := d.UpdateDomainDNSRecord(dom.ID, recordID, true, ""); err != nil {
		t.Fatal(err)
	}
	r := New(d, newMockAgentClient(), time.Minute)
	pass := func() *models.Domain {
		t.Helper()
		if err := r.reconcileDNS(context.Background()); err != nil {
			t.Fatalf("reconcileDNS: %v", err)
		}
		got, err := d.GetDomain(dom.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	mp.getErr = errors.New("cloudflare API error: 429 rate limited")
	for i := 1; i < dnsReadFailureLimit; i++ {
		if got := pass(); got.DNSError != "" || got.Status == models.DomainStatusError {
			t.Fatalf("pass %d: domain reported a transient read error too early: status=%s dns_error=%q", i, got.Status, got.DNSError)
		}
	}
	// A good read in between starts the count again.
	mp.getErr = nil
	pass()
	mp.getErr = errors.New("cloudflare API error: 429 rate limited")
	for i := 1; i < dnsReadFailureLimit; i++ {
		if got := pass(); got.DNSError != "" {
			t.Fatalf("count was not reset by a good read: dns_error=%q after %d failures", got.DNSError, i)
		}
	}
	if got := pass(); got.DNSError == "" || got.Status != models.DomainStatusError {
		t.Fatalf("lasting read failure not reported: status=%s dns_error=%q", got.Status, got.DNSError)
	}
}

// reconcileAgentDNS must only adopt an existing A/AAAA whose content already
// matches the agent IP. A same-type record with a DIFFERENT IP is one NurProxy
// did not create; it must raise an explicit conflict (dns_error + audit) rather
// than UpdateRecord-ing over a record it doesn't own.
func TestReconcileAgentDNS_AddressContentMismatchConflict(t *testing.T) {
	tests := []struct {
		name       string
		recordType string
		seedIP     string
		agentIP    string
		ip6        bool
	}{
		{name: "A mismatch", recordType: "A", seedIP: "198.51.100.5", agentIP: "203.0.113.10"},
		{name: "AAAA mismatch", recordType: "AAAA", seedIP: "2001:db8::5", agentIP: "2001:db8::10", ip6: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			mp := registerMockProvider(t)
			_, zone, agent, _, _ := setupScenario(t, d)

			agent.DNSMode = models.DNSModeDDNS
			if tc.ip6 {
				agent.PublicIP = "203.0.113.10" // A is fine; only AAAA conflicts
				agent.PublicIP6 = tc.agentIP
			} else {
				agent.PublicIP = tc.agentIP
			}
			if err := d.UpdateAgent(agent); err != nil {
				t.Fatalf("UpdateAgent: %v", err)
			}
			if err := d.AddAgentZone(agent.ID, zone.ID); err != nil {
				t.Fatalf("AddAgentZone: %v", err)
			}

			// An operator-owned record of the same type, different IP, sits at the
			// anchor FQDN. NurProxy has no stored id for it (record id "").
			conflictID := mp.seedRecord(provider.Record{
				Type:    tc.recordType,
				Name:    agent.FQDN,
				Content: tc.seedIP,
			})

			r := New(d, newMockAgentClient(), time.Minute)
			if err := r.reconcileAgentDNS(context.Background()); err != nil {
				t.Fatalf("reconcileAgentDNS: %v", err)
			}

			// The pre-existing record must be left UNTOUCHED (no overwrite).
			rec, ok := mp.getRecord(conflictID)
			if !ok {
				t.Fatalf("seeded record %s disappeared", conflictID)
			}
			if rec.Content != tc.seedIP {
				t.Errorf("seeded record was overwritten: content = %q, want %q (NurProxy must not touch a record it didn't create)", rec.Content, tc.seedIP)
			}

			// The agent must carry a DNS conflict error and NOT have adopted the
			// foreign record's id for this family.
			got, _ := d.GetAgent(agent.ID)
			if got.DNSError == "" {
				t.Error("expected a dns_error conflict to be set on the agent")
			}
			gotID := got.DNSRecordID
			if tc.ip6 {
				gotID = got.DNSRecordID6
			}
			if gotID == conflictID {
				t.Errorf("agent adopted the foreign %s record id %q — it must not own a record it didn't create", tc.recordType, conflictID)
			}

			entries, _, _ := d.ListAuditLog(20, 0)
			wantAction := strings.ToLower(tc.recordType) + "_record_conflict"
			found := false
			for _, e := range entries {
				if e.Action == wantAction {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("expected audit entry with action %q", wantAction)
			}
		})
	}
}

func TestReconcileDeletions_RemovesRecordRouteAndRow(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, agent, _, dom := setupScenario(t, d)

	// Give the domain an existing DNS record and a route on the agent.
	recID, err := mp.CreateRecord(context.Background(), nil, provider.Record{
		Type: "CNAME", Name: "app.example.com", Content: "agent1.example.com",
	})
	if err != nil {
		t.Fatalf("CreateRecord: %v", err)
	}
	if err := d.UpdateDomainDNSRecord(dom.ID, recID, true, ""); err != nil {
		t.Fatalf("UpdateDomainDNSRecord: %v", err)
	}
	if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
		t.Fatalf("UpdateDomainStatus: %v", err)
	}
	// The domain has a central cert; teardown must delete its row too so the
	// renewal scan stops renewing a cert for a domain that no longer exists.
	if err := d.UpsertCertificate(&models.Certificate{ID: "cert-app", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K"}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}

	mc := newMockAgentClient()
	mc.setHealthy(agent.APIURL, true)
	mc.setRoutes(agent.APIURL, []json.RawMessage{
		json.RawMessage(`{"@id":"domain-app-example-com","match":[{"host":["app.example.com"]}],"terminal":true}`),
	})

	r := New(d, mc, time.Minute)
	// The agent is stream-connected: route removal must ride the dial-out stream
	// (a re-push of the now-smaller desired set the agent prunes against), never an
	// inbound DeleteRoute call (invariant #2, §3 no ghost vhost).
	hub := newMockHub()
	hub.setConnected(agent.ID, true)
	r.SetHub(hub)
	if err := r.reconcileDeletions(context.Background()); err != nil {
		t.Fatalf("reconcileDeletions: %v", err)
	}

	// DNS record gone.
	if _, ok := mp.getRecord(recID); ok {
		t.Error("expected DNS record to be deleted")
	}
	// Route removal rides the stream, not the inbound API.
	if mc.deleteRouteCalls != 0 {
		t.Errorf("expected no inbound DeleteRoute calls (dial-out only), got %d", mc.deleteRouteCalls)
	}
	// The agent's desired set was re-pushed and is now empty (its only domain was
	// deleted), so the agent prunes the orphaned on-disk vhost.
	if set, ok := hub.lastSet(agent.ID); !ok {
		t.Error("expected a re-push of the desired set over the stream after delete")
	} else if len(set.Intents) != 0 {
		t.Errorf("expected empty desired set after the only domain was deleted, got %d intents", len(set.Intents))
	}
	// Domain row gone.
	if _, err := d.GetDomain(dom.ID); err == nil {
		t.Error("expected domain row to be deleted")
	}
	// Central cert row gone (no orphaned cert renewing forever).
	if _, err := d.GetCertificate("app.example.com"); err == nil {
		t.Error("expected the domain's certificate row to be deleted on teardown")
	}
	// Audit trail recorded the deletion.
	entries, _, _ := d.ListAuditLog(20, 0)
	found := false
	for _, e := range entries {
		if e.Action == "deleted" && e.EntityType == "domain" {
			found = true
		}
	}
	if !found {
		t.Error("expected audit entry with action deleted")
	}
}

// A record already absent at the provider (ErrRecordNotFound) must NOT wedge the
// teardown: deletion is idempotent, so the domain row is still removed.
func TestReconcileDeletions_recordAlreadyGone_completesTeardown(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, _, _, dom := setupScenario(t, d)

	if err := d.UpdateDomainDNSRecord(dom.ID, "rec-gone", true, ""); err != nil {
		t.Fatalf("UpdateDomainDNSRecord: %v", err)
	}
	if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
		t.Fatalf("UpdateDomainStatus: %v", err)
	}
	mp.deleteErr = provider.ErrRecordNotFound

	r := New(d, newMockAgentClient(), time.Minute)
	if err := r.reconcileDeletions(context.Background()); err != nil {
		t.Fatalf("reconcileDeletions: %v", err)
	}
	if _, err := d.GetDomain(dom.ID); err == nil {
		t.Error("domain should be torn down even when the DNS record was already gone")
	}
}

// A transient (non-not-found) delete error must keep the domain for retry rather
// than tearing it down — otherwise a real record could be orphaned.
func TestReconcileDeletions_transientError_keepsDomainForRetry(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, _, _, dom := setupScenario(t, d)

	if err := d.UpdateDomainDNSRecord(dom.ID, "rec-x", true, ""); err != nil {
		t.Fatalf("UpdateDomainDNSRecord: %v", err)
	}
	if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
		t.Fatalf("UpdateDomainStatus: %v", err)
	}
	mp.deleteErr = errors.New("cloudflare API error: [1001] dns resolution timed out")

	r := New(d, newMockAgentClient(), time.Minute)
	if err := r.reconcileDeletions(context.Background()); err != nil {
		t.Fatalf("reconcileDeletions: %v", err)
	}
	got, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal("domain must survive a transient DNS-delete error for retry")
	}
	if got.Status != models.DomainStatusDeleting {
		t.Errorf("status = %q, want still deleting", got.Status)
	}
	if got.DNSRecordID != "rec-x" {
		t.Errorf("DNS record id should be retained for retry, got %q", got.DNSRecordID)
	}
}

func TestReconcileAgentDNS_CreateAndDDNSUpdate(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, zone, agent, _, _ := setupScenario(t, d)

	// Put the agent in DDNS mode, give it a public IP and an assigned zone.
	agent.DNSMode = models.DNSModeDDNS
	agent.PublicIP = "203.0.113.10"
	if err := d.UpdateAgent(agent); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	if err := d.AddAgentZone(agent.ID, zone.ID); err != nil {
		t.Fatalf("AddAgentZone: %v", err)
	}

	mc := newMockAgentClient()
	r := New(d, mc, time.Minute)

	// First cycle: create the A record.
	if err := r.reconcileAgentDNS(context.Background()); err != nil {
		t.Fatalf("reconcileAgentDNS: %v", err)
	}
	got, _ := d.GetAgent(agent.ID)
	if got.DNSRecordID == "" {
		t.Fatal("expected agent to have an A record id")
	}
	rec, ok := mp.getRecord(got.DNSRecordID)
	if !ok || rec.Type != "A" || rec.Content != "203.0.113.10" || rec.Name != "agent1.example.com" {
		t.Fatalf("unexpected A record: %+v (ok=%v)", rec, ok)
	}
	rec.Proxied = true
	mp.mu.Lock()
	mp.records[got.DNSRecordID] = rec
	mp.mu.Unlock()

	// IP changes — a DDNS cycle should update the record.
	got.PublicIP = "203.0.113.99"
	if err := d.UpdateAgent(got); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	if err := r.reconcileAgentDNS(context.Background()); err != nil {
		t.Fatalf("reconcileAgentDNS (update): %v", err)
	}
	rec, _ = mp.getRecord(got.DNSRecordID)
	if rec.Content != "203.0.113.99" {
		t.Errorf("DDNS did not update record: got %q, want 203.0.113.99", rec.Content)
	}
	if !rec.Proxied {
		t.Error("DDNS update changed a proxied record to DNS-only")
	}

	entries, _, _ := d.ListAuditLog(20, 0)
	found := false
	for _, e := range entries {
		if e.Action == "ddns_updated" {
			found = true
		}
	}
	if !found {
		t.Error("expected ddns_updated audit entry")
	}
}

// An agent reporting a public IPv6 gets an AAAA record alongside its A record,
// each tracked by its own provider record ID. DDNS then updates each family
// independently.
func TestReconcileAgentDNS_CreatesAAAAForIPv6(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, zone, agent, _, _ := setupScenario(t, d)

	agent.DNSMode = models.DNSModeDDNS
	agent.PublicIP = "203.0.113.10"
	agent.PublicIP6 = "2001:db8::10"
	if err := d.UpdateAgent(agent); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	if err := d.AddAgentZone(agent.ID, zone.ID); err != nil {
		t.Fatalf("AddAgentZone: %v", err)
	}

	r := New(d, newMockAgentClient(), time.Minute)
	if err := r.reconcileAgentDNS(context.Background()); err != nil {
		t.Fatalf("reconcileAgentDNS: %v", err)
	}

	got, _ := d.GetAgent(agent.ID)
	if got.DNSRecordID == "" || got.DNSRecordID6 == "" {
		t.Fatalf("expected both A and AAAA record ids, got A=%q AAAA=%q", got.DNSRecordID, got.DNSRecordID6)
	}
	if got.DNSRecordID == got.DNSRecordID6 {
		t.Fatal("A and AAAA must be distinct records")
	}

	a4, _ := mp.getRecord(got.DNSRecordID)
	if a4.Type != "A" || a4.Content != "203.0.113.10" {
		t.Errorf("A record: %+v", a4)
	}
	a6, ok := mp.getRecord(got.DNSRecordID6)
	if !ok || a6.Type != "AAAA" || a6.Content != "2001:db8::10" || a6.Name != "agent1.example.com" {
		t.Fatalf("AAAA record: %+v (ok=%v)", a6, ok)
	}
	a6.Proxied = true
	mp.mu.Lock()
	mp.records[got.DNSRecordID6] = a6
	mp.mu.Unlock()

	// A v6 change updates only the AAAA record.
	got.PublicIP6 = "2001:db8::99"
	if err := d.UpdateAgent(got); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	if err := r.reconcileAgentDNS(context.Background()); err != nil {
		t.Fatalf("reconcileAgentDNS (v6 update): %v", err)
	}
	a6, _ = mp.getRecord(got.DNSRecordID6)
	if a6.Content != "2001:db8::99" {
		t.Errorf("DDNS did not update AAAA: got %q, want 2001:db8::99", a6.Content)
	}
	if !a6.Proxied {
		t.Error("AAAA DDNS update changed a proxied record to DNS-only")
	}
}

func TestReconcileAgentDNS_StaticModeNoUpdate(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, zone, agent, _, _ := setupScenario(t, d)

	agent.DNSMode = models.DNSModeStatic
	agent.PublicIP = "203.0.113.10"
	if err := d.UpdateAgent(agent); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	if err := d.AddAgentZone(agent.ID, zone.ID); err != nil {
		t.Fatalf("AddAgentZone: %v", err)
	}

	mc := newMockAgentClient()
	r := New(d, mc, time.Minute)

	if err := r.reconcileAgentDNS(context.Background()); err != nil {
		t.Fatalf("reconcileAgentDNS: %v", err)
	}
	got, _ := d.GetAgent(agent.ID)
	recID := got.DNSRecordID
	if recID == "" {
		t.Fatal("expected A record created in static mode too")
	}

	// IP changes, but static mode must NOT auto-update.
	got.PublicIP = "203.0.113.99"
	if err := d.UpdateAgent(got); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}
	if err := r.reconcileAgentDNS(context.Background()); err != nil {
		t.Fatalf("reconcileAgentDNS (2): %v", err)
	}
	rec, _ := mp.getRecord(recID)
	if rec.Content != "203.0.113.10" {
		t.Errorf("static mode should not auto-update: got %q, want 203.0.113.10", rec.Content)
	}
}

func TestMatchZoneForFQDN(t *testing.T) {
	zones := []models.Zone{
		{ID: "z1", Name: "example.com"},
		{ID: "z2", Name: "sub.example.com"},
	}
	if z := matchZoneForFQDN("host.sub.example.com", zones); z == nil || z.ID != "z2" {
		t.Errorf("expected longest-suffix match z2, got %+v", z)
	}
	if z := matchZoneForFQDN("host.example.com", zones); z == nil || z.ID != "z1" {
		t.Errorf("expected z1, got %+v", z)
	}
	if z := matchZoneForFQDN("agent.other.org", zones); z != nil {
		t.Errorf("expected no match, got %+v", z)
	}
}

func TestReconcileAgents_MarkOffline(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)

	// Agent's last heartbeat is long ago — well past the offline timeout.
	stale := time.Now().UTC().Add(-10 * time.Minute)
	agent.LastSeen = &stale
	if err := d.UpdateAgent(agent); err != nil {
		t.Fatalf("UpdateAgent: %v", err)
	}

	mc := newMockAgentClient()
	r := New(d, mc, time.Minute)

	if err := r.reconcileAgents(context.Background()); err != nil {
		t.Fatalf("reconcileAgents: %v", err)
	}

	// Agent should now be offline.
	got, err := d.GetAgent(agent.ID)
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if got.Status != models.AgentStatusOffline {
		t.Errorf("expected agent status %q, got %q", models.AgentStatusOffline, got.Status)
	}

	// Audit log should reflect the status change.
	entries, _, _ := d.ListAuditLog(10, 0)
	found := false
	for _, e := range entries {
		if e.Action == "status_change" && e.EntityID == agent.ID {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected audit entry with action status_change for offline agent")
	}
}

func TestReconcileAgents_ComeBackOnline(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)

	// Mark agent as offline, but its last heartbeat is fresh (setupScenario set
	// it just now) — so a reconcile cycle should bring it back online.
	if err := d.UpdateAgentStatus(agent.ID, models.AgentStatusOffline); err != nil {
		t.Fatalf("UpdateAgentStatus: %v", err)
	}

	mc := newMockAgentClient()
	r := New(d, mc, time.Minute)

	if err := r.reconcileAgents(context.Background()); err != nil {
		t.Fatalf("reconcileAgents: %v", err)
	}

	// Agent should be adopted again.
	got, err := d.GetAgent(agent.ID)
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if got.Status != models.AgentStatusAdopted {
		t.Errorf("expected agent status %q, got %q", models.AgentStatusAdopted, got.Status)
	}
}

func TestRunOnce_FullCycle(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, agent, _, dom := setupScenario(t, d)
	// Cert present so the fully-synced domain ends "active" (no cert => "degraded", §78).
	if err := d.UpsertCertificate(&models.Certificate{ID: "cert-app", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K"}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}

	mc := newMockAgentClient()
	mc.setHealthy(agent.APIURL, true)

	r := New(d, mc, time.Minute)

	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	// Route should be pushed.
	routes := mc.getRoutes(agent.APIURL)
	if len(routes) != 1 {
		t.Fatalf("expected 1 route on agent, got %d", len(routes))
	}
	host := extractHostFromRoute(routes[0])
	if host != "app.example.com" {
		t.Errorf("expected host app.example.com, got %s", host)
	}

	// DNS record should be created.
	got, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatalf("GetDomain: %v", err)
	}
	if got.DNSRecordID == "" {
		t.Fatal("expected dns_record_id to be set")
	}
	if got.Status != models.DomainStatusActive {
		t.Errorf("expected domain status %q, got %q", models.DomainStatusActive, got.Status)
	}

	// Verify the DNS record content.
	rec, ok := mp.getRecord(got.DNSRecordID)
	if !ok {
		t.Fatalf("DNS record not found in mock provider")
	}
	if rec.Content != "agent1.example.com" {
		t.Errorf("DNS content: got %q, want agent1.example.com", rec.Content)
	}

	// Agent should still be adopted.
	gotAgent, err := d.GetAgent(agent.ID)
	if err != nil {
		t.Fatalf("GetAgent: %v", err)
	}
	if gotAgent.Status != models.AgentStatusAdopted {
		t.Errorf("expected agent status %q, got %q", models.AgentStatusAdopted, gotAgent.Status)
	}

	// Running a second cycle should be idempotent (no extra pushes).
	pushBefore := mc.getPushCalls()
	if err := r.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce (second): %v", err)
	}
	pushAfter := mc.getPushCalls()
	if pushAfter != pushBefore {
		t.Errorf("second RunOnce caused %d additional push(es), expected 0", pushAfter-pushBefore)
	}
}

func TestStartStop(t *testing.T) {
	d := testDB(t)
	_ = registerMockProvider(t)
	// No entities needed — just testing the lifecycle.

	mc := newMockAgentClient()
	r := New(d, mc, 50*time.Millisecond)

	if r.Running() {
		t.Fatal("reconciler should not be running before Start")
	}

	ctx := context.Background()
	r.Start(ctx)

	if !r.Running() {
		t.Fatal("reconciler should be running after Start")
	}

	// Let it tick a couple of times.
	time.Sleep(200 * time.Millisecond)

	r.Stop()

	if r.Running() {
		t.Fatal("reconciler should not be running after Stop")
	}

	// Starting again should work.
	r.Start(ctx)
	if !r.Running() {
		t.Fatal("reconciler should be running after second Start")
	}
	r.Stop()
}

func TestExtractHostFromRoute(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "standard route",
			raw:  `{"@id":"test","match":[{"host":["app.example.com"]}],"terminal":true}`,
			want: "app.example.com",
		},
		{
			name: "no match",
			raw:  `{"@id":"test","terminal":true}`,
			want: "",
		},
		{
			name: "empty host",
			raw:  `{"@id":"test","match":[{"host":[]}],"terminal":true}`,
			want: "",
		},
		{
			name: "invalid json",
			raw:  `not json`,
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractHostFromRoute(json.RawMessage(tt.raw))
			if got != tt.want {
				t.Errorf("extractHostFromRoute = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRoutesMatch(t *testing.T) {
	a := json.RawMessage(`{"a":1,"b":2}`)
	b := json.RawMessage(`{"b":2,"a":1}`)
	c := json.RawMessage(`{"a":1,"b":3}`)

	if !routesMatch(a, b) {
		t.Error("expected a and b to match (key order differs)")
	}
	if routesMatch(a, c) {
		t.Error("expected a and c to NOT match")
	}
}

// TestCertRenewalStore_firstIssuesCentralDomains verifies the scan now returns a
// first-issuance target for a central-TLS domain that has no certificate yet, and
// stops returning it once a cert exists (the renewal path then owns expiry).
func TestCertRenewalStore_firstIssuesCentralDomains(t *testing.T) {
	registerMockProvider(t)
	d := testDB(t)
	_, _, _, _, _ = setupScenario(t, d) // domain app.example.com, SSLMode auto -> central

	store := NewCertRenewalStore(d)

	targets, err := store.DueForRenewal(context.Background(), tls.DefaultRenewWindow)
	if err != nil {
		t.Fatalf("DueForRenewal: %v", err)
	}
	if len(targets) != 1 || targets[0].Host != "app.example.com" {
		t.Fatalf("expected one first-issue target for app.example.com, got %+v", targets)
	}
	if targets[0].Provider == nil {
		t.Error("first-issue target must carry a resolved DNS provider")
	}
	// The target must be flagged FirstIssue so the per-host lock in renewOne
	// re-checks for a concurrently-issued cert instead of double-driving ACME.
	if !targets[0].FirstIssue {
		t.Error("first-issuance target must carry FirstIssue=true so renewOne re-checks under the lock")
	}

	// TargetForHost resolves the same host on demand.
	one, err := store.TargetForHost(context.Background(), "app.example.com")
	if err != nil {
		t.Fatalf("TargetForHost: %v", err)
	}
	if one == nil || one.Host != "app.example.com" {
		t.Fatalf("TargetForHost returned %+v, want app.example.com", one)
	}

	// Once a cert exists, the host drops out of first-issuance and TargetForHost.
	if err := d.UpsertCertificate(&models.Certificate{
		ID: "app.example.com", Host: "app.example.com",
		Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K",
		ExpiresAt: time.Now().UTC().Add(90 * 24 * time.Hour),
	}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}
	targets, err = store.DueForRenewal(context.Background(), tls.DefaultRenewWindow)
	if err != nil {
		t.Fatalf("DueForRenewal after cert: %v", err)
	}
	if len(targets) != 0 {
		t.Errorf("a domain with a valid cert should not be first-issued, got %+v", targets)
	}
	if one, _ := store.TargetForHost(context.Background(), "app.example.com"); one != nil {
		t.Errorf("TargetForHost should be nil once a cert exists, got %+v", one)
	}
}

// TestReconcileDNS_adoptsIdenticalExistingRecord verifies the check-before-create
// path: when a CNAME identical to the one NurProxy would create already exists
// (e.g. left over from a prior run), the reconciler adopts its ID instead of
// blind-creating a duplicate (which the provider would reject as "already exists").
func TestReconcileDNS_adoptsIdenticalExistingRecord(t *testing.T) {
	mp := registerMockProvider(t)
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)

	// Seed the exact record NurProxy would create: CNAME app.example.com -> agentFQDN.
	seedID := mp.seedRecord(provider.Record{Type: "CNAME", Name: "app.example.com", Content: agent.FQDN})

	r := New(d, newMockAgentClient(), time.Minute)
	if err := r.reconcileDNS(context.Background()); err != nil {
		t.Fatalf("reconcileDNS: %v", err)
	}

	got, _ := d.GetDomain(dom.ID)
	if got.DNSRecordID != seedID {
		t.Errorf("expected the existing record %q to be adopted, got DNSRecordID=%q", seedID, got.DNSRecordID)
	}
	// No duplicate created.
	recs, _ := mp.ListRecords(context.Background(), nil, "app.example.com", "")
	if len(recs) != 1 {
		t.Errorf("expected exactly 1 record (adopted, no duplicate), got %d", len(recs))
	}
}

// TestReconcileDNS_conflictOnDifferentExistingRecord verifies that a pre-existing
// record that does NOT match the desired one yields an explicit conflict error
// (current vs desired) and is never overwritten.
func TestReconcileDNS_conflictOnDifferentExistingRecord(t *testing.T) {
	mp := registerMockProvider(t)
	d := testDB(t)
	_, _, _, _, dom := setupScenario(t, d)

	// Seed a DIFFERENT record on the same name: an A record to some other host.
	mp.seedRecord(provider.Record{Type: "A", Name: "app.example.com", Content: "203.0.113.99"})

	r := New(d, newMockAgentClient(), time.Minute)
	if err := r.reconcileDNS(context.Background()); err != nil {
		t.Fatalf("reconcileDNS: %v", err)
	}

	got, _ := d.GetDomain(dom.ID)
	if got.Status != models.DomainStatusError {
		t.Errorf("expected Error status on conflict, got %q", got.Status)
	}
	if got.DNSRecordID != "" {
		t.Errorf("conflict must not adopt/create a record, got DNSRecordID=%q", got.DNSRecordID)
	}
	if !strings.Contains(got.ErrorMsg, "already exists") || !strings.Contains(got.ErrorMsg, "203.0.113.99") {
		t.Errorf("conflict error should state current vs desired, got %q", got.ErrorMsg)
	}
}

// TestTakeoverDomainDNS verifies the admin DNS-takeover override: a conflicting
// pre-existing record (an A record to some other host) is DELETED and replaced with
// the desired CNAME → agent FQDN using the provider's own credentials, the domain's
// record is marked managed, and the conflict error is cleared.
func TestTakeoverDomainDNS(t *testing.T) {
	mp := registerMockProvider(t)
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)

	// Seed a conflicting A record on the same name (the pre-NurProxy DNS).
	conflictID := mp.seedRecord(provider.Record{Type: "A", Name: "app.example.com", Content: "203.0.113.99", Proxied: true})

	r := New(d, newMockAgentClient(), time.Minute)
	if _, err := r.TakeoverDomainDNS(context.Background(), dom.ID, nil); err != nil {
		t.Fatalf("TakeoverDomainDNS: %v", err)
	}

	// The conflicting A record must be gone.
	if _, ok := mp.getRecord(conflictID); ok {
		t.Errorf("conflicting record %s should have been deleted", conflictID)
	}

	// Exactly one record now exists for the name: a CNAME -> agent FQDN.
	recs, _ := mp.ListRecords(context.Background(), nil, "app.example.com", "")
	if len(recs) != 1 {
		t.Fatalf("expected exactly 1 record after takeover, got %d: %+v", len(recs), recs)
	}
	if !strings.EqualFold(recs[0].Type, "CNAME") || recs[0].Content != agent.FQDN {
		t.Errorf("expected CNAME -> %s, got %s -> %s", agent.FQDN, recs[0].Type, recs[0].Content)
	}
	if !recs[0].Proxied {
		t.Error("takeover changed a proxied record to DNS-only")
	}

	// The domain now owns a managed record and the conflict error is cleared.
	got, _ := d.GetDomain(dom.ID)
	if got.DNSRecordID == "" || !got.DNSManaged {
		t.Errorf("expected a managed record id after takeover, got id=%q managed=%v", got.DNSRecordID, got.DNSManaged)
	}
	if got.Status == models.DomainStatusError || got.ErrorMsg != "" {
		t.Errorf("takeover should clear the conflict error, got status=%q err=%q", got.Status, got.ErrorMsg)
	}
}

// TestTakeoverDomainDNS_adoptsMatchingRecord verifies takeover is idempotent: when
// the desired CNAME already exists, it takes ownership (managed=true) without
// creating a duplicate.
func TestTakeoverDomainDNS_adoptsMatchingRecord(t *testing.T) {
	mp := registerMockProvider(t)
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)

	seedID := mp.seedRecord(provider.Record{Type: "CNAME", Name: "app.example.com", Content: agent.FQDN})

	r := New(d, newMockAgentClient(), time.Minute)
	if _, err := r.TakeoverDomainDNS(context.Background(), dom.ID, nil); err != nil {
		t.Fatalf("TakeoverDomainDNS: %v", err)
	}

	got, _ := d.GetDomain(dom.ID)
	if got.DNSRecordID != seedID || !got.DNSManaged {
		t.Errorf("expected to adopt existing record %s as managed, got id=%q managed=%v", seedID, got.DNSRecordID, got.DNSManaged)
	}
	recs, _ := mp.ListRecords(context.Background(), nil, "app.example.com", "")
	if len(recs) != 1 {
		t.Errorf("expected no duplicate (1 record), got %d", len(recs))
	}
}

// TestReconcileDeletions_KeepsAdoptedRecord proves the #79 fix: when a domain's
// DNS record was ADOPTED (managed=false) rather than created by NurProxy,
// teardown must NOT delete it (that record predates NurProxy and is the
// operator's), yet the domain row must still be removed (no stranding in
// "deleting").
func TestReconcileDeletions_KeepsAdoptedRecord(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, agent, _, dom := setupScenario(t, d)

	recID, err := mp.CreateRecord(context.Background(), nil, provider.Record{
		Type: "CNAME", Name: "app.example.com", Content: "agent1.example.com",
	})
	if err != nil {
		t.Fatalf("CreateRecord: %v", err)
	}
	// Adopted, not created by NurProxy.
	if err := d.UpdateDomainDNSRecord(dom.ID, recID, false, ""); err != nil {
		t.Fatalf("UpdateDomainDNSRecord: %v", err)
	}
	if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
		t.Fatalf("UpdateDomainStatus: %v", err)
	}

	mc := newMockAgentClient()
	mc.setHealthy(agent.APIURL, true)
	r := New(d, mc, time.Minute)
	hub := newMockHub()
	hub.setConnected(agent.ID, true)
	r.SetHub(hub)
	if err := r.reconcileDeletions(context.Background()); err != nil {
		t.Fatalf("reconcileDeletions: %v", err)
	}

	// The adopted DNS record MUST survive.
	if _, ok := mp.getRecord(recID); !ok {
		t.Error("adopted DNS record was deleted; teardown must only delete records NurProxy created (#79)")
	}
	// The domain row is still removed — no stranding in "deleting".
	if _, err := d.GetDomain(dom.ID); err == nil {
		t.Error("expected domain row to be removed even though the adopted record was kept")
	}
}

// TestReconcileDeletions_certRow proves teardown removes the host's stored
// certificate with its last domain — and keeps it when another live domain
// still resolves to the same host (certs are keyed by host and shared).
func TestReconcileDeletions_certRow(t *testing.T) {
	tests := []struct {
		name string
		// shareHost creates a second live domain resolving to the same FQDN via a
		// second zone with the same name (UNIQUE(subdomain, zone_id) forbids a
		// duplicate inside one zone).
		shareHost    bool
		wantCertKept bool
	}{
		{"last domain for the host: cert row deleted", false, false},
		{"another live domain shares the host: cert row kept", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDB(t)
			prov, _, _, srv, dom := setupScenario(t, d)

			if err := d.UpsertCertificate(&models.Certificate{
				ID: "app.example.com", Host: "app.example.com",
				Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K",
			}); err != nil {
				t.Fatalf("UpsertCertificate: %v", err)
			}
			if tt.shareHost {
				zone2 := &models.Zone{ID: "zone-2", ProviderID: prov.ID, ExternalID: "ext-zone-2", Name: "example.com"}
				if err := d.CreateZone(zone2); err != nil {
					t.Fatalf("CreateZone: %v", err)
				}
				dom2 := &models.Domain{Subdomain: "app", ZoneID: zone2.ID, ServerID: srv.ID, Port: 8081, SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
				if err := d.CreateDomain(dom2); err != nil {
					t.Fatalf("CreateDomain (sharing host): %v", err)
				}
			}
			if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
				t.Fatalf("UpdateDomainStatus: %v", err)
			}

			r := New(d, newMockAgentClient(), time.Minute)
			if err := r.reconcileDeletions(context.Background()); err != nil {
				t.Fatalf("reconcileDeletions: %v", err)
			}

			if _, err := d.GetDomain(dom.ID); err == nil {
				t.Error("expected domain row to be deleted")
			}
			_, certErr := d.GetCertificate("app.example.com")
			if tt.wantCertKept && certErr != nil {
				t.Errorf("certificate shared with a live domain must survive teardown, got %v", certErr)
			}
			if !tt.wantCertKept {
				if certErr == nil {
					t.Error("expected certificate row to be deleted with its last domain")
				}
				entries, _, _ := d.ListAuditLog(50, 0)
				found := false
				for _, e := range entries {
					if e.EntityType == "certificate" && e.Action == "deleted" {
						found = true
					}
				}
				if !found {
					t.Error("expected audit entry for the certificate deletion")
				}
			}
		})
	}
}

// TestReconcileDeletions_unresolvableProvider proves the resolve-failure gate:
// a domain whose MANAGED record's zone→provider chain cannot be resolved must
// stay in "deleting" for retry — tearing the row down anyway would permanently
// leak the managed record at the provider — while an ADOPTED record (NurProxy
// never owned it) needs no provider at all and tears down cleanly.
func TestReconcileDeletions_unresolvableProvider(t *testing.T) {
	tests := []struct {
		name         string
		managed      bool
		wantDeferred bool
	}{
		{"managed record defers teardown for retry", true, true},
		{"adopted record tears down without the provider", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDB(t)
			_, _, _, srv, _ := setupScenario(t, d)

			// A provider type with no registered plugin: resolveDNS fails at
			// provider.Get for every domain in its zone.
			ghost := &models.Provider{ID: "prov-ghost", Type: "ghost-unregistered", Name: "Ghost", Config: `{}`}
			if err := d.CreateProvider(ghost); err != nil {
				t.Fatalf("CreateProvider: %v", err)
			}
			zone := &models.Zone{ID: "zone-ghost", ProviderID: ghost.ID, ExternalID: "ext-ghost", Name: "ghost.example"}
			if err := d.CreateZone(zone); err != nil {
				t.Fatalf("CreateZone: %v", err)
			}
			dom := &models.Domain{Subdomain: "app", ZoneID: zone.ID, ServerID: srv.ID, Port: 8080, SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
			if err := d.CreateDomain(dom); err != nil {
				t.Fatalf("CreateDomain: %v", err)
			}
			if err := d.UpdateDomainDNSRecord(dom.ID, "rec-leak", tt.managed, ""); err != nil {
				t.Fatalf("UpdateDomainDNSRecord: %v", err)
			}
			if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
				t.Fatalf("UpdateDomainStatus: %v", err)
			}

			r := New(d, newMockAgentClient(), time.Minute)
			if err := r.reconcileDeletions(context.Background()); err != nil {
				t.Fatalf("reconcileDeletions: %v", err)
			}

			got, err := d.GetDomain(dom.ID)
			if tt.wantDeferred {
				if err != nil {
					t.Fatal("domain must survive an unresolvable provider for retry (deleting it would leak the managed record)")
				}
				if got.Status != models.DomainStatusDeleting {
					t.Errorf("status = %q, want still deleting", got.Status)
				}
				if got.DNSRecordID != "rec-leak" {
					t.Errorf("DNS record id should be retained for retry, got %q", got.DNSRecordID)
				}
				return
			}
			if err == nil {
				t.Error("adopted-record domain should be torn down even without a resolvable provider")
			}
		})
	}
}

// TestDueForRenewal_skipsCertsWithoutCentralConsumer proves the renewal scan
// does not re-issue orphaned certs: a stored cert none of whose covered names
// match a live central-TLS domain is skipped — and ONLY skipped, deletion is
// the teardown path's job — while certs with a live consumer keep renewing.
func TestDueForRenewal_skipsCertsWithoutCentralConsumer(t *testing.T) {
	registerMockProvider(t)

	soon := time.Now().UTC().Add(24 * time.Hour)       // inside DefaultRenewWindow
	later := time.Now().UTC().Add(90 * 24 * time.Hour) // outside the window

	// parkAppCert gives the scenario's live domain a far-future cert so the
	// first-issuance pass stays out of the scan under test.
	parkAppCert := func(t *testing.T, d *db.DB, _ *models.Domain) {
		t.Helper()
		if err := d.UpsertCertificate(&models.Certificate{
			ID: "app.example.com", Host: "app.example.com",
			Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K", ExpiresAt: later,
		}); err != nil {
			t.Fatalf("UpsertCertificate (parked): %v", err)
		}
	}

	tests := []struct {
		name string
		cert models.Certificate
		// prep adjusts the scenario (domain app.example.com, central by default)
		// before the scan.
		prep func(t *testing.T, d *db.DB, dom *models.Domain)
		want []string // hosts expected as renewal targets
	}{
		{
			name: "live central domain renews",
			cert: models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K", ExpiresAt: soon},
			want: []string{"app.example.com"},
		},
		{
			name: "no domain resolves to the cert host: skipped",
			cert: models.Certificate{ID: "gone.example.com", Host: "gone.example.com", Names: []string{"gone.example.com"}, CertPEM: "C", KeyPEM: "K", ExpiresAt: soon},
			prep: parkAppCert,
			want: nil,
		},
		{
			name: "domain being deleted does not count as a consumer",
			cert: models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K", ExpiresAt: soon},
			prep: func(t *testing.T, d *db.DB, dom *models.Domain) {
				t.Helper()
				if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
					t.Fatalf("UpdateDomainStatus: %v", err)
				}
			},
			want: nil,
		},
		{
			name: "tls-off domain does not count as a consumer",
			cert: models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K", ExpiresAt: soon},
			prep: func(t *testing.T, d *db.DB, dom *models.Domain) {
				t.Helper()
				dom.SSLMode = models.SSLModeOff
				if err := d.UpdateDomain(dom); err != nil {
					t.Fatalf("UpdateDomain: %v", err)
				}
			},
			want: nil,
		},
		{
			name: "wildcard cert covering a live central domain renews",
			cert: models.Certificate{ID: "example.com", Host: "example.com", Names: []string{"*.example.com"}, IsWildcard: true, CertPEM: "C", KeyPEM: "K", ExpiresAt: soon},
			prep: parkAppCert,
			want: []string{"example.com"},
		},
		{
			// "*.app.example.com" does not cover its bare apex, so the live
			// app.example.com domain is no consumer of this wildcard-only cert.
			name: "wildcard cert does not consume its bare apex host",
			cert: models.Certificate{ID: "app.example.com", Host: "app.example.com", Names: []string{"*.app.example.com"}, IsWildcard: true, CertPEM: "C", KeyPEM: "K", ExpiresAt: soon},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDB(t)
			_, _, _, _, dom := setupScenario(t, d)
			if tt.prep != nil {
				tt.prep(t, d, dom)
			}
			c := tt.cert
			if err := d.UpsertCertificate(&c); err != nil {
				t.Fatalf("UpsertCertificate: %v", err)
			}

			store := NewCertRenewalStore(d)
			targets, err := store.DueForRenewal(context.Background(), tls.DefaultRenewWindow)
			if err != nil {
				t.Fatalf("DueForRenewal: %v", err)
			}

			got := make(map[string]bool, len(targets))
			for _, target := range targets {
				got[target.Host] = true
			}
			if len(got) != len(tt.want) {
				t.Fatalf("renewal targets = %v, want hosts %v", got, tt.want)
			}
			for _, h := range tt.want {
				if !got[h] {
					t.Errorf("missing renewal target for %q (got %v)", h, got)
				}
			}
		})
	}
}

// TestDueForRenewal_importedCertRenewsForItsHostOnly covers the #80 hand-over:
// an imported cert in the renew window is re-issued by ACME for the host it is
// stored under, never for the SAN set the operator's CA put on it, and only a
// domain on that exact host counts as its consumer.
func TestDueForRenewal_importedCertRenewsForItsHostOnly(t *testing.T) {
	registerMockProvider(t)

	soon := time.Now().UTC().Add(24 * time.Hour)
	later := time.Now().UTC().Add(90 * 24 * time.Hour)
	imported := func(host string, names []string, expires time.Time) models.Certificate {
		return models.Certificate{ID: host, Host: host, Names: names, CertPEM: "C", KeyPEM: "K", ExpiresAt: expires, Source: models.CertSourceImported}
	}

	tests := []struct {
		name      string
		certs     []models.Certificate
		wantHost  string // "" means no renewal target
		wantNames []string
	}{
		{
			name:      "imported wildcard with foreign SANs renews the host alone",
			certs:     []models.Certificate{imported("app.example.com", []string{"*.example.com", "shop.other.net"}, soon)},
			wantHost:  "app.example.com",
			wantNames: []string{"app.example.com"},
		},
		{
			name:  "imported cert outside the window is left alone",
			certs: []models.Certificate{imported("app.example.com", []string{"app.example.com"}, later)},
		},
		{
			// The wildcard SAN covers the live app.example.com, but the import was
			// made for gone.example.com, which nothing serves any more.
			name: "wildcard SAN does not make another domain its consumer",
			certs: []models.Certificate{
				{ID: "app.example.com", Host: "app.example.com", Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K", ExpiresAt: later},
				imported("gone.example.com", []string{"*.example.com"}, soon),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := testDB(t)
			setupScenario(t, d)
			for i := range tt.certs {
				if err := d.UpsertCertificate(&tt.certs[i]); err != nil {
					t.Fatalf("UpsertCertificate: %v", err)
				}
			}

			targets, err := NewCertRenewalStore(d).DueForRenewal(context.Background(), tls.DefaultRenewWindow)
			if err != nil {
				t.Fatalf("DueForRenewal: %v", err)
			}
			if tt.wantHost == "" {
				if len(targets) != 0 {
					t.Fatalf("renewal targets = %+v, want none", targets)
				}
				return
			}
			if len(targets) != 1 || targets[0].Host != tt.wantHost {
				t.Fatalf("renewal targets = %+v, want exactly %q", targets, tt.wantHost)
			}
			if strings.Join(targets[0].Names, ",") != strings.Join(tt.wantNames, ",") || targets[0].IsWildcard {
				t.Errorf("target names = %v wildcard=%v, want %v and no wildcard", targets[0].Names, targets[0].IsWildcard, tt.wantNames)
			}
		})
	}
}

// TestCertOnly_excludedFromRoutesAndCertGathered asserts a cert-only domain (§7)
// gets its certificate gathered for the agent push and flips active, but is never
// rendered as a route (no vhost — the operator hand-writes the config).
func TestCertOnly_excludedFromRoutesAndCertGathered(t *testing.T) {
	d := testDB(t)
	_, zone, agent, srv, _ := setupScenario(t, d)

	co := &models.Domain{
		Subdomain: "certonly", ZoneID: zone.ID, ServerID: srv.ID,
		SSLMode: models.SSLModeAuto, CertOnly: true, Status: models.DomainStatusPending,
	}
	if err := d.CreateDomain(co); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	fqdn := co.FQDN(zone.Name)
	if err := d.UpsertCertificate(&models.Certificate{ID: "c-certonly", Host: fqdn, Names: []string{fqdn}, CertPEM: "C", KeyPEM: "K"}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}

	r := New(d, newMockAgentClient(), time.Minute)

	// Excluded from the route set.
	desired, _, err := r.buildDesiredRoutes(agent)
	if err != nil {
		t.Fatalf("buildDesiredRoutes: %v", err)
	}
	if _, ok := desired[fqdn]; ok {
		t.Error("cert-only domain must not be rendered as a route")
	}

	// Its cert is gathered and the domain flips active.
	bundles := r.gatherCertOnlyCerts(agent)
	found := false
	for _, b := range bundles {
		if b.Host == fqdn {
			found = true
		}
	}
	if !found {
		t.Errorf("cert-only cert should be gathered, got %+v", bundles)
	}
	got, err := d.GetDomain(co.ID)
	if err != nil {
		t.Fatalf("GetDomain: %v", err)
	}
	if got.Status != models.DomainStatusActive {
		t.Errorf("cert-only domain status = %q, want active after cert gathered", got.Status)
	}
}

// TestBuildDesiredRoutes_manualDomainWithoutArtifact pins the nil-guard on the
// Caddy-JSON fallback: a manual config on the domain row (PUT /config) renders a
// raw intent via ConfigFromDomain, and when no dom-<id> artifact exists yet (the
// domain was never ACK'd) the fallback used to dereference the nil stored
// artifact and panic the reconcile loop.
func TestBuildDesiredRoutes_manualDomainWithoutArtifact(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)

	dom.ManualConfig = true
	dom.ProxyConfig.RawConfig = models.RawConfig{Backend: "nginx", Content: "server { listen 80; }"}
	if err := d.UpdateDomain(dom); err != nil {
		t.Fatalf("UpdateDomain: %v", err)
	}
	agent.ProxyMode = "existing"
	agent.ProxyDetection = &models.ProxyDetection{Installed: true, Kind: "nginx"}

	r := New(d, newMockAgentClient(), time.Minute)
	desired, _, err := r.buildDesiredRoutes(agent)
	if err != nil {
		t.Fatalf("buildDesiredRoutes: %v", err)
	}
	dr, ok := desired["app.example.com"]
	if !ok {
		t.Fatal("expected the manual domain in the desired set")
	}
	if !dr.intent.IsRaw() {
		t.Error("expected a raw intent for the manual-config domain")
	}
	if string(dr.route) != "server { listen 80; }" {
		t.Errorf("fallback route = %q, want the raw content", string(dr.route))
	}
}

// TestReconcileRoutes_tickIncludesCerts verifies the periodic tick's stream push
// carries the cert bundles exactly like the instant push (§5/§7 preflight
// ordering) — without them an agent that missed the instant push keeps receiving
// TLS configs it can never validate.
func TestReconcileRoutes_tickIncludesCerts(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, _ := setupScenario(t, d)

	if err := d.UpsertCertificate(&models.Certificate{
		ID:      "cert-1",
		Host:    "app.example.com",
		Names:   []string{"app.example.com"},
		CertPEM: "LEAFCHAIN",
		KeyPEM:  "PRIVATEKEY",
	}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}

	hub := newMockHub()
	hub.setConnected(agent.ID, true)
	r := New(d, newMockAgentClient(), time.Minute)
	r.SetHub(hub)

	if err := r.reconcileRoutes(context.Background(), agent); err != nil {
		t.Fatalf("reconcileRoutes: %v", err)
	}
	set, ok := hub.lastSet(agent.ID)
	if !ok {
		t.Fatal("expected an intent set to be published")
	}
	if len(set.Certs) != 1 {
		t.Fatalf("expected 1 cert bundle in the tick push, got %d", len(set.Certs))
	}
	if set.Certs[0].Host != "app.example.com" || set.Certs[0].CertPEM != "LEAFCHAIN" {
		t.Errorf("cert bundle = %+v, want the stored leaf for app.example.com", set.Certs[0])
	}
}

// TestCertRenewalStore_backoffGatesScansAndFastPath covers the #70 rate-limit
// hold end to end at the adapter: MarkRateLimited persists an exponentially
// growing hold, DueForRenewal and TargetForHost skip a held host (first
// issuance AND renewal), and ClearBackoff releases it.
func TestCertRenewalStore_backoffGatesScansAndFastPath(t *testing.T) {
	registerMockProvider(t)
	d := testDB(t)
	_, _, _, _, _ = setupScenario(t, d) // domain app.example.com, central TLS, no cert yet

	store := NewCertRenewalStore(d)
	ctx := context.Background()

	// Sanity: without a hold the host is a first-issuance target.
	targets, err := store.DueForRenewal(ctx, tls.DefaultRenewWindow)
	if err != nil || len(targets) != 1 {
		t.Fatalf("precondition: want one target, got %v (%v)", targets, err)
	}

	next, err := store.MarkRateLimited(ctx, "app.example.com", "too many certificates", nil)
	if err != nil {
		t.Fatalf("MarkRateLimited: %v", err)
	}
	if !next.After(time.Now()) {
		t.Fatalf("next attempt %v should be in the future", next)
	}

	// Both the scan and the on-create fast path now skip the host.
	targets, err = store.DueForRenewal(ctx, tls.DefaultRenewWindow)
	if err != nil {
		t.Fatalf("DueForRenewal: %v", err)
	}
	if len(targets) != 0 {
		t.Errorf("held host must not be scanned, got %+v", targets)
	}
	if one, _ := store.TargetForHost(ctx, "app.example.com"); one != nil {
		t.Errorf("TargetForHost must skip a held host, got %+v", one)
	}

	// A held RENEWAL is skipped too: store a cert already inside the window.
	if err := d.UpsertCertificate(&models.Certificate{
		ID: "app.example.com", Host: "app.example.com",
		Names: []string{"app.example.com"}, CertPEM: "C", KeyPEM: "K",
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("UpsertCertificate: %v", err)
	}
	targets, err = store.DueForRenewal(ctx, tls.DefaultRenewWindow)
	if err != nil {
		t.Fatalf("DueForRenewal: %v", err)
	}
	if len(targets) != 0 {
		t.Errorf("held renewal must be skipped, got %+v", targets)
	}

	// Consecutive limits grow the attempt counter (exponential step).
	if _, err := store.MarkRateLimited(ctx, "app.example.com", "still limited", nil); err != nil {
		t.Fatalf("MarkRateLimited #2: %v", err)
	}
	b, err := d.GetCertBackoff("app.example.com")
	if err != nil || b == nil {
		t.Fatalf("GetCertBackoff: %v %v", b, err)
	}
	if b.Attempts != 2 {
		t.Errorf("attempts = %d, want 2", b.Attempts)
	}
	if b.LastError != "still limited" {
		t.Errorf("last_error = %q, want the latest detail", b.LastError)
	}

	// Clearing releases the hold: the (due) renewal target comes back.
	if err := store.ClearBackoff(ctx, "app.example.com"); err != nil {
		t.Fatalf("ClearBackoff: %v", err)
	}
	targets, err = store.DueForRenewal(ctx, tls.DefaultRenewWindow)
	if err != nil {
		t.Fatalf("DueForRenewal: %v", err)
	}
	if len(targets) != 1 || targets[0].Host != "app.example.com" {
		t.Errorf("after clear the due renewal should return, got %+v", targets)
	}
}

// TestGatherCerts_rawRoute_setsMaterializeKey asserts that the cert bundle for a
// raw-config route asks the agent to (re)materialize the plaintext key on
// install (#131): the centrally-rendered raw vhost references <host>.key.plain
// directly and the backend never calls CertPaths for raw routes, so without
// this flag the plaintext key freezes at its first materialization and a
// renewal produces a cert/key mismatch that fails the whole config test.
func TestGatherCerts_rawRoute_setsMaterializeKey(t *testing.T) {
	d := testDB(t)
	rawFQDN := "raw.example.com"
	structFQDN := "app.example.com"
	for _, fqdn := range []string{rawFQDN, structFQDN} {
		if err := d.UpsertCertificate(&models.Certificate{ID: "c-" + fqdn, Host: fqdn, Names: []string{fqdn}, CertPEM: "C", KeyPEM: "K"}); err != nil {
			t.Fatalf("UpsertCertificate: %v", err)
		}
	}

	r := New(d, newMockAgentClient(), time.Minute)
	desired := map[string]desiredRoute{
		rawFQDN:    {fqdn: rawFQDN, intent: proxymodel.Route{Host: rawFQDN, Raw: proxymodel.RawConfig{Backend: "nginx", Content: "server {}"}}},
		structFQDN: {fqdn: structFQDN, intent: proxymodel.Route{Host: structFQDN}},
	}

	bundles := r.gatherCerts(desired)
	byHost := map[string]bool{}
	for _, b := range bundles {
		byHost[b.Host] = b.MaterializeKey
	}
	if got, ok := byHost[rawFQDN]; !ok || !got {
		t.Errorf("raw route cert bundle: MaterializeKey = %v (present=%v), want true", got, ok)
	}
	if got := byHost[structFQDN]; got {
		t.Error("structured route cert bundle must not set MaterializeKey")
	}
}

// TestFinalizePendingParentDeletions covers the deferred half of the opt-in
// cascade (#104): a pending parent is left alone while domains still reference
// it and removed (with audit) once they are gone.
func TestFinalizePendingParentDeletions(t *testing.T) {
	d := testDB(t)
	_, _, agent, srv, dom := setupScenario(t, d)

	r := New(d, newMockAgentClient(), time.Minute)

	if err := d.AddPendingParentDeletion(db.PendingParentDeletion{EntityType: "server", EntityID: srv.ID, Actor: "admin"}); err != nil {
		t.Fatalf("AddPendingParentDeletion: %v", err)
	}

	// Domain still present → the parent must survive the cycle.
	r.finalizePendingParentDeletions()
	if _, err := d.GetServer(srv.ID); err != nil {
		t.Fatalf("server must not be finalized while its domain exists: %v", err)
	}

	// Simulate the reconciler teardown having removed the domain row.
	if err := d.DeleteDomain(dom.ID); err != nil {
		t.Fatalf("DeleteDomain: %v", err)
	}
	r.finalizePendingParentDeletions()
	if _, err := d.GetServer(srv.ID); err == nil {
		t.Fatal("server should be removed once its domains are gone")
	}
	if pending, _ := d.ListPendingParentDeletions(); len(pending) != 0 {
		t.Errorf("pending intent should be cleared, got %+v", pending)
	}
	_ = agent
}

// An agent cascade with RESTRICT foreign keys: the domains are torn down by
// reconcileDeletions, then finalizing removes the agent together with all of
// its servers, including one that never had a domain.
func TestFinalizePendingAgentDeletionRemovesServers(t *testing.T) {
	ctx := context.Background()
	d := testDB(t)
	registerMockProvider(t)
	_, _, agent, _, dom := setupScenario(t, d)
	if err := d.CreateServer(&models.Server{ID: "srv-empty", AgentID: agent.ID, Name: "empty", Address: "10.0.0.9"}); err != nil {
		t.Fatal(err)
	}
	r := New(d, newMockAgentClient(), time.Minute)

	if err := d.DeleteAgent(agent.ID); !errors.Is(err, db.ErrParentInUse) {
		t.Fatalf("DeleteAgent with a live domain = %v, want ErrParentInUse", err)
	}

	if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.AddPendingParentDeletion(db.PendingParentDeletion{EntityType: "agent", EntityID: agent.ID, Actor: "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := r.reconcileDeletions(ctx); err != nil {
		t.Fatal(err)
	}
	r.finalizePendingParentDeletions()

	if _, err := d.GetAgent(agent.ID); err == nil {
		t.Fatal("agent should be removed once its domains are gone")
	}
	for _, id := range []string{"srv-1", "srv-empty"} {
		if _, err := d.GetServer(id); err == nil {
			t.Fatalf("server %s should be removed with its agent", id)
		}
	}
	if pending, _ := d.ListPendingParentDeletions(); len(pending) != 0 {
		t.Errorf("pending intent should be cleared, got %+v", pending)
	}
}

// TestReconcileRoutes_InboundFallbackGate: without a stream the reconciler
// calls the agent API directly only when the operator turned the fallback on
// and the api_url is a loopback, private or link-local address. Otherwise it
// must not call the agent at all (the token would go out in plain HTTP to a
// public address, and each unreachable agent cost a 10 s timeout per cycle).
func TestReconcileRoutes_InboundFallbackGate(t *testing.T) {
	tests := []struct {
		name     string
		setting  string
		apiURL   string
		wantCall bool
	}{
		{name: "default off", setting: "", apiURL: "http://127.0.0.1:8780", wantCall: false},
		{name: "explicitly off", setting: "false", apiURL: "http://127.0.0.1:8780", wantCall: false},
		{name: "on, public IPv4", setting: "true", apiURL: "http://203.0.113.7:8780", wantCall: false},
		{name: "on, public IPv6", setting: "true", apiURL: "http://[2001:db8::1]:8780", wantCall: false},
		{name: "on, CGNAT range is not private", setting: "true", apiURL: "http://100.64.0.9:8780", wantCall: false},
		{name: "on, host name", setting: "true", apiURL: "http://edge.example.com:8780", wantCall: false},
		{name: "on, loopback", setting: "true", apiURL: "http://127.0.0.1:8780", wantCall: true},
		{name: "on, localhost", setting: "true", apiURL: "http://localhost:8780", wantCall: true},
		{name: "on, RFC 1918", setting: "true", apiURL: "http://192.168.1.20:8780", wantCall: true},
		{name: "on, IPv6 ULA", setting: "true", apiURL: "http://[fd00::20]:8780", wantCall: true},
		{name: "on, link-local", setting: "true", apiURL: "http://169.254.10.1:8780", wantCall: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			_, _, agent, _, _ := setupScenario(t, d)
			if err := d.SetSetting(InboundFallbackSetting, tc.setting); err != nil {
				t.Fatalf("SetSetting: %v", err)
			}
			agent.APIURL = tc.apiURL
			mc := newMockAgentClient()
			r := New(d, mc, time.Minute)
			if err := r.reconcileRoutes(context.Background(), agent); err != nil {
				t.Fatalf("reconcileRoutes: %v", err)
			}
			if got := mc.getPushCalls() > 0; got != tc.wantCall {
				t.Errorf("agent API called = %t, want %t", got, tc.wantCall)
			}
		})
	}
}
