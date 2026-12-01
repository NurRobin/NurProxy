package api

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// ackFixture is an agent with n domains (central TLS, certificates stored)
// on a database that counts statements.
type ackFixture struct {
	srv     *Server
	db      *db.DB
	counter *db.QueryCounter
	token   string
	reports []proxymodel.ArtifactReport
	domains []int64
}

func newAckFixture(t *testing.T, n int) *ackFixture {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	database, counter, err := db.OpenCounted(":memory:", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	registerLimiter.Reset("192.0.2.1")
	f := &ackFixture{srv: NewServer(database, "test"), db: database, counter: counter}
	f.token = makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
	f.srv.SetAgentHub(agenthub.New(), nil)
	mustDo(t, database.CreateProvider(&models.Provider{ID: "prov-1", Type: "mock", Name: "P", Config: "{}"}))
	mustDo(t, database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", Name: "example.com"}))
	mustDo(t, database.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "B", Address: "10.0.0.1"}))
	for i := range n {
		dom := &models.Domain{Subdomain: fmt.Sprintf("d%d", i), ZoneID: "zone-1", ServerID: "srv-1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
		mustDo(t, database.CreateDomain(dom))
		host := dom.FQDN("example.com")
		mustDo(t, database.UpsertCertificate(&models.Certificate{ID: "c-" + host, Host: host, Names: []string{host}, CertPEM: "C", KeyPEM: "K"}))
		content := fmt.Sprintf(`{"@id":"r%d","match":[{"host":[%q]}]}`, i, host)
		f.domains = append(f.domains, dom.ID)
		f.reports = append(f.reports, proxymodel.ArtifactReport{
			ArtifactID: fmt.Sprintf("dom-%d", dom.ID), Host: host, Backend: "caddy",
			TargetKind: "caddy-route", TargetPath: "caddy:route:" + host,
			Content: content, Checksum: db.ChecksumContent(content), Enabled: true,
		})
	}
	return f
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *ackFixture) ack(t *testing.T, reports []proxymodel.ArtifactReport) {
	t.Helper()
	w := doRequestWithAuth(t, f.srv.Handler(), "POST", "/api/v1/agents/agent-1/routes/ack", proxymodel.ApplyAck{Reports: reports}, f.token)
	if w.Code != http.StatusOK {
		t.Fatalf("ack status = %d: %s", w.Code, w.Body.String())
	}
}

func (f *ackFixture) auditCount(t *testing.T, action string) int {
	t.Helper()
	entries, _, err := f.db.ListAuditLog(1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Action == action {
			n++
		}
	}
	return n
}

// Every ACK commits once, however many artifacts and domains it touches, and
// an unchanged re-ACK changes no artifact or status.
func TestAgentRoutesAckCommitsOnce(t *testing.T) {
	f := newAckFixture(t, 30)
	// The first authenticated request stores the agent's inbound token.
	f.ack(t, nil)

	f.counter.Reset()
	f.ack(t, f.reports)
	if c := f.counter.Commits(); c != 1 {
		t.Errorf("first ACK: %d commits, want 1", c)
	}
	before, err := f.db.ListConfigArtifacts(db.ConfigArtifactFilter{AgentID: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 30 {
		t.Fatalf("stored %d artifacts, want 30", len(before))
	}
	for _, id := range f.domains {
		dom, err := f.db.GetDomain(id)
		if err != nil {
			t.Fatal(err)
		}
		if dom.Status != models.DomainStatusActive || dom.LastSynced == nil {
			t.Fatalf("domain %d: status %q, last_synced %v", id, dom.Status, dom.LastSynced)
		}
	}

	// The same ACK again: one commit, no artifact row touched.
	time.Sleep(1100 * time.Millisecond) // updated_at has second resolution
	f.counter.Reset()
	f.ack(t, f.reports)
	if c := f.counter.Commits(); c != 1 {
		t.Errorf("unchanged ACK: %d commits, want 1", c)
	}
	after, err := f.db.ListConfigArtifacts(db.ConfigArtifactFilter{AgentID: "agent-1"})
	if err != nil {
		t.Fatal(err)
	}
	prev := map[string]models.ConfigArtifact{}
	for _, a := range before {
		prev[a.ID] = a
	}
	for _, a := range after {
		if !a.UpdatedAt.Equal(prev[a.ID].UpdatedAt) || a.LiveVersion != prev[a.ID].LiveVersion {
			t.Errorf("unchanged ACK rewrote artifact %s", a.ID)
		}
	}

	// One changed artifact: still one commit, one new version.
	changed := append([]proxymodel.ArtifactReport(nil), f.reports...)
	changed[3].Content = `{"@id":"changed","match":[{"host":["` + changed[3].Host + `"]}],"handle":[]}`
	f.counter.Reset()
	f.ack(t, changed)
	if c := f.counter.Commits(); c != 1 {
		t.Errorf("ACK with one change: %d commits, want 1", c)
	}
	art, err := f.db.GetConfigArtifact(changed[3].ArtifactID)
	if err != nil {
		t.Fatal(err)
	}
	if art.LiveVersion != 2 || art.Content != changed[3].Content {
		t.Errorf("changed artifact: version %d content %q", art.LiveVersion, art.Content)
	}
}

// A failed apply reported again is not a new event: audited once, and the
// artifact is not rewritten.
func TestAgentRoutesAckRepeatedFailureAuditedOnce(t *testing.T) {
	f := newAckFixture(t, 1)
	f.ack(t, f.reports)
	failed := f.reports[0]
	failed.Error = "nginx -t failed"
	for range 3 {
		f.ack(t, []proxymodel.ArtifactReport{failed})
	}
	if n := f.auditCount(t, "apply_failed"); n != 1 {
		t.Errorf("apply_failed audited %d times, want 1", n)
	}
	failed.Error = "nginx -t failed again"
	f.ack(t, []proxymodel.ArtifactReport{failed})
	if n := f.auditCount(t, "apply_failed"); n != 2 {
		t.Errorf("changed failure: apply_failed audited %d times, want 2", n)
	}
	dom, err := f.db.GetDomain(f.domains[0])
	if err != nil {
		t.Fatal(err)
	}
	if dom.Status != models.DomainStatusError || dom.ErrorMsg != failed.Error {
		t.Errorf("domain %q %q, want error with the latest message", dom.Status, dom.ErrorMsg)
	}
}

// trackingPusher records how the handlers drive a coalescing pusher.
type trackingPusher struct {
	hub *agenthub.Hub
	mu  sync.Mutex
	log []string
}

func (p *trackingPusher) record(s string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.log = append(p.log, s)
}

func (p *trackingPusher) PushAgentRoutes(agentID string) error {
	p.record("push " + agentID)
	return nil
}

func (p *trackingPusher) PushAgentRoutesNow(agentID string) error {
	p.record("now " + agentID)
	p.hub.PublishIntentSet(agentID, proxymodel.IntentSet{})
	return nil
}

func (p *trackingPusher) NoteRoutesAck(agentID string, ack proxymodel.ApplyAck) {
	p.record("ack " + agentID + " " + ack.Revision)
}

func (p *trackingPusher) calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.log...)
}

// A (re)connecting stream asks for an immediate push, and an ACK reports
// back to the pusher.
func TestStreamAndAckDriveCoalescingPusher(t *testing.T) {
	srv, database := testServer(t)
	token := makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
	hub := agenthub.New()
	p := &trackingPusher{hub: hub}
	srv.SetAgentHub(hub, p)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/agents/agent-1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() && !strings.HasPrefix(scanner.Text(), "event: "+agenthub.EventRoutes) {
	}

	w := doRequestWithAuth(t, srv.Handler(), "POST", "/api/v1/agents/agent-1/routes/ack", proxymodel.ApplyAck{Revision: "rev-1"}, token)
	if w.Code != http.StatusOK {
		t.Fatalf("ack status = %d", w.Code)
	}
	got := strings.Join(p.calls(), ",")
	if got != "now agent-1,ack agent-1 rev-1" {
		t.Errorf("pusher calls = %q, want an immediate push on connect, then the ACK", got)
	}
}

// An agent cannot create the artifact of a domain it does not serve: not the
// primary route of another agent's domain, not a standby route of a domain it
// is no backup of, and not another agent's standby id for its own domain.
func TestAgentRoutesAckRefusesForeignDomainArtifacts(t *testing.T) {
	f := newAckFixture(t, 1)
	f.ack(t, nil)
	makeAgent(t, f.db, "agent-2", "edge2.example.com", models.AgentStatusAdopted, nil)
	mustDo(t, f.db.CreateServer(&models.Server{ID: "srv-2", AgentID: "agent-2", Name: "C", Address: "10.0.0.2"}))
	foreign := &models.Domain{Subdomain: "other", ZoneID: "zone-1", ServerID: "srv-2", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
	mustDo(t, f.db.CreateDomain(foreign))

	report := func(id string) proxymodel.ArtifactReport {
		content := `{"@id":"` + id + `","match":[{"host":["other.example.com"]}]}`
		return proxymodel.ArtifactReport{
			ArtifactID: id, Host: "other.example.com", Backend: "caddy",
			TargetKind: "caddy-route", TargetPath: "caddy:route:" + id,
			Content: content, Checksum: db.ChecksumContent(content), Enabled: true,
		}
	}
	exists := func(id string) bool {
		t.Helper()
		_, err := f.db.GetConfigArtifact(id)
		return err == nil
	}

	primary := fmt.Sprintf("dom-%d", foreign.ID)
	standby := db.StandbyArtifactID(foreign.ID, "agent-1")
	otherStandby := db.StandbyArtifactID(f.domains[0], "agent-2")
	f.ack(t, []proxymodel.ArtifactReport{report(primary), report(standby), report(otherStandby)})
	for _, id := range []string{primary, standby, otherStandby} {
		if exists(id) {
			t.Errorf("artifact %s was created for a domain agent-1 does not serve", id)
		}
	}

	// Its own primary route is still taken.
	f.ack(t, f.reports)
	if !exists(f.reports[0].ArtifactID) {
		t.Fatalf("own artifact %s was not created", f.reports[0].ArtifactID)
	}

	// Once agent-1 is a backup of the domain, its standby route is accepted.
	mustDo(t, f.db.AddAgentZone("agent-1", "zone-1"))
	if _, err := f.db.SetDomainBackups(foreign.ID, []string{"srv-1"}, time.Now()); err != nil {
		t.Fatalf("SetDomainBackups: %v", err)
	}
	f.ack(t, []proxymodel.ArtifactReport{report(standby)})
	if !exists(standby) {
		t.Errorf("standby artifact %s of a backed-up domain was refused", standby)
	}
}
