package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/fakedns"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const (
	apexZone = "apex.test"
	apexIP4  = "203.0.113.10"
	apexIP6  = "2001:db8::10"
)

// apexFakeConfig is the fake's config with the zone merged in, as the
// reconciler passes it.
var apexFakeConfig = json.RawMessage(`{"server":"ns1.apex.test:53","key_name":"nurproxy.","secret":"s","zone_id":"` + apexZone + `"}`)

// setupApex extends setupScenario with a zone on a provider without CNAME
// flattening (fakedns, fresh per test) and an apex domain in it, served by
// the scenario agent, which reported an IPv4 and an IPv6 address.
func setupApex(t *testing.T, d *db.DB) (*fakedns.Provider, *models.Domain, *models.Agent) {
	t.Helper()
	fake := fakedns.New()
	provider.Register(fake)
	_, _, agent, srv, _ := setupScenario(t, d)
	if err := d.CreateProvider(&models.Provider{ID: "prov-fake", Type: fakedns.ID, Name: "Fake",
		Config: `{"server":"ns1.apex.test:53","key_name":"nurproxy.","secret":"s"}`}); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateZone(&models.Zone{ID: "zone-apex", ProviderID: "prov-fake", ExternalID: apexZone, Name: apexZone}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddAgentZone(agent.ID, "zone-apex"); err != nil {
		t.Fatal(err)
	}
	agent.PublicIP, agent.PublicIP6 = apexIP4, apexIP6
	if err := d.UpdateAgent(agent); err != nil {
		t.Fatal(err)
	}
	dom := &models.Domain{Subdomain: "@", ZoneID: "zone-apex", ServerID: srv.ID, Port: 8080,
		SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
	if err := d.CreateDomain(dom); err != nil {
		t.Fatal(err)
	}
	return fake, dom, agent
}

// apexContents returns the contents of the records of one type at the apex.
func apexContents(t *testing.T, fake *fakedns.Provider, typ string) []string {
	t.Helper()
	recs, err := fake.ListRecords(context.Background(), apexFakeConfig, apexZone, typ)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		out = append(out, r.Content)
	}
	slices.Sort(out)
	return out
}

func storedApex(t *testing.T, d *db.DB, domID int64) map[string]models.DomainApexRecord {
	t.Helper()
	recs, err := d.ListDomainApexRecords(domID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]models.DomainApexRecord{}
	for _, r := range recs {
		out[r.Type] = r
	}
	return out
}

func domainDNSError(t *testing.T, d *db.DB, domID int64) string {
	t.Helper()
	dom, err := d.GetDomain(domID)
	if err != nil {
		t.Fatal(err)
	}
	return dom.DNSError
}

func updateAgent(t *testing.T, d *db.DB, id string, change func(a *models.Agent)) {
	t.Helper()
	a, err := d.GetAgent(id)
	if err != nil {
		t.Fatal(err)
	}
	change(a)
	if err := d.UpdateAgent(a); err != nil {
		t.Fatal(err)
	}
}

// TestApexAddressRecords: an apex domain on a provider without CNAME
// flattening gets A and AAAA with its agent's addresses instead of being
// refused, stored as managed, and no CNAME.
func TestApexAddressRecords(t *testing.T) {
	d := testDB(t)
	fake, dom, _ := setupApex(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(context.Background(), dom.ID)

	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A at the apex = %v, want %s", got, apexIP4)
	}
	if got := apexContents(t, fake, "AAAA"); !slices.Equal(got, []string{apexIP6}) {
		t.Fatalf("AAAA at the apex = %v, want %s", got, apexIP6)
	}
	if got := apexContents(t, fake, "CNAME"); len(got) != 0 {
		t.Fatalf("CNAME at the apex: %v", got)
	}
	st := storedApex(t, d, dom.ID)
	if len(st) != 2 || !st["A"].Managed || !st["AAAA"].Managed {
		t.Fatalf("stored apex records = %+v, want A and AAAA managed", st)
	}
	if msg := domainDNSError(t, d, dom.ID); msg != "" {
		t.Fatalf("dns_error = %q", msg)
	}
	// A second pass changes nothing.
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A after a second pass = %v", got)
	}
	if auditCount(t, d, "dns_created") != 2 {
		t.Fatalf("dns_created audits = %d, want 2", auditCount(t, d, "dns_created"))
	}
}

// TestApexFollowsAddressChange: a new address of an agent in DDNS mode
// reaches the apex through ReconcileAgentDNSNow, the record is moved (not
// duplicated) and its new id is stored, so the next pass finds it again.
func TestApexFollowsAddressChange(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.DNSMode = models.DNSModeDDNS })
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(context.Background(), dom.ID)

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP = "203.0.113.11" })
	r.ReconcileAgentDNSNow(agent.ID)

	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{"203.0.113.11"}) {
		t.Fatalf("A at the apex = %v, want only the new address", got)
	}
	st := storedApex(t, d, dom.ID)
	recs, _ := fake.ListRecords(context.Background(), apexFakeConfig, apexZone, "A")
	if len(recs) != 1 || st["A"].RecordID != recs[0].ID || !st["A"].Managed {
		t.Fatalf("stored A = %+v, provider has %+v", st["A"], recs)
	}
	if auditCount(t, d, "dns_updated") != 1 {
		t.Fatalf("dns_updated audits = %d, want 1", auditCount(t, d, "dns_updated"))
	}
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	if msg := domainDNSError(t, d, dom.ID); msg != "" {
		t.Fatalf("dns_error after the move = %q", msg)
	}
	if auditCount(t, d, "dns_created") != 2 {
		t.Fatal("the next pass created a record again instead of finding the moved one")
	}
}

// TestApexTTLFollowsDDNS: an agent in DDNS mode gives its apex records the
// short TTL of its anchor.
func TestApexTTLFollowsDDNS(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.DNSMode = models.DNSModeDDNS })
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	recs, _ := fake.ListRecords(context.Background(), apexFakeConfig, apexZone, "A")
	if len(recs) != 1 || recs[0].TTL != fastDNSTTL {
		t.Fatalf("A records = %+v, want one with TTL %d", recs, fastDNSTTL)
	}
}

// TestApexFamilyDropped: a family the agent stops publishing loses its apex
// record; the other one stays.
func TestApexFamilyDropped(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(context.Background(), dom.ID)

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.AnchorFamilies = models.AnchorFamiliesV4 })
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	if got := apexContents(t, fake, "AAAA"); len(got) != 0 {
		t.Fatalf("AAAA still at the apex: %v", got)
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A at the apex = %v", got)
	}
	if st := storedApex(t, d, dom.ID); len(st) != 1 || st["A"].RecordID == "" {
		t.Fatalf("stored apex records = %+v, want only A", st)
	}
}

// TestApexAgentWithoutAddress: an agent without a known address leaves the
// domain with a clear error instead of a record.
func TestApexAgentWithoutAddress(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP, a.PublicIP6 = "", "" })
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	if msg := domainDNSError(t, d, dom.ID); !strings.Contains(msg, "no known public address") {
		t.Fatalf("dns_error = %q", msg)
	}
	if got := apexContents(t, fake, "A"); len(got) != 0 {
		t.Fatalf("A at the apex: %v", got)
	}
}

// TestApexForeignRecordNeedsTakeover: a foreign A record at the apex is
// never replaced by the reconciler; the takeover replaces only the A/AAAA
// records that differ and keeps everything else at the apex.
func TestApexForeignRecordNeedsTakeover(t *testing.T) {
	d := testDB(t)
	fake, dom, _ := setupApex(t, d)
	ctx := context.Background()
	if _, err := fake.CreateRecord(ctx, apexFakeConfig, provider.Record{Type: "A", Name: apexZone, Content: "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	if _, err := fake.CreateRecord(ctx, apexFakeConfig, provider.Record{Type: "TXT", Name: apexZone, Content: "v=spf1 -all"}); err != nil {
		t.Fatal(err)
	}
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{"198.51.100.7"}) {
		t.Fatalf("A at the apex = %v, the foreign record must stay", got)
	}
	if msg := domainDNSError(t, d, dom.ID); !strings.Contains(msg, "198.51.100.7") {
		t.Fatalf("dns_error = %q, want the conflict", msg)
	}

	plan, err := r.PreviewDomainDNSTakeover(ctx, dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Address || plan.Action != models.DNSTakeoverReplace || len(plan.Delete) != 1 || plan.Delete[0].Content != "198.51.100.7" {
		t.Fatalf("plan = %+v, want only the foreign A deleted", plan)
	}
	if _, err := r.TakeoverDomainDNS(ctx, dom.ID, []string{plan.Delete[0].ID}); err != nil {
		t.Fatal(err)
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A after takeover = %v", got)
	}
	if got := apexContents(t, fake, "TXT"); len(got) != 1 {
		t.Fatalf("TXT at the apex after takeover = %v, must stay", got)
	}
	st := storedApex(t, d, dom.ID)
	if !st["A"].Managed || !st["AAAA"].Managed {
		t.Fatalf("stored after takeover = %+v, want both managed", st)
	}
	if msg := domainDNSError(t, d, dom.ID); msg != "" {
		t.Fatalf("dns_error after takeover = %q", msg)
	}
}

// TestApexTeardown: deleting the domain deletes the records NurProxy created
// and leaves an adopted one at the provider.
func TestApexTeardown(t *testing.T) {
	d := testDB(t)
	fake, dom, _ := setupApex(t, d)
	ctx := context.Background()
	// The A record exists already with the agent's address: it is adopted.
	if _, err := fake.CreateRecord(ctx, apexFakeConfig, provider.Record{Type: "A", Name: apexZone, Content: apexIP4}); err != nil {
		t.Fatal(err)
	}
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if st := storedApex(t, d, dom.ID); st["A"].Managed || !st["AAAA"].Managed {
		t.Fatalf("stored = %+v, want A adopted and AAAA managed", st)
	}
	if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
		t.Fatal(err)
	}
	r.TeardownDomainNow(dom.ID)
	if _, err := d.GetDomain(dom.ID); err == nil {
		t.Fatal("domain row still there")
	}
	if got := apexContents(t, fake, "AAAA"); len(got) != 0 {
		t.Fatalf("managed AAAA left at the apex: %v", got)
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("adopted A = %v, must stay", got)
	}
}

// TestApexRenameReleasesRecords: a domain that leaves the apex queues its
// address records; once the new name has its CNAME the owned ones are
// deleted.
func TestApexRenameReleasesRecords(t *testing.T) {
	d := testDB(t)
	fake, dom, _ := setupApex(t, d)
	ctx := context.Background()
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(ctx, dom.ID)

	cur, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	cur.Subdomain = "www"
	if err := d.UpdateDomain(cur); err != nil {
		t.Fatal(err)
	}
	if st := storedApex(t, d, dom.ID); len(st) != 0 {
		t.Fatalf("apex records still on the renamed domain: %+v", st)
	}
	queued, err := d.ListDomainDNSCleanups()
	if err != nil || len(queued) != 2 {
		t.Fatalf("cleanup queue = %+v, %v; want both apex records", queued, err)
	}
	r.runDomainDNSPhases(ctx)
	recs, _ := fake.ListRecords(ctx, apexFakeConfig, "www."+apexZone, "CNAME")
	if len(recs) != 1 {
		t.Fatalf("CNAME at www = %+v", recs)
	}
	for _, typ := range []string{"A", "AAAA"} {
		if got := apexContents(t, fake, typ); len(got) != 0 {
			t.Fatalf("%s left at the apex after the rename: %v", typ, got)
		}
	}
	if left, _ := d.ListDomainDNSCleanups(); len(left) != 0 {
		t.Fatalf("cleanup queue after the pass = %+v", left)
	}
}

// TestApexFollowsFailover: when the domain fails over, the apex records get
// the backup agent's addresses.
func TestApexFollowsFailover(t *testing.T) {
	d := testDB(t)
	fake, dom, primary := setupApex(t, d)
	now := time.Now().UTC()
	backup := &models.Agent{
		ID: "agent-2", Name: "Agent Two", FQDN: "agent2.example.com",
		APIURL: "https://agent2.example.com:8443", TokenHash: "token-hash-2",
		DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted, LastSeen: &now,
		PublicIP: "203.0.113.20",
	}
	if err := d.CreateAgent(backup); err != nil {
		t.Fatal(err)
	}
	if err := d.AddAgentZone(backup.ID, "zone-apex"); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateServer(&models.Server{ID: "srv-2", AgentID: backup.ID, Name: "Backup", Address: "10.0.0.2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetDomainBackups(dom.ID, []string{"srv-2"}, now); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordStandbyApply(dom.ID, backup.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	r := newFailoverReconciler(d, &now)
	ctx := context.Background()
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A before failover = %v", got)
	}
	recs, _ := fake.ListRecords(ctx, apexFakeConfig, apexZone, "A")
	if len(recs) != 1 || recs[0].TTL != fastDNSTTL {
		t.Fatalf("A with failover backups = %+v, want TTL %d", recs, fastDNSTTL)
	}

	setLastSeen(t, d, primary.ID, now.Add(-10*time.Minute))
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{"203.0.113.20"}) {
		t.Fatalf("A after failover = %v, want the backup's address", got)
	}
	// The backup has no IPv6 address: the AAAA goes, so no visitor reaches
	// the agent that is down.
	if got := apexContents(t, fake, "AAAA"); len(got) != 0 {
		t.Fatalf("AAAA after failover = %v", got)
	}
}

// readbackFailDNS is the fake whose first record listing after an update
// fails, like a provider that rate-limits the read right after a write.
type readbackFailDNS struct {
	*fakedns.Provider
	mu    sync.Mutex
	on    bool
	armed bool
	// silentDelete: deleting a value that is not there succeeds, as with
	// RFC 2136.
	silentDelete bool
	// updateErr is returned by updates that were carried out all the same.
	updateErr error
	// refuseUpdates is how many of the next updates fail without a change.
	refuseUpdates int
}

func (p *readbackFailDNS) DeleteRecord(ctx context.Context, raw json.RawMessage, id string) error {
	err := p.Provider.DeleteRecord(ctx, raw, id)
	if p.silentDelete && errors.Is(err, provider.ErrRecordNotFound) {
		return nil
	}
	return err
}

func (p *readbackFailDNS) UpdateRecord(ctx context.Context, raw json.RawMessage, id string, rec provider.Record) error {
	if p.refuseUpdates > 0 {
		p.refuseUpdates--
		return errors.New("fakedns: too many requests")
	}
	if err := p.Provider.UpdateRecord(ctx, raw, id, rec); err != nil {
		return err
	}
	p.mu.Lock()
	p.armed = p.on
	p.mu.Unlock()
	return p.updateErr
}

func (p *readbackFailDNS) ListRecords(ctx context.Context, raw json.RawMessage, name, typ string) ([]provider.Record, error) {
	p.mu.Lock()
	armed := p.armed
	p.armed = false
	p.mu.Unlock()
	if armed {
		return nil, errors.New("fakedns: too many requests")
	}
	return p.Provider.ListRecords(ctx, raw, name, typ)
}

func (p *readbackFailDNS) failReadback(on bool) {
	p.mu.Lock()
	p.on = on
	p.mu.Unlock()
}

// setupApexReadbackFail is setupApex with readbackFailDNS in front of the
// fake, the agent in DDNS mode, the A record created and a later read-back
// after an update failing.
func setupApexReadbackFail(t *testing.T, d *db.DB) (*readbackFailDNS, *models.Domain, *models.Agent, *Reconciler) {
	t.Helper()
	fake, dom, agent := setupApex(t, d)
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.DNSMode = models.DNSModeDDNS })
	wrapped := &readbackFailDNS{Provider: fake}
	provider.Register(wrapped)
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	wrapped.failReadback(true)
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP = "203.0.113.11" })
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	wrapped.failReadback(false)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{"203.0.113.11"}) {
		t.Fatalf("A after the update = %v", got)
	}
	return wrapped, dom, agent, r
}

// TestApexUnreadUpdateFollowsNextMove: when the id of an updated record set
// cannot be read back and the agent's address moves again before a pass
// heals the stale id, the record is still the domain's: it is updated, not
// reported as a foreign record in the way.
func TestApexUnreadUpdateFollowsNextMove(t *testing.T) {
	d := testDB(t)
	fake, dom, agent, r := setupApexReadbackFail(t, d)
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP = "203.0.113.12" })
	r.reconcileDomainDNSByID(context.Background(), dom.ID)

	if msg := domainDNSError(t, d, dom.ID); msg != "" {
		t.Fatalf("dns_error = %q, want none", msg)
	}
	if got := apexContents(t, fake.Provider, "A"); !slices.Equal(got, []string{"203.0.113.12"}) {
		t.Fatalf("A at the apex = %v, want only the newest address", got)
	}
	recs, _ := fake.ListRecords(context.Background(), apexFakeConfig, apexZone, "A")
	if st := storedApex(t, d, dom.ID); len(recs) != 1 || st["A"].RecordID != recs[0].ID || !st["A"].Managed {
		t.Fatalf("stored A = %+v, provider has %+v", st["A"], recs)
	}
}

// TestApexUnreadUpdateTeardown: a domain deleted while its record's id is
// stale from an unread update still deletes the record it created, also when
// the provider does not report a missing value and after a restart.
func TestApexUnreadUpdateTeardown(t *testing.T) {
	for _, silent := range []bool{false, true} {
		for _, restart := range []bool{false, true} {
			d := testDB(t)
			fake, dom, _, r := setupApexReadbackFail(t, d)
			fake.silentDelete = silent
			if restart {
				r = New(d, newMockAgentClient(), time.Minute)
			}
			if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
				t.Fatal(err)
			}
			r.TeardownDomainNow(dom.ID)
			if _, err := d.GetDomain(dom.ID); err == nil {
				t.Fatal("domain row still there")
			}
			for _, typ := range []string{"A", "AAAA"} {
				if got := apexContents(t, fake.Provider, typ); len(got) != 0 {
					t.Fatalf("silent %v, restart %v: managed %s left at the apex: %v", silent, restart, typ, got)
				}
			}
		}
	}
}

// TestApexUnreadUpdateRelease: a family the agent no longer publishes loses
// its record although the stored id is stale.
func TestApexUnreadUpdateRelease(t *testing.T) {
	for _, silent := range []bool{false, true} {
		d := testDB(t)
		fake, dom, agent, r := setupApexReadbackFail(t, d)
		fake.silentDelete = silent
		updateAgent(t, d, agent.ID, func(a *models.Agent) { a.AnchorFamilies = models.AnchorFamiliesV6 })
		r.reconcileDomainDNSByID(context.Background(), dom.ID)
		if got := apexContents(t, fake.Provider, "A"); len(got) != 0 {
			t.Fatalf("silent %v: released A left at the apex: %v", silent, got)
		}
	}
}

// TestApexStoreAfterRenameKeepsAdopted: an id re-read after an update that
// meets a rename is queued for deletion only when NurProxy created the
// record; an adopted record stays the operator's.
func TestApexStoreAfterRenameKeepsAdopted(t *testing.T) {
	for _, managed := range []bool{false, true} {
		d := testDB(t)
		_, dom, _ := setupApex(t, d)
		r := New(d, newMockAgentClient(), time.Minute)
		stale := *dom
		cur, err := d.GetDomain(dom.ID)
		if err != nil {
			t.Fatal(err)
		}
		cur.Subdomain = "www"
		if err := d.UpdateDomain(cur); err != nil {
			t.Fatal(err)
		}
		if r.storeApexAddress(&stale, apexZone, apexAddress{"A", apexIP4}, "A|apex.test.|"+apexIP4, managed, false, "agent-1") {
			t.Fatal("store after the rename reported success")
		}
		queued, err := d.ListDomainDNSCleanups()
		if err != nil {
			t.Fatal(err)
		}
		if managed && (len(queued) != 1 || !queued[0].Owned) {
			t.Fatalf("managed: cleanup queue = %+v, want the record queued as owned", queued)
		}
		if !managed && len(queued) != 0 {
			t.Fatalf("adopted: cleanup queue = %+v, want nothing queued", queued)
		}
	}
}
