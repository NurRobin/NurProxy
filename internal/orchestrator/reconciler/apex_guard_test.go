package reconciler

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/fakedns"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// addApexAgent adds a second adopted static agent in the apex zone with a
// server, and returns the agent.
func addApexAgent(t *testing.T, d *db.DB, id, fqdn, ip string) *models.Agent {
	t.Helper()
	now := time.Now().UTC()
	a := &models.Agent{
		ID: id, Name: id, FQDN: fqdn, APIURL: "https://" + fqdn + ":8443", TokenHash: "token-hash-" + id,
		DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted, LastSeen: &now, PublicIP: ip,
	}
	if err := d.CreateAgent(a); err != nil {
		t.Fatal(err)
	}
	if err := d.AddAgentZone(id, "zone-apex"); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateServer(&models.Server{ID: "srv-" + id, AgentID: id, Name: "srv-" + id, Address: "10.0.0.9"}); err != nil {
		t.Fatal(err)
	}
	return a
}

// TestApexStaticAgentKeepsAddress: like the agent's own static anchor, the
// apex record of an agent outside DDNS mode keeps its address when the
// agent merely reports a new one. Moving the domain to another agent still
// takes the record along, and the record notes whose address it holds.
func TestApexStaticAgentKeepsAddress(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if st := storedApex(t, d, dom.ID); st["A"].AgentID != agent.ID {
		t.Fatalf("stored A = %+v, want the agent noted", st["A"])
	}

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP = "198.51.100.66" })
	r.ReconcileAgentDNSNow(agent.ID)
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A at the apex = %v, a static agent's new address must not move it", got)
	}
	if n := auditCount(t, d, "dns_updated"); n != 0 {
		t.Fatalf("dns_updated audits = %d, want 0", n)
	}
	if msg := domainDNSError(t, d, dom.ID); msg != "" {
		t.Fatalf("dns_error = %q", msg)
	}

	// A server on another agent: the record follows.
	other := addApexAgent(t, d, "agent-2", "agent2.example.com", "203.0.113.20")
	cur, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	cur.ServerID = "srv-agent-2"
	if err := d.UpdateDomain(cur); err != nil {
		t.Fatal(err)
	}
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{"203.0.113.20"}) {
		t.Fatalf("A after the server change = %v, want the other agent's address", got)
	}
	if st := storedApex(t, d, dom.ID); st["A"].AgentID != other.ID {
		t.Fatalf("stored A = %+v, want agent %s noted", st["A"], other.ID)
	}
}

// TestApexDDNSAddressGoneReleasesRecords: once a DDNS agent's addresses are
// reported gone and cleared, its apex records are released like its anchor:
// the created one is deleted, the adopted one left to the operator, and the
// domain names the reason instead of pointing at an address that may be
// someone else's.
func TestApexDDNSAddressGoneReleasesRecords(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	ctx := context.Background()
	if _, err := fake.CreateRecord(ctx, apexFakeConfig, provider.Record{Type: "A", Name: apexZone, Content: apexIP4}); err != nil {
		t.Fatal(err)
	}
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.DNSMode = models.DNSModeDDNS })
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if st := storedApex(t, d, dom.ID); len(st) != 2 || st["A"].Managed || !st["AAAA"].Managed {
		t.Fatalf("stored = %+v, want A adopted and AAAA managed", st)
	}

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP, a.PublicIP6 = "", "" })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "AAAA"); len(got) != 0 {
		t.Fatalf("created AAAA still at the apex: %v", got)
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("adopted A = %v, must stay at the provider", got)
	}
	if st := storedApex(t, d, dom.ID); len(st) != 0 {
		t.Fatalf("stored apex records = %+v, want none", st)
	}
	if msg := domainDNSError(t, d, dom.ID); !strings.Contains(msg, "no known public address") {
		t.Fatalf("dns_error = %q", msg)
	}
}

// TestApexStaticAddressGoneKeepsRecords: a static agent's records stay when
// its address is gone, as its static anchor does.
func TestApexStaticAddressGoneKeepsRecords(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	ctx := context.Background()
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(ctx, dom.ID)
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP, a.PublicIP6 = "", "" })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A = %v, want it kept", got)
	}
	if st := storedApex(t, d, dom.ID); len(st) != 2 {
		t.Fatalf("stored = %+v, want both kept", st)
	}
	if msg := domainDNSError(t, d, dom.ID); !strings.Contains(msg, "no known public address") {
		t.Fatalf("dns_error = %q", msg)
	}
}

// TestApexAgentNamedLikeZone: an agent whose FQDN is the zone apex keeps its
// anchor records there; the apex domain's records are neither created nor
// taken over next to them, and the domain names the reason.
func TestApexAgentNamedLikeZone(t *testing.T) {
	d := testDB(t)
	fake, dom, _ := setupApex(t, d)
	addApexAgent(t, d, "agent-apex", apexZone, "198.51.100.5")
	ctx := context.Background()
	if _, err := fake.CreateRecord(ctx, apexFakeConfig, provider.Record{Type: "A", Name: apexZone, Content: "198.51.100.5"}); err != nil {
		t.Fatal(err)
	}
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{"198.51.100.5"}) {
		t.Fatalf("A at the apex = %v, want only the agent's anchor", got)
	}
	if got := apexContents(t, fake, "AAAA"); len(got) != 0 {
		t.Fatalf("AAAA created next to an agent's anchor: %v", got)
	}
	if msg := domainDNSError(t, d, dom.ID); !strings.Contains(msg, "uses "+apexZone+" as its own name") {
		t.Fatalf("dns_error = %q", msg)
	}
	if _, err := r.PreviewDomainDNSTakeover(ctx, dom.ID); !errors.Is(err, ErrDNSTakeoverRefused) {
		t.Fatalf("takeover preview err = %v, want refused", err)
	}
	if _, err := r.TakeoverDomainDNS(ctx, dom.ID, nil); !errors.Is(err, ErrDNSTakeoverRefused) {
		t.Fatalf("takeover err = %v, want refused", err)
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{"198.51.100.5"}) {
		t.Fatalf("A after the refused takeover = %v", got)
	}
}

// apexWithAnchorOnA creates the apex records, then stores the A record as
// another agent's owned anchor, as if the two had been mixed up.
func apexWithAnchorOnA(t *testing.T, d *db.DB) (*Reconciler, *fakedns.Provider, *models.Domain, *models.Agent, string) {
	t.Helper()
	fake, dom, _ := setupApex(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	id := storedApex(t, d, dom.ID)["A"].RecordID
	other := addApexAgent(t, d, "agent-2", "agent2."+apexZone, apexIP4)
	if _, err := d.SetAgentAnchorRecord(other.ID, other.FQDN, "A", id, "zone-apex", true, ""); err != nil {
		t.Fatal(err)
	}
	return r, fake, dom, other, id
}

// TestApexTeardownLeavesAnchorRecord: deleting the domain does not delete a
// record an agent's anchor uses; it is only dropped from the domain.
func TestApexTeardownLeavesAnchorRecord(t *testing.T) {
	d := testDB(t)
	r, fake, dom, _, _ := apexWithAnchorOnA(t, d)
	if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
		t.Fatal(err)
	}
	r.TeardownDomainNow(dom.ID)
	if _, err := d.GetDomain(dom.ID); err == nil {
		t.Fatal("domain row still there")
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A = %v, the anchor's record must stay", got)
	}
	if got := apexContents(t, fake, "AAAA"); len(got) != 0 {
		t.Fatalf("managed AAAA left at the apex: %v", got)
	}
	if auditCount(t, d, "dns_left_in_use") != 1 {
		t.Fatal("no dns_left_in_use audit for the kept record")
	}
}

// TestApexRecordsLeftWhileAnchorUsesThem: the DNS pass changes nothing at the
// apex while an agent's anchor uses one of the domain's records.
func TestApexRecordsLeftWhileAnchorUsesThem(t *testing.T) {
	d := testDB(t)
	r, fake, dom, _, _ := apexWithAnchorOnA(t, d)
	updateAgent(t, d, "agent-1", func(a *models.Agent) { a.DNSMode = models.DNSModeDDNS; a.PublicIP = "203.0.113.99" })
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A = %v, an anchor's record must not be changed", got)
	}
	if msg := domainDNSError(t, d, dom.ID); !strings.Contains(msg, "anchor record of agent agent-2") {
		t.Fatalf("dns_error = %q", msg)
	}
}

// TestDomainCleanupLeavesAnchorRecord: records released when the domain left
// the apex are not deleted while an agent's anchor uses them.
func TestDomainCleanupLeavesAnchorRecord(t *testing.T) {
	d := testDB(t)
	r, fake, dom, _, _ := apexWithAnchorOnA(t, d)
	cur, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	cur.Subdomain = "www"
	if err := d.UpdateDomain(cur); err != nil {
		t.Fatal(err)
	}
	r.runDomainDNSPhases(context.Background())
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A = %v, the anchor's record must stay", got)
	}
	if got := apexContents(t, fake, "AAAA"); len(got) != 0 {
		t.Fatalf("released AAAA left at the apex: %v", got)
	}
	if left, _ := d.ListDomainDNSCleanups(); len(left) != 0 {
		t.Fatalf("cleanup queue = %+v, want it worked off", left)
	}
}

// TestAnchorCleanupLeavesApexRecord: an agent's released anchor that an
// apex domain holds as its address record is not deleted.
func TestAnchorCleanupLeavesApexRecord(t *testing.T) {
	d := testDB(t)
	r, fake, dom, other, id := apexWithAnchorOnA(t, d)
	if ok, err := d.ReleaseAgentAnchorRecord(other.ID, other.FQDN, "A", id, db.AnchorReleaseFamily); err != nil || !ok {
		t.Fatalf("release = %t, %v", ok, err)
	}
	if err := r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A = %v, the apex domain's record must stay", got)
	}
	if st := storedApex(t, d, dom.ID); st["A"].RecordID != id {
		t.Fatalf("stored A = %+v", st["A"])
	}
	if left, _ := d.ListAgentAnchorCleanups(); len(left) != 0 {
		t.Fatalf("anchor cleanup queue = %+v, want it worked off", left)
	}
	if auditCount(t, d, "a_record_left_in_use") != 1 {
		t.Fatal("no a_record_left_in_use audit")
	}
}

// TestApexDriftCorrectedForStaticAgent: on a provider with stable record ids,
// an apex record changed at the provider is set back to the address NurProxy
// stored, also for a static agent and also while that agent's newly reported
// address is held back. The hold is audited once per reported address.
func TestApexDriftCorrectedForStaticAgent(t *testing.T) {
	d := testDB(t)
	_, dom, agent := setupApex(t, d)
	mock := newMockDNSProvider()
	mock.id = "apex-stable-ids"
	provider.Register(mock)
	prov, err := d.GetProvider("prov-fake")
	if err != nil {
		t.Fatal(err)
	}
	prov.Type = mock.id
	if err := d.UpdateProvider(prov); err != nil {
		t.Fatal(err)
	}
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	r.reconcileDomainDNSByID(ctx, dom.ID)
	st := storedApex(t, d, dom.ID)
	if st["A"].Content != apexIP4 || st["A"].AgentID != agent.ID {
		t.Fatalf("stored A = %+v, want %s of %s", st["A"], apexIP4, agent.ID)
	}
	recordA := func() string {
		t.Helper()
		rec, err := mock.GetRecord(ctx, nil, st["A"].RecordID)
		if err != nil {
			t.Fatal(err)
		}
		return rec.Content
	}
	editAtProvider := func(content string) {
		mock.mu.Lock()
		rec := mock.records[st["A"].RecordID]
		rec.Content = content
		mock.records[st["A"].RecordID] = rec
		mock.mu.Unlock()
	}

	// Changed at the provider, the agent's address unchanged: set back.
	editAtProvider("198.51.100.99")
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := recordA(); got != apexIP4 {
		t.Fatalf("A after drift = %s, want it set back to %s", got, apexIP4)
	}
	if n := auditCount(t, d, "dns_updated"); n != 1 {
		t.Fatalf("dns_updated audits = %d, want 1", n)
	}

	// The static agent reports a new address: held, audited once.
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP = "198.51.100.66" })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := recordA(); got != apexIP4 {
		t.Fatalf("A = %s, a static agent's new address must not move it", got)
	}
	if n := auditCount(t, d, "dns_address_held"); n != 1 {
		t.Fatalf("dns_address_held audits = %d, want 1", n)
	}

	// Changed at the provider while held: set back to the stored address,
	// not to the agent's new one.
	editAtProvider("198.51.100.99")
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := recordA(); got != apexIP4 {
		t.Fatalf("A after drift while held = %s, want %s", got, apexIP4)
	}
	if n := auditCount(t, d, "dns_updated"); n != 2 {
		t.Fatalf("dns_updated audits = %d, want 2", n)
	}
	if msg := domainDNSError(t, d, dom.ID); msg != "" {
		t.Fatalf("dns_error = %q", msg)
	}

	// In DDNS mode the record follows the new address.
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.DNSMode = models.DNSModeDDNS })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := recordA(); got != "198.51.100.66" {
		t.Fatalf("A in DDNS mode = %s, want the new address", got)
	}
	if st := storedApex(t, d, dom.ID); st["A"].Content != "198.51.100.66" {
		t.Fatalf("stored A = %+v, want the new address stored", st["A"])
	}
}

// TestApexIgnoresPendingAgentName: a pending agent named like the zone has no
// anchor records and anyone can register one, so the apex domain's records
// are created as usual.
func TestApexIgnoresPendingAgentName(t *testing.T) {
	d := testDB(t)
	fake, dom, _ := setupApex(t, d)
	if err := d.CreateAgent(&models.Agent{ID: "agent-p", Name: "agent-p", FQDN: apexZone, TokenHash: "token-hash-p", Status: models.AgentStatusPending}); err != nil {
		t.Fatal(err)
	}
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A at the apex = %v, a pending agent's name must not block it", got)
	}
	if msg := domainDNSError(t, d, dom.ID); msg != "" {
		t.Fatalf("dns_error = %q", msg)
	}
	if _, err := r.PreviewDomainDNSTakeover(ctx, dom.ID); errors.Is(err, ErrDNSTakeoverRefused) {
		t.Fatalf("takeover preview refused for a pending agent's name: %v", err)
	}
}

// TestDomainCleanupIgnoresPendingAgentName: records released when the domain
// left the apex are deleted although a pending agent registered with that
// name; only an adopted agent, offline included, keeps them standing.
func TestDomainCleanupIgnoresPendingAgentName(t *testing.T) {
	for _, tc := range []struct {
		status models.AgentStatus
		kept   bool
	}{
		{models.AgentStatusPending, false},
		{models.AgentStatusOffline, true},
	} {
		t.Run(string(tc.status), func(t *testing.T) {
			d := testDB(t)
			fake, dom, _ := setupApex(t, d)
			r := New(d, newMockAgentClient(), time.Minute)
			r.reconcileDomainDNSByID(context.Background(), dom.ID)
			if err := d.CreateAgent(&models.Agent{ID: "agent-n", Name: "agent-n", FQDN: apexZone, TokenHash: "token-hash-n", Status: tc.status}); err != nil {
				t.Fatal(err)
			}
			cur, err := d.GetDomain(dom.ID)
			if err != nil {
				t.Fatal(err)
			}
			cur.Subdomain = "www"
			if err := d.UpdateDomain(cur); err != nil {
				t.Fatal(err)
			}
			r.runDomainDNSPhases(context.Background())
			want := map[bool]int{true: 1, false: 0}[tc.kept]
			if got := apexContents(t, fake, "A"); len(got) != want {
				t.Fatalf("A at the old apex = %v, want %d record(s)", got, want)
			}
			if got := apexContents(t, fake, "AAAA"); len(got) != want {
				t.Fatalf("AAAA at the old apex = %v, want %d record(s)", got, want)
			}
			if left, _ := d.ListDomainDNSCleanups(); len(left) != 0 {
				t.Fatalf("cleanup queue = %+v, want it worked off", left)
			}
		})
	}
}

// TestApexStaticFamilyGoneKeepsRecord: a dual-stack static agent that stops
// reporting one family keeps that family's apex record and stored address,
// so reporting a new address for it afterwards does not move the record,
// as with a static agent that reports a new address straight away. A DDNS
// agent's record of the family is released instead.
func TestApexStaticFamilyGoneKeepsRecord(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	r.reconcileDomainDNSByID(ctx, dom.ID)
	before := storedApex(t, d, dom.ID)["AAAA"]

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP6 = "" })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "AAAA"); !slices.Equal(got, []string{apexIP6}) {
		t.Fatalf("AAAA = %v, a static agent's record must stay when its address is missing", got)
	}
	if st := storedApex(t, d, dom.ID)["AAAA"]; st != before {
		t.Fatalf("stored AAAA = %+v, want it unchanged (%+v)", st, before)
	}

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP6 = "2001:db8::66" })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "AAAA"); !slices.Equal(got, []string{apexIP6}) {
		t.Fatalf("AAAA = %v, leaving the address out and reporting a new one must not move it", got)
	}
	if st := storedApex(t, d, dom.ID)["AAAA"]; st.Content != apexIP6 || st.RecordID != before.RecordID {
		t.Fatalf("stored AAAA = %+v, want it unchanged (%+v)", st, before)
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A = %v", got)
	}

	// In DDNS mode a family reported gone loses its record.
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.DNSMode = models.DNSModeDDNS; a.PublicIP6 = "" })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "AAAA"); len(got) != 0 {
		t.Fatalf("AAAA = %v, a DDNS agent's record of a gone family must be released", got)
	}
	if st := storedApex(t, d, dom.ID); len(st) != 1 || st["A"].RecordID == "" {
		t.Fatalf("stored = %+v, want only A", st)
	}
}

// TestApexStaticHeldRecordRecreatedWithHeldAddress: a static agent's record
// held at its stored address that disappears from the apex comes back with
// that address, not with the new one the agent reports.
func TestApexStaticHeldRecordRecreatedWithHeldAddress(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	r.reconcileDomainDNSByID(ctx, dom.ID)

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP6 = "2001:db8::66" })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "AAAA"); !slices.Equal(got, []string{apexIP6}) {
		t.Fatalf("AAAA = %v, want it held", got)
	}
	if err := fake.DeleteRecord(ctx, apexFakeConfig, storedApex(t, d, dom.ID)["AAAA"].RecordID); err != nil {
		t.Fatal(err)
	}
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "AAAA"); !slices.Equal(got, []string{apexIP6}) {
		t.Fatalf("AAAA = %v, the record must come back with the held address", got)
	}
	if st := storedApex(t, d, dom.ID)["AAAA"]; st.Content != apexIP6 || st.AgentID != agent.ID || !st.Managed {
		t.Fatalf("stored AAAA = %+v, want the held address", st)
	}
	if msg := domainDNSError(t, d, dom.ID); msg != "" {
		t.Fatalf("dns_error = %q", msg)
	}
}

// TestApexTakeoverKeepsHeldFamily: a takeover leaves the domain's own record
// of a family a static agent merely stopped reporting, with its row, so a
// new address reported later still does not move it.
func TestApexTakeoverKeepsHeldFamily(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	r.reconcileDomainDNSByID(ctx, dom.ID)
	before := storedApex(t, d, dom.ID)["AAAA"]

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP6 = "" })
	if _, err := fake.CreateRecord(ctx, apexFakeConfig, provider.Record{Type: "A", Name: apexZone, Content: "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if msg := domainDNSError(t, d, dom.ID); !strings.Contains(msg, "198.51.100.7") {
		t.Fatalf("dns_error = %q, want the conflict", msg)
	}

	plan, err := r.PreviewDomainDNSTakeover(ctx, dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Delete) != 1 || plan.Delete[0].Content != "198.51.100.7" {
		t.Fatalf("plan deletes %+v, want only the foreign A", plan.Delete)
	}
	if _, err := r.TakeoverDomainDNS(ctx, dom.ID, []string{plan.Delete[0].ID}); err != nil {
		t.Fatal(err)
	}
	if got := apexContents(t, fake, "AAAA"); !slices.Equal(got, []string{apexIP6}) {
		t.Fatalf("AAAA after the takeover = %v, want it kept", got)
	}
	if st := storedApex(t, d, dom.ID)["AAAA"]; st != before {
		t.Fatalf("stored AAAA = %+v, want it unchanged (%+v)", st, before)
	}

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP6 = "2001:db8::66" })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "AAAA"); !slices.Equal(got, []string{apexIP6}) {
		t.Fatalf("AAAA = %v, a new address must not move it", got)
	}
}

// TestApexTakeoverHoldsReportedAddress: a takeover that resolves a conflict in
// one family does not move the other one to an address a static agent merely
// reports.
func TestApexTakeoverHoldsReportedAddress(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	r.reconcileDomainDNSByID(ctx, dom.ID)

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP6 = "2001:db8::66" })
	if _, err := fake.CreateRecord(ctx, apexFakeConfig, provider.Record{Type: "A", Name: apexZone, Content: "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	r.reconcileDomainDNSByID(ctx, dom.ID)

	plan, err := r.PreviewDomainDNSTakeover(ctx, dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Delete) != 1 || plan.Delete[0].Content != "198.51.100.7" {
		t.Fatalf("plan deletes %+v, want only the foreign A", plan.Delete)
	}
	if _, err := r.TakeoverDomainDNS(ctx, dom.ID, []string{plan.Delete[0].ID}); err != nil {
		t.Fatal(err)
	}
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "AAAA"); !slices.Equal(got, []string{apexIP6}) {
		t.Fatalf("AAAA after the takeover = %v, want the held %s", got, apexIP6)
	}
	if st := storedApex(t, d, dom.ID)["AAAA"]; st.Content != apexIP6 || st.AgentID != agent.ID {
		t.Fatalf("stored AAAA = %+v, want the held address", st)
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A after the takeover = %v, want %s", got, apexIP4)
	}
}

// TestApexStaticNoAddressReleasesDeselectedFamily: a static agent without
// any wanted address keeps a record that only lacks its address, but loses
// the one of a family the operator took out of its anchor.
func TestApexStaticNoAddressReleasesDeselectedFamily(t *testing.T) {
	d := testDB(t)
	fake, dom, agent := setupApex(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	r.reconcileDomainDNSByID(ctx, dom.ID)

	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP = ""; a.AnchorFamilies = models.AnchorFamiliesV4 })
	r.reconcileDomainDNSByID(ctx, dom.ID)
	if got := apexContents(t, fake, "AAAA"); len(got) != 0 {
		t.Fatalf("AAAA = %v, a deselected family must be released", got)
	}
	if got := apexContents(t, fake, "A"); !slices.Equal(got, []string{apexIP4}) {
		t.Fatalf("A = %v, want it kept while its address is missing", got)
	}
	if st := storedApex(t, d, dom.ID); len(st) != 1 || st["A"].Content != apexIP4 {
		t.Fatalf("stored = %+v, want only A", st)
	}
	if msg := domainDNSError(t, d, dom.ID); !strings.Contains(msg, "no known public address") {
		t.Fatalf("dns_error = %q", msg)
	}
}
