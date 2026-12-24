package reconciler

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const (
	setAnchor = "edge." + apexZone
	setApp    = "app." + apexZone
)

// recordSetFixture is an agent in DDNS mode and a domain app in a zone whose
// provider (fakedns) keeps record sets, so a record's id contains its content.
type recordSetFixture struct {
	d     *db.DB
	dns   *readbackFailDNS
	r     *Reconciler
	agent string
	dom   int64
}

func newRecordSetFixture(t *testing.T) *recordSetFixture {
	t.Helper()
	d := testDB(t)
	fake, apex, agent := setupApex(t, d)
	dns := &readbackFailDNS{Provider: fake}
	provider.Register(dns)
	updateAgent(t, d, agent.ID, func(a *models.Agent) {
		a.FQDN, a.DNSMode = setAnchor, models.DNSModeDDNS
	})
	dom := &models.Domain{Subdomain: "app", ZoneID: apex.ZoneID, ServerID: apex.ServerID, Port: 8080,
		SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
	if err := d.CreateDomain(dom); err != nil {
		t.Fatal(err)
	}
	f := &recordSetFixture{d: d, dns: dns, agent: agent.ID, dom: dom.ID}
	f.restart()
	return f
}

// restart drops everything the reconciler keeps in memory.
func (f *recordSetFixture) restart() {
	f.r = New(f.d, newMockAgentClient(), time.Minute)
	f.r.anchorRenameGrace = 0
}

func (f *recordSetFixture) anchorPass() { f.r.reconcileAgentDNSByID(context.Background(), f.agent) }
func (f *recordSetFixture) domainPass() {
	f.r.reconcileDomainDNSByID(context.Background(), f.dom)
}

func (f *recordSetFixture) setAddress(t *testing.T, ip4, ip6 string) {
	t.Helper()
	updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.PublicIP, a.PublicIP6 = ip4, ip6 })
}

func (f *recordSetFixture) getAgent(t *testing.T) *models.Agent {
	t.Helper()
	a, err := f.d.GetAgent(f.agent)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (f *recordSetFixture) getDomain(t *testing.T) *models.Domain {
	t.Helper()
	dom, err := f.d.GetDomain(f.dom)
	if err != nil {
		t.Fatal(err)
	}
	return dom
}

func (f *recordSetFixture) records(t *testing.T, name, typ string) []provider.Record {
	t.Helper()
	recs, err := f.dns.Provider.ListRecords(context.Background(), apexFakeConfig, name, typ)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func (f *recordSetFixture) create(t *testing.T, typ, name, content string) {
	t.Helper()
	if _, err := f.dns.CreateRecord(context.Background(), apexFakeConfig, provider.Record{Type: typ, Name: name, Content: content}); err != nil {
		t.Fatal(err)
	}
}

// wantRecord checks that the only typ record at name holds content and that
// id is its id.
func (f *recordSetFixture) wantRecord(t *testing.T, name, typ, content, id string) {
	t.Helper()
	recs := f.records(t, name, typ)
	if len(recs) != 1 || recs[0].Content != content {
		t.Fatalf("%s records at %s = %+v, want only %s", typ, name, recs, content)
	}
	if id != recs[0].ID {
		t.Fatalf("stored %s id = %q, provider has %q", typ, id, recs[0].ID)
	}
}

// staleAnchor leaves the A anchor the way a crash or a failed read right after an
// update does: moved
// to ip at the provider, with ip but the old id stored.
func (f *recordSetFixture) staleAnchor(t *testing.T, ip string) {
	t.Helper()
	f.dns.failReadback(true)
	f.setAddress(t, ip, "")
	f.anchorPass()
	f.dns.failReadback(false)
	f.restart()
	if recs := f.records(t, setAnchor, "A"); len(recs) != 1 || recs[0].Content != ip || recs[0].ID == f.getAgent(t).DNSRecordID {
		t.Fatalf("setup: want a stale id for %s, records %+v, stored %q", ip, recs, f.getAgent(t).DNSRecordID)
	}
}

// staleCNAME is staleAnchor for the domain's CNAME, retargeted to edge2.
func (f *recordSetFixture) staleCNAME(t *testing.T) {
	t.Helper()
	f.domainPass()
	f.dns.failReadback(true)
	updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
	f.domainPass()
	f.dns.failReadback(false)
	f.restart()
	if recs := f.records(t, setApp, "CNAME"); len(recs) != 1 || recs[0].Content != "edge2."+apexZone || recs[0].ID == f.getDomain(t).DNSRecordID {
		t.Fatalf("setup: want a stale CNAME id, records %+v, stored %q", recs, f.getDomain(t).DNSRecordID)
	}
}

// TestRecordSetAnchorFollowsEveryChange: the anchor keeps following the
// agent's address after the first change, in both families, and its stored id
// is the current one after each pass. An adopted anchor stays adopted.
func TestRecordSetAnchorFollowsEveryChange(t *testing.T) {
	for _, owned := range []bool{true, false} {
		f := newRecordSetFixture(t)
		if !owned {
			f.create(t, "A", setAnchor, apexIP4)
			f.create(t, "AAAA", setAnchor, apexIP6)
		}
		f.anchorPass()
		for _, ip := range [][2]string{{"203.0.113.11", "2001:db8::11"}, {"203.0.113.12", "2001:db8::12"}} {
			f.setAddress(t, ip[0], ip[1])
			f.anchorPass()
			a := f.getAgent(t)
			f.wantRecord(t, setAnchor, "A", ip[0], a.DNSRecordID)
			f.wantRecord(t, setAnchor, "AAAA", ip[1], a.DNSRecordID6)
			if a.DNSRecordOwned != owned || a.DNSRecordOwned6 != owned {
				t.Fatalf("owned = (%v, %v), want %v", a.DNSRecordOwned, a.DNSRecordOwned6, owned)
			}
		}
	}
}

// TestRecordSetAnchorHealsStaleID: an anchor whose stored id is stale from an
// earlier update is found by the address written then, although the agent's
// address moved on and the orchestrator restarted.
func TestRecordSetAnchorHealsStaleID(t *testing.T) {
	for _, owned := range []bool{true, false} {
		f := newRecordSetFixture(t)
		if !owned {
			f.create(t, "A", setAnchor, apexIP4)
		}
		f.setAddress(t, apexIP4, "")
		f.anchorPass()
		f.staleAnchor(t, "203.0.113.11")

		f.setAddress(t, "203.0.113.12", "")
		f.anchorPass()
		a := f.getAgent(t)
		f.wantRecord(t, setAnchor, "A", "203.0.113.12", a.DNSRecordID)
		if a.DNSRecordOwned != owned {
			t.Fatalf("owned = %v, want %v", a.DNSRecordOwned, owned)
		}
		if a.DNSError != "" {
			t.Fatalf("dns_error = %q", a.DNSError)
		}
	}
}

// TestRecordSetAnchorLeavesForeignRecord: a stale id never makes a record
// NurProxy did not write the agent's own.
func TestRecordSetAnchorLeavesForeignRecord(t *testing.T) {
	const foreign = "198.51.100.7"
	for _, tc := range []struct {
		name, address string
		conflict      bool
	}{
		{"other address is a conflict", "203.0.113.12", true},
		{"wanted address is adopted, not owned", foreign, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRecordSetFixture(t)
			f.setAddress(t, apexIP4, "")
			f.anchorPass()
			f.staleAnchor(t, "203.0.113.11")
			if err := f.dns.DeleteRecord(context.Background(), apexFakeConfig, f.records(t, setAnchor, "A")[0].ID); err != nil {
				t.Fatal(err)
			}
			f.create(t, "A", setAnchor, foreign)

			f.setAddress(t, tc.address, "")
			f.anchorPass()
			if recs := f.records(t, setAnchor, "A"); len(recs) != 1 || recs[0].Content != foreign {
				t.Fatalf("A records = %+v, want the operator's %s untouched", recs, foreign)
			}
			a := f.getAgent(t)
			if got := strings.Contains(a.DNSError, "already exists"); got != tc.conflict {
				t.Fatalf("dns_error = %q, want a conflict: %v", a.DNSError, tc.conflict)
			}
			if !tc.conflict && a.DNSRecordOwned {
				t.Fatal("the operator's record is stored as created by NurProxy")
			}
		})
	}
}

// TestAnchorGoneAtProvider: with ids that do not depend on the content, an
// unknown id means the record is gone. It is created again, or a record
// someone else put there is adopted without becoming NurProxy's; a transient
// error or a record stored for another zone changes nothing.
func TestAnchorGoneAtProvider(t *testing.T) {
	const ip = "203.0.113.10"
	tests := []struct {
		name      string
		foreign   bool
		getErr    error
		otherZone bool
		wantOwned bool
		wantGone  bool
	}{
		{name: "created again", wantOwned: true},
		{name: "foreign record adopted", foreign: true},
		{name: "transient error", getErr: errors.New("rate limited"), wantOwned: true, wantGone: true},
		{name: "stored for another zone", otherZone: true, wantOwned: true, wantGone: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			mp := registerMockProvider(t)
			agent := setupAnchorAgent(t, d, models.DNSModeDDNS, ip)
			r := New(d, newMockAgentClient(), time.Minute)
			r.reconcileAgentDNSByID(context.Background(), agent.ID)
			before, err := d.GetAgent(agent.ID)
			if err != nil {
				t.Fatal(err)
			}
			mp.mu.Lock()
			delete(mp.records, before.DNSRecordID)
			mp.getErr = tc.getErr
			if mp.getErr == nil {
				mp.getErr = provider.ErrRecordNotFound
			}
			mp.mu.Unlock()
			if tc.foreign {
				mp.seedRecord(provider.Record{Type: "A", Name: before.FQDN, Content: ip})
			}
			if tc.otherZone {
				if _, err := d.SetAgentAnchorRecord(agent.ID, before.FQDN, "A", before.DNSRecordID, "other-zone", true, ""); err != nil {
					t.Fatal(err)
				}
			}

			r.reconcileAgentDNSByID(context.Background(), agent.ID)
			after, err := d.GetAgent(agent.ID)
			if err != nil {
				t.Fatal(err)
			}
			if after.DNSRecordOwned != tc.wantOwned {
				t.Fatalf("owned = %v, want %v", after.DNSRecordOwned, tc.wantOwned)
			}
			rec, ok := mp.getRecord(after.DNSRecordID)
			if ok == tc.wantGone || (ok && rec.Content != ip) {
				t.Fatalf("stored record %q = %+v (exists %v), want gone %v", after.DNSRecordID, rec, ok, tc.wantGone)
			}
		})
	}
}

// TestRecordSetCNAMEStaysManaged: a domain's CNAME keeps its ownership
// through target changes, with or without a stale id in between.
func TestRecordSetCNAMEStaysManaged(t *testing.T) {
	for _, managed := range []bool{true, false} {
		for _, stale := range []bool{false, true} {
			f := newRecordSetFixture(t)
			if !managed {
				f.create(t, "CNAME", setApp, setAnchor)
			}
			f.domainPass()
			if stale {
				f.staleCNAME(t)
			}
			for _, target := range []string{"edge3." + apexZone, "edge4." + apexZone} {
				updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = target })
				f.domainPass()
				f.domainPass() // the pass that used to adopt it as unmanaged
				dom := f.getDomain(t)
				f.wantRecord(t, setApp, "CNAME", target, dom.DNSRecordID)
				if dom.DNSManaged != managed || dom.DNSError != "" {
					t.Fatalf("stale %v: managed = %v, want %v (dns_error %q)", stale, dom.DNSManaged, managed, dom.DNSError)
				}
			}
		}
	}
}

// rename gives the domain another subdomain.
func (f *recordSetFixture) rename(t *testing.T, subdomain string) {
	t.Helper()
	dom := f.getDomain(t)
	dom.Subdomain = subdomain
	if err := f.d.UpdateDomain(dom); err != nil {
		t.Fatal(err)
	}
}

// TestRecordSetStaleCNAMEIsDeleted: a domain deleted or renamed while the id
// of its CNAME is stale still takes the CNAME NurProxy created along, whether
// or not the provider reports deleting a missing value.
func TestRecordSetStaleCNAMEIsDeleted(t *testing.T) {
	for _, silent := range []bool{false, true} {
		t.Run(fmt.Sprintf("delete silent=%v", silent), func(t *testing.T) {
			f := newRecordSetFixture(t)
			f.dns.silentDelete = silent
			f.staleCNAME(t)
			if err := f.d.UpdateDomainStatus(f.dom, models.DomainStatusDeleting, ""); err != nil {
				t.Fatal(err)
			}
			f.r.TeardownDomainNow(f.dom)
			if recs := f.records(t, setApp, ""); len(recs) != 0 {
				t.Fatalf("left behind: %+v", recs)
			}
		})
		t.Run(fmt.Sprintf("rename silent=%v", silent), func(t *testing.T) {
			f := newRecordSetFixture(t)
			f.dns.silentDelete = silent
			f.staleCNAME(t)
			f.rename(t, "web")
			f.r.runDomainDNSPhases(context.Background())
			if recs := f.records(t, setApp, ""); len(recs) != 0 {
				t.Fatalf("left behind at the old name: %+v", recs)
			}
			f.wantRecord(t, "web."+apexZone, "CNAME", "edge2."+apexZone, f.getDomain(t).DNSRecordID)
		})
	}
}

// TestRecordSetRenameBackStaysOwned: a record queued under a stale id by a
// rename is taken back as NurProxy's own when the old name returns.
func TestRecordSetRenameBackStaysOwned(t *testing.T) {
	t.Run("agent", func(t *testing.T) {
		f := newRecordSetFixture(t)
		f.r.anchorRenameGrace = time.Hour
		f.setAddress(t, apexIP4, "")
		f.anchorPass()
		f.staleAnchor(t, "203.0.113.11")
		for _, name := range []string{"edge2." + apexZone, setAnchor} {
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = name })
			f.anchorPass()
		}
		a := f.getAgent(t)
		f.wantRecord(t, setAnchor, "A", "203.0.113.11", a.DNSRecordID)
		if !a.DNSRecordOwned {
			t.Fatal("the agent's own record is stored as adopted")
		}
		rows, err := f.d.ListAgentAnchorCleanups()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range rows {
			if c.FQDN == setAnchor {
				t.Fatalf("still queued: %+v", c)
			}
		}
	})
	for _, target := range []string{"edge2." + apexZone, "edge3." + apexZone} {
		t.Run("domain "+target, func(t *testing.T) {
			f := newRecordSetFixture(t)
			f.staleCNAME(t)
			f.rename(t, "web")
			f.domainPass()
			f.rename(t, "app")
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = target })
			f.domainPass()
			f.domainPass() // retargets the record taken back
			dom := f.getDomain(t)
			f.wantRecord(t, setApp, "CNAME", target, dom.DNSRecordID)
			if !dom.DNSManaged || dom.DNSError != "" {
				t.Fatalf("managed = %v, dns_error = %q", dom.DNSManaged, dom.DNSError)
			}
		})
	}
}

// TestRecordSetCleanupKeepsAdopted: a cleanup row with a stale id never deletes
// a record the operator put at the name afterwards, although NurProxy adopted
// it, and even after it updated it.
func TestRecordSetCleanupKeepsAdopted(t *testing.T) {
	const operators = "203.0.113.50"
	for _, tc := range []struct{ name, updated string }{{"adopted", ""}, {"adopted and updated", "203.0.113.51"}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRecordSetFixture(t)
			f.r.anchorRenameGrace = time.Hour
			f.setAddress(t, apexIP4, "")
			f.anchorPass()
			f.staleAnchor(t, "203.0.113.11")
			f.r.anchorRenameGrace = time.Hour
			// The agent leaves the name, the operator replaces its record, and
			// the agent comes back and adopts that one.
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
			if err := f.dns.DeleteRecord(context.Background(), apexFakeConfig, f.records(t, setAnchor, "A")[0].ID); err != nil {
				t.Fatal(err)
			}
			f.create(t, "A", setAnchor, operators)
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN, a.PublicIP = setAnchor, operators })
			f.anchorPass()
			want := operators
			if tc.updated != "" {
				want = tc.updated
				f.setAddress(t, want, "")
				f.anchorPass()
			}
			if a := f.getAgent(t); a.DNSRecordOwned {
				t.Fatal("the operator's record is stored as created by NurProxy")
			}
			// It leaves again; the adopted record is dropped from the queue
			// before the row with the stale id is worked on.
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
			f.anchorPass()
			for range 2 {
				if err := f.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
					t.Fatal(err)
				}
				f.r.anchorRenameGrace = 0
			}
			if recs := f.records(t, setAnchor, "A"); len(recs) != 1 || recs[0].Content != want {
				t.Fatalf("A records = %+v, want the operator's %s", recs, want)
			}
			if rows, err := f.d.ListAgentAnchorCleanups(); err != nil || len(rows) != 0 {
				t.Fatalf("cleanup queue = %+v (%v)", rows, err)
			}
		})
	}
}

// TestMovedAnchorKeepsQueuedAdopted: a record another queue row knows as
// adopted is not deleted for a row with a stale id.
func TestMovedAnchorKeepsQueuedAdopted(t *testing.T) {
	for _, owned := range []bool{true, false} {
		f := newRecordSetFixture(t)
		f.setAddress(t, apexIP4, "")
		f.anchorPass()
		f.staleAnchor(t, "203.0.113.11")
		updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
		rec := f.records(t, setAnchor, "A")[0]
		if err := f.d.QueueDomainDNSRecord(db.DomainDNSCleanup{DomainID: f.dom, FQDN: setAnchor, RecordID: rec.ID,
			Owned: owned, Content: rec.Content, ZoneID: "zone-apex"}); err != nil {
			t.Fatal(err)
		}
		f.cleanupAnchors(t)
		if got := len(f.records(t, setAnchor, "A")); (got == 0) != owned {
			t.Fatalf("queued owned %v: %d records left", owned, got)
		}
	}
}

// TestAnchorAdoptionAuditedOnlyWhenStored: an adoption the agent row did not
// take (it was renamed meanwhile) is not in the audit log.
func TestAnchorAdoptionAuditedOnlyWhenStored(t *testing.T) {
	for _, stored := range []bool{false, true} {
		f := newRecordSetFixture(t)
		f.create(t, "A", setAnchor, apexIP4)
		a := f.getAgent(t)
		if !stored {
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
		}
		f.r.resolveAgentAddressRecord(context.Background(), a, f.dns, apexFakeConfig,
			provider.Record{Type: "A", Name: setAnchor, Content: apexIP4}, "zone-apex")
		if n := auditCount(t, f.d, "a_record_adopted"); (n == 1) != stored {
			t.Fatalf("stored %v: %d adoptions in the audit log", stored, n)
		}
	}
}

// cleanupAnchors runs the anchor cleanup, which must empty its queue.
func (f *recordSetFixture) cleanupAnchors(t *testing.T) {
	t.Helper()
	f.r.anchorRenameGrace = 0
	f.anchorPass()
	if err := f.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rows, err := f.d.ListAgentAnchorCleanups(); err != nil || len(rows) != 0 {
		t.Fatalf("anchor cleanup queue = %+v (%v)", rows, err)
	}
}

// TestCleanupKeepsAdoptedWithSameContent: an operator's record NurProxy adopted
// and moved to the very address an old cleanup row claims stays, although its
// own row left the queue before the old one is worked on.
func TestCleanupKeepsAdoptedWithSameContent(t *testing.T) {
	const operators, last = "203.0.113.50", "203.0.113.11"
	for _, stale := range []bool{false, true} {
		t.Run(fmt.Sprintf("read back fails=%v", stale), func(t *testing.T) {
			f := newRecordSetFixture(t)
			f.setAddress(t, apexIP4, "")
			f.anchorPass()
			f.staleAnchor(t, last)
			f.r.anchorRenameGrace = time.Hour
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
			if err := f.dns.DeleteRecord(context.Background(), apexFakeConfig, f.records(t, setAnchor, "A")[0].ID); err != nil {
				t.Fatal(err)
			}
			f.create(t, "A", setAnchor, operators)
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN, a.PublicIP = setAnchor, operators })
			f.anchorPass()
			f.dns.failReadback(stale)
			f.setAddress(t, last, "")
			f.anchorPass()
			f.dns.failReadback(false)
			if a := f.getAgent(t); a.DNSRecordOwned || a.DNSRecordID == "" {
				t.Fatalf("operator's record stored as (%q, owned %v)", a.DNSRecordID, a.DNSRecordOwned)
			}
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
			f.anchorPass()
			if err := f.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.cleanupAnchors(t)
			if recs := f.records(t, setAnchor, "A"); len(recs) != 1 || recs[0].Content != last {
				t.Fatalf("A records = %+v, want the operator's %s", recs, last)
			}
		})
	}
}

// TestStaleIDSkipsForeignRecordWithOldContent: a record someone puts at the
// name with the address of the stale id is neither updated nor deleted; the
// agent's own record, known by its content, is.
func TestStaleIDSkipsForeignRecordWithOldContent(t *testing.T) {
	f := newRecordSetFixture(t)
	f.setAddress(t, apexIP4, "")
	f.anchorPass()
	f.staleAnchor(t, "203.0.113.11")
	f.create(t, "A", setAnchor, apexIP4) // gets the id the agent still has stored
	f.setAddress(t, "203.0.113.12", "")
	f.anchorPass()
	contents := func() string {
		var out []string
		for _, rec := range f.records(t, setAnchor, "A") {
			out = append(out, rec.Content)
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	if got := contents(); got != "203.0.113.12,"+apexIP4 && got != apexIP4+",203.0.113.12" {
		t.Fatalf("A records = %s, want the foreign %s and the agent's 203.0.113.12", got, apexIP4)
	}
	updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
	f.cleanupAnchors(t)
	if got := contents(); got != apexIP4 {
		t.Fatalf("A records after the cleanup = %s, want only the foreign %s", got, apexIP4)
	}
}

// TestUnknownContentDeletesNothing: without a stored content nothing proves a
// record set value is NurProxy's, so every delete path leaves it and says so.
func TestUnknownContentDeletesNothing(t *testing.T) {
	t.Run("anchor", func(t *testing.T) {
		f := newRecordSetFixture(t)
		f.setAddress(t, apexIP4, "")
		f.anchorPass()
		if _, err := f.d.SetAgentAnchorRecord(f.agent, setAnchor, "A", f.getAgent(t).DNSRecordID, "zone-apex", true, ""); err != nil {
			t.Fatal(err)
		}
		updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
		f.cleanupAnchors(t)
		if len(f.records(t, setAnchor, "A")) != 1 || auditCount(t, f.d, "a_record_left_unknown") != 1 {
			t.Fatal("the anchor was deleted or not audited")
		}
	})
	for _, rename := range []bool{false, true} {
		t.Run(fmt.Sprintf("domain rename=%v", rename), func(t *testing.T) {
			f := newRecordSetFixture(t)
			f.domainPass()
			if err := f.d.UpdateDomainDNSRecord(f.dom, f.getDomain(t).DNSRecordID, true, ""); err != nil {
				t.Fatal(err)
			}
			if rename {
				f.rename(t, "web")
				f.r.runDomainDNSPhases(context.Background())
			} else {
				if err := f.d.UpdateDomainStatus(f.dom, models.DomainStatusDeleting, ""); err != nil {
					t.Fatal(err)
				}
				f.r.TeardownDomainNow(f.dom)
				if _, err := f.d.GetDomain(f.dom); err == nil {
					t.Fatal("teardown did not finish")
				}
			}
			if len(f.records(t, setApp, "CNAME")) != 1 || auditCount(t, f.d, "dns_left_unknown") != 1 {
				t.Fatal("the CNAME was deleted or not audited")
			}
		})
	}
	t.Run("apex", func(t *testing.T) {
		d := testDB(t)
		fake, dom, _ := setupApex(t, d)
		r := New(d, newMockAgentClient(), time.Minute)
		r.reconcileDomainDNSByID(context.Background(), dom.ID)
		for typ, rec := range storedApex(t, d, dom.ID) {
			if err := d.SetDomainApexRecordIfNamed(dom.ID, "@", "zone-apex", typ, rec.RecordID, true, rec.AgentID, ""); err != nil {
				t.Fatal(err)
			}
		}
		if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
			t.Fatal(err)
		}
		r.TeardownDomainNow(dom.ID)
		if len(apexContents(t, fake, "A")) != 1 || auditCount(t, d, "dns_left_unknown") != 2 {
			t.Fatal("the address records were deleted or not audited")
		}
	})
}

// TestApexStaleIDHealsAfterRestart: an apex record whose id was not read back
// is found by its stored address by a new process, although the address moved on.
func TestApexStaleIDHealsAfterRestart(t *testing.T) {
	d := testDB(t)
	fake, dom, agent, _ := setupApexReadbackFail(t, d)
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP = "203.0.113.12" })
	New(d, newMockAgentClient(), time.Minute).reconcileDomainDNSByID(context.Background(), dom.ID)
	recs, err := fake.Provider.ListRecords(context.Background(), apexFakeConfig, apexZone, "A")
	if err != nil {
		t.Fatal(err)
	}
	st := storedApex(t, d, dom.ID)["A"]
	if len(recs) != 1 || recs[0].Content != "203.0.113.12" || st.RecordID != recs[0].ID || !st.Managed {
		t.Fatalf("records = %+v, stored %+v", recs, st)
	}
}

// TestApexForeignRecordNotTakenOver: when the domain's own record is gone, a
// record an operator put there with the wanted address is adopted, not owned.
func TestApexForeignRecordNotTakenOver(t *testing.T) {
	d := testDB(t)
	fake, dom, agent, r := setupApexReadbackFail(t, d)
	recs, err := fake.Provider.ListRecords(context.Background(), apexFakeConfig, apexZone, "A")
	if err != nil || len(recs) != 1 {
		t.Fatalf("records = %+v (%v)", recs, err)
	}
	if err := fake.DeleteRecord(context.Background(), apexFakeConfig, recs[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fake.CreateRecord(context.Background(), apexFakeConfig, provider.Record{Type: "A", Name: apexZone, Content: "203.0.113.12"}); err != nil {
		t.Fatal(err)
	}
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP = "203.0.113.12" })
	r.reconcileDomainDNSByID(context.Background(), dom.ID)
	if st := storedApex(t, d, dom.ID)["A"]; st.Managed || st.Content != "203.0.113.12" {
		t.Fatalf("stored = %+v, want the operator's record adopted", st)
	}
}

// TestRecordSetStaleAnchorCleanup: the anchor of a renamed agent is deleted
// although its queued id is stale, unless another agent uses the record.
func TestRecordSetStaleAnchorCleanup(t *testing.T) {
	for _, tc := range []struct{ inUse, silent bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		inUse := tc.inUse
		f := newRecordSetFixture(t)
		f.dns.silentDelete = tc.silent
		f.setAddress(t, apexIP4, "")
		f.anchorPass()
		f.staleAnchor(t, "203.0.113.11")
		updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
		if inUse {
			other := &models.Agent{ID: "agent-2", Name: "Second", FQDN: setAnchor, Status: models.AgentStatusAdopted,
				DNSMode: models.DNSModeDDNS, PublicIP: "203.0.113.11"}
			if err := f.d.CreateAgent(other); err != nil {
				t.Fatal(err)
			}
			if err := f.d.AddAgentZone(other.ID, "zone-apex"); err != nil {
				t.Fatal(err)
			}
			f.r.reconcileAgentDNSByID(context.Background(), other.ID)
		}
		f.anchorPass()
		if err := f.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
			t.Fatal(err)
		}
		if recs := f.records(t, setAnchor, "A"); (len(recs) == 1) != inUse {
			t.Fatalf("in use %v: records at the old name = %+v", inUse, recs)
		}
		if rows, err := f.d.ListAgentAnchorCleanups(); err != nil || len(rows) != 0 {
			t.Fatalf("in use %v: cleanup queue = %+v (%v)", inUse, rows, err)
		}
	}
}

// TestRereadRecordIDSkipsStableIDs: a provider with ids of its own is not
// asked again after an update.
func TestRereadRecordIDSkipsStableIDs(t *testing.T) {
	id, err := rereadRecordID(context.Background(), nil, nil, "rec-1", setApp, "CNAME", setAnchor)
	if err != nil || id != "rec-1" {
		t.Fatalf("id = %q (%v), want rec-1", id, err)
	}
}
