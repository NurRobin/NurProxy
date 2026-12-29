package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/fakedns"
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

const subZoneConfig = `{"server":"ns1.apex.test:53","key_name":"nurproxy.","secret":"s","zone_id":"` + setAnchor + `"}`

func (f *recordSetFixture) contents(t *testing.T, cfg, name, typ string) string {
	t.Helper()
	recs, err := f.dns.Provider.ListRecords(context.Background(), []byte(cfg), name, typ)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, rec := range recs {
		out = append(out, rec.Content)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// runAnchors runs the agent's DNS pass and the anchor cleanup.
func (f *recordSetFixture) runAnchors(t *testing.T) {
	t.Helper()
	f.anchorPass()
	if err := f.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// assignZone creates a zone row and assigns it to the agent.
func (f *recordSetFixture) assignZone(t *testing.T, z models.Zone) {
	t.Helper()
	if err := f.d.CreateZone(&z); err != nil {
		t.Fatal(err)
	}
	if err := f.d.AddAgentZone(f.agent, z.ID); err != nil {
		t.Fatal(err)
	}
}

func (f *recordSetFixture) addProvider(t *testing.T, id, server, secret string) {
	t.Helper()
	if err := f.d.CreateProvider(&models.Provider{ID: id, Type: f.dns.Info().ID, Name: id,
		Config: fmt.Sprintf(`{"secret":%q,"key_name":"nurproxy.","server":"%s.apex.test:53"}`, secret, server)}); err != nil {
		t.Fatal(err)
	}
}

// TestRecordSetAnchorZoneMoved: when the agent's name moves to a delegated
// zone, the operator's copy of the record there, which has the same id, is
// adopted at most and never deleted. The agent's own record in the old zone is
// deleted once the new zone has one.
func TestRecordSetAnchorZoneMoved(t *testing.T) {
	for _, tc := range []struct {
		name  string
		copy  string // the operator's record in the new zone
		stale bool
	}{
		{name: "copied record", copy: apexIP4},
		{name: "copied record, stale id", copy: "203.0.113.11", stale: true},
		{name: "no record"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRecordSetFixture(t)
			f.setAddress(t, apexIP4, "")
			f.domainPass() // app points at the agent's name, which stays
			f.anchorPass()
			address := apexIP4
			if tc.stale {
				address = "203.0.113.11"
				f.staleAnchor(t, address)
			}
			f.assignZone(t, models.Zone{ID: "zone-sub", ProviderID: "prov-fake", ExternalID: setAnchor, Name: setAnchor})
			if tc.copy != "" {
				if _, err := f.dns.CreateRecord(context.Background(), []byte(subZoneConfig), provider.Record{Type: "A", Name: setAnchor, Content: tc.copy}); err != nil {
					t.Fatal(err)
				}
			}
			f.r.anchorRenameGrace = time.Hour
			f.runAnchors(t)
			if got := f.contents(t, string(apexFakeConfig), setAnchor, "A"); got != address {
				t.Fatalf("old zone within the grace period = %q, want %s", got, address)
			}
			f.r.anchorRenameGrace = 0
			f.runAnchors(t)
			if got := f.contents(t, string(apexFakeConfig), setAnchor, "A"); got != "" {
				t.Fatalf("own record left in the old zone: %s", got)
			}

			f.setAddress(t, "203.0.113.20", "")
			f.runAnchors(t)
			a := f.getAgent(t)
			if got := f.contents(t, subZoneConfig, setAnchor, "A"); got != "203.0.113.20" || a.DNSRecordZoneID != "zone-sub" {
				t.Fatalf("new zone = %q, stored zone %q", got, a.DNSRecordZoneID)
			}
			if owned := tc.copy == ""; a.DNSRecordOwned != owned {
				t.Fatalf("owned = %v, want %v", a.DNSRecordOwned, owned)
			}
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.PublicIP = "203.0.113.21" })
			f.runAnchors(t)
			if got := f.contents(t, subZoneConfig, setAnchor, "A"); tc.copy != "" && got == "" {
				t.Fatal("the operator's record was deleted")
			}
		})
	}
}

// TestRecordSetAnchorZoneMovedConflict: a different address in the new zone is
// a conflict; the old record stays, and a name that returns to the old zone
// gets it back as NurProxy's own.
func TestRecordSetAnchorZoneMovedConflict(t *testing.T) {
	f := newRecordSetFixture(t)
	f.setAddress(t, apexIP4, "")
	f.anchorPass()
	f.assignZone(t, models.Zone{ID: "zone-sub", ProviderID: "prov-fake", ExternalID: setAnchor, Name: setAnchor})
	if _, err := f.dns.CreateRecord(context.Background(), []byte(subZoneConfig), provider.Record{Type: "A", Name: setAnchor, Content: "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	f.runAnchors(t)
	if a := f.getAgent(t); !strings.Contains(a.DNSError, "already exists") {
		t.Fatalf("dns_error = %q, want a conflict", a.DNSError)
	}
	if err := f.d.RemoveAgentZone(f.agent, "zone-sub"); err != nil {
		t.Fatal(err)
	}
	f.runAnchors(t)
	a := f.getAgent(t)
	f.wantRecord(t, setAnchor, "A", apexIP4, a.DNSRecordID)
	if !a.DNSRecordOwned || a.DNSError != "" || f.contents(t, subZoneConfig, setAnchor, "A") != "198.51.100.7" {
		t.Fatalf("owned = %v, dns_error = %q", a.DNSRecordOwned, a.DNSError)
	}
}

// TestRecordSetAnchorSameExternalZone: another zone row for the same external
// zone at the same provider is the same zone, also with a second provider row
// of the same configuration. Another server with a zone of that name is not.
func TestRecordSetAnchorSameExternalZone(t *testing.T) {
	f := newRecordSetFixture(t)
	f.addProvider(t, "prov-same", "ns1", "s")
	f.addProvider(t, "prov-rotated", "ns1", "another secret")
	f.addProvider(t, "prov-other", "ns2", "s")
	for _, tc := range []struct {
		id, provider, external string
		moved                  bool
	}{
		{"same-provider", "prov-fake", apexZone, false},
		{"same-config", "prov-same", apexZone, false},
		{"rotated-secret", "prov-rotated", apexZone, false},
		{"other-server", "prov-other", apexZone, true},
		{"other-external", "prov-fake", setAnchor, true},
	} {
		if err := f.d.CreateZone(&models.Zone{ID: tc.id, ProviderID: tc.provider, ExternalID: tc.external, Name: apexZone}); err != nil {
			t.Fatal(err)
		}
		if moved, err := f.r.anchorZoneMoved("zone-apex", tc.id); err != nil || moved != tc.moved {
			t.Errorf("%s: moved = %v (%v), want %v", tc.id, moved, err, tc.moved)
		}
	}
	if moved, err := f.r.anchorZoneMoved("gone", "zone-apex"); err != nil || !moved {
		t.Errorf("deleted zone row: moved = %v (%v)", moved, err)
	}

	f.setAddress(t, apexIP4, "")
	f.anchorPass()
	if err := f.d.RemoveAgentZone(f.agent, "zone-apex"); err != nil {
		t.Fatal(err)
	}
	if err := f.d.AddAgentZone(f.agent, "same-provider"); err != nil {
		t.Fatal(err)
	}
	f.setAddress(t, "203.0.113.11", "")
	f.runAnchors(t)
	a := f.getAgent(t)
	f.wantRecord(t, setAnchor, "A", "203.0.113.11", a.DNSRecordID)
	if !a.DNSRecordOwned || a.DNSRecordZoneID != "same-provider" {
		t.Fatalf("owned = %v, zone %q", a.DNSRecordOwned, a.DNSRecordZoneID)
	}
}

// TestRecordSetAnchorTargetAlreadyThere: when the operator already put the
// agent's new address next to the agent's record, that value is adopted, the
// agent's own old one is deleted, and the operator's outlives a rename.
func TestRecordSetAnchorTargetAlreadyThere(t *testing.T) {
	const prepared = "203.0.113.77"
	f := newRecordSetFixture(t)
	f.setAddress(t, apexIP4, "")
	f.anchorPass()
	f.create(t, "A", setAnchor, prepared)
	f.setAddress(t, prepared, "")
	f.runAnchors(t)
	a := f.getAgent(t)
	f.wantRecord(t, setAnchor, "A", prepared, a.DNSRecordID)
	if a.DNSRecordOwned || a.DNSError != "" {
		t.Fatalf("owned = %v, dns_error = %q", a.DNSRecordOwned, a.DNSError)
	}
	updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
	f.cleanupAnchors(t)
	if got := f.contents(t, string(apexFakeConfig), setAnchor, "A"); got != prepared {
		t.Fatalf("A after the rename = %q, want the operator's %s", got, prepared)
	}
}

// TestRecordSetUpdateDoneDespiteError: an update the provider carried out but
// answered with an error keeps the record NurProxy's own, and it follows the
// next change.
func TestRecordSetUpdateDoneDespiteError(t *testing.T) {
	// As an HTTP client reports it. It pauses the account, which must not keep
	// the update from being checked. Every second change comes while the account
	// is paused and is made after the pause.
	timeout := fmt.Errorf("PATCH: %w", context.DeadlineExceeded)
	pausedClock := func(r *Reconciler) (wait func()) {
		now := time.Now().UTC()
		r.clock = func() time.Time { return now }
		return func() { now = now.Add(2 * providerPauseMax) }
	}
	t.Run("anchor", func(t *testing.T) {
		f := newRecordSetFixture(t)
		wait := pausedClock(f.r)
		f.setAddress(t, apexIP4, "")
		f.anchorPass()
		f.dns.updateErr = timeout
		for i, ip := range []string{"203.0.113.11", "203.0.113.12", "203.0.113.13"} {
			f.setAddress(t, ip, "")
			f.anchorPass()
			if i > 0 {
				wait()
				f.anchorPass()
			}
			a := f.getAgent(t)
			f.wantRecord(t, setAnchor, "A", ip, a.DNSRecordID)
			if !a.DNSRecordOwned || a.DNSError != "" {
				t.Fatalf("owned = %v, dns_error = %q", a.DNSRecordOwned, a.DNSError)
			}
		}
	})
	t.Run("cname", func(t *testing.T) {
		f := newRecordSetFixture(t)
		wait := pausedClock(f.r)
		f.domainPass()
		f.dns.updateErr = timeout
		for i, target := range []string{"edge2." + apexZone, "edge3." + apexZone, "edge4." + apexZone} {
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = target })
			f.domainPass()
			if i > 0 {
				wait()
				f.domainPass()
			}
			dom := f.getDomain(t)
			f.wantRecord(t, setApp, "CNAME", target, dom.DNSRecordID)
			if !dom.DNSManaged || dom.DNSError != "" {
				t.Fatalf("managed = %v, dns_error = %q", dom.DNSManaged, dom.DNSError)
			}
		}
	})
	t.Run("apex", func(t *testing.T) {
		d := testDB(t)
		fake, dom, agent, r := setupApexReadbackFail(t, d)
		wait := pausedClock(r)
		fake.updateErr = timeout
		for i, ip := range []string{"203.0.113.12", "203.0.113.13", "203.0.113.14"} {
			updateAgent(t, d, agent.ID, func(a *models.Agent) { a.PublicIP = ip })
			r.reconcileDomainDNSByID(context.Background(), dom.ID)
			if i > 0 {
				wait()
				r.reconcileDomainDNSByID(context.Background(), dom.ID)
			}
			st := storedApex(t, d, dom.ID)["A"]
			if got := apexContents(t, fake.Provider, "A"); !slices.Equal(got, []string{ip}) || st.Content != ip || !st.Managed {
				t.Fatalf("records = %v, stored %+v", got, st)
			}
			if msg := domainDNSError(t, d, dom.ID); msg != "" {
				t.Fatalf("dns_error = %q", msg)
			}
		}
	})
	t.Run("the update used up the pass's time", func(t *testing.T) {
		f := newRecordSetFixture(t)
		f.setAddress(t, apexIP4, "")
		f.anchorPass()
		provider.Register(expiringUpdateDNS{f.dns})
		f.setAddress(t, "203.0.113.11", "")
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		f.r.reconcileAgentDNSByID(ctx, f.agent)
		a := f.getAgent(t)
		f.wantRecord(t, setAnchor, "A", "203.0.113.11", a.DNSRecordID)
		if !a.DNSRecordOwned || a.DNSError != "" {
			t.Fatalf("owned = %v, dns_error = %q", a.DNSRecordOwned, a.DNSError)
		}
	})
	t.Run("not read back", func(t *testing.T) {
		f := newRecordSetFixture(t)
		f.setAddress(t, apexIP4, "")
		f.anchorPass()
		before := f.getAgent(t).DNSRecordID
		f.dns.updateErr = timeout
		f.dns.failReadback(true)
		f.setAddress(t, "203.0.113.11", "")
		f.anchorPass()
		if a := f.getAgent(t); a.DNSRecordID != before || auditCount(t, f.d, "a_record_update_failed") != 1 {
			t.Fatalf("stored id %q, want %q and a failed update in the audit log", a.DNSRecordID, before)
		}
	})
}

// expiringUpdateDNS makes an update and answers only when the caller's time is
// up. Like a real client it reads nothing once that has happened.
type expiringUpdateDNS struct{ *readbackFailDNS }

func (p expiringUpdateDNS) UpdateRecord(ctx context.Context, raw json.RawMessage, id string, rec provider.Record) error {
	if err := p.readbackFailDNS.UpdateRecord(ctx, raw, id, rec); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

func (p expiringUpdateDNS) ListRecords(ctx context.Context, raw json.RawMessage, name, typ string) ([]provider.Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return p.readbackFailDNS.ListRecords(ctx, raw, name, typ)
}

// failingUpdateDNS fails updates, after doing what replace does.
type failingUpdateDNS struct {
	*readbackFailDNS
	err     error
	replace func()
}

func (p failingUpdateDNS) UpdateRecord(context.Context, json.RawMessage, string, provider.Record) error {
	if p.replace != nil {
		p.replace()
	}
	return p.err
}

// TestUpdateRecordReportsRealFailures: an update that was not made stays an
// error, also when the record was gone and someone else wrote the new value.
func TestUpdateRecordReportsRealFailures(t *testing.T) {
	const next = "203.0.113.11"
	for _, notFound := range []bool{false, true} {
		f := newRecordSetFixture(t)
		f.setAddress(t, apexIP4, "")
		f.anchorPass()
		id := f.getAgent(t).DNSRecordID
		p := failingUpdateDNS{readbackFailDNS: f.dns, err: errors.New("refused")}
		if notFound {
			p.err = fmt.Errorf("update: %w", provider.ErrRecordNotFound)
			p.replace = func() {
				if err := f.dns.DeleteRecord(context.Background(), apexFakeConfig, id); err != nil {
					t.Error(err)
				}
				f.create(t, "A", setAnchor, next)
			}
		}
		content := next
		err := updateRecord(context.Background(), p, apexFakeConfig, id, provider.RecordPatch{Content: &content},
			provider.Record{Type: "A", Name: setAnchor, Content: next})
		if !errors.Is(err, p.err) {
			t.Fatalf("not found %v: err = %v, want %v", notFound, err, p.err)
		}
	}
}

// TestAnchorRenameBackWithNewAddress: an agent that returns to a name where its
// own record still waits for cleanup takes it back although its address
// changed meanwhile, and corrects it, in either DNS mode. A foreign record
// there stays a conflict.
func TestAnchorRenameBackWithNewAddress(t *testing.T) {
	const next = "203.0.113.11"
	for _, mode := range []models.DNSMode{models.DNSModeDDNS, models.DNSModeStatic} {
		for _, foreign := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s foreign=%v", mode, foreign), func(t *testing.T) {
				f := newRecordSetFixture(t)
				updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.DNSMode = mode })
				f.setAddress(t, apexIP4, "")
				f.r.anchorRenameGrace = time.Hour
				f.runAnchors(t)
				updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
				f.runAnchors(t)
				if foreign {
					if err := f.dns.DeleteRecord(context.Background(), apexFakeConfig, f.records(t, setAnchor, "A")[0].ID); err != nil {
						t.Fatal(err)
					}
					f.create(t, "A", setAnchor, "198.51.100.7")
				}
				updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN, a.PublicIP = setAnchor, next })
				f.runAnchors(t)
				a := f.getAgent(t)
				if foreign {
					if !strings.Contains(a.DNSError, "already exists") || f.contents(t, string(apexFakeConfig), setAnchor, "A") != "198.51.100.7" {
						t.Fatalf("dns_error = %q, want a conflict", a.DNSError)
					}
					return
				}
				f.wantRecord(t, setAnchor, "A", next, a.DNSRecordID)
				if !a.DNSRecordOwned || a.DNSError != "" {
					t.Fatalf("owned = %v, dns_error = %q", a.DNSRecordOwned, a.DNSError)
				}
			})
		}
	}
}

// TestStableIDAnchorRenameBack is the same with ids that do not depend on the
// content.
func TestStableIDAnchorRenameBack(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	agent := setupAnchorAgent(t, d, models.DNSModeDDNS, "203.0.113.10")
	r := New(d, newMockAgentClient(), time.Minute)
	r.reconcileAgentDNSByID(context.Background(), agent.ID)
	first, err := d.GetAgent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.FQDN = "other-" + first.FQDN })
	r.reconcileAgentDNSByID(context.Background(), agent.ID)
	updateAgent(t, d, agent.ID, func(a *models.Agent) { a.FQDN, a.PublicIP = first.FQDN, "203.0.113.11" })
	r.reconcileAgentDNSByID(context.Background(), agent.ID)
	a, err := d.GetAgent(agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := mp.getRecord(first.DNSRecordID)
	if a.DNSRecordID != first.DNSRecordID || !a.DNSRecordOwned || a.DNSError != "" || !ok || rec.Content != "203.0.113.11" {
		t.Fatalf("stored (%q, owned %v, error %q), record %+v", a.DNSRecordID, a.DNSRecordOwned, a.DNSError, rec)
	}
}

// TestRecordSetAnchorZoneRecreated: when the zone row is deleted and created
// again, also below a new provider row with another key, the agent takes its
// record back as NurProxy's own and corrects the address. With the old
// provider row gone nothing proves whose record it is: it is adopted at most,
// and no cleanup keeps failing.
func TestRecordSetAnchorZoneRecreated(t *testing.T) {
	const next = "203.0.113.11"
	for _, mode := range []models.DNSMode{models.DNSModeDDNS, models.DNSModeStatic} {
		for _, address := range []string{apexIP4, next} {
			for _, prov := range []string{"same", "rotated", "replaced"} {
				t.Run(fmt.Sprintf("%s %s provider %s", mode, address, prov), func(t *testing.T) {
					f := newRecordSetFixture(t)
					updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.DNSMode = mode })
					f.setAddress(t, apexIP4, "")
					f.runAnchors(t)
					doms, err := f.d.ListDomains(db.DomainFilter{ZoneID: "zone-apex"})
					if err != nil {
						t.Fatal(err)
					}
					for _, dom := range doms {
						if err := f.d.DeleteDomain(dom.ID); err != nil {
							t.Fatal(err)
						}
					}
					if err := f.d.DeleteZone("zone-apex"); err != nil {
						t.Fatal(err)
					}
					f.runAnchors(t) // no zone covers the name now
					provID := "prov-fake"
					if prov != "same" {
						provID = "prov-new"
						f.addProvider(t, provID, "ns1", "another secret")
					}
					if prov == "replaced" {
						if err := f.d.DeleteProvider("prov-fake"); err != nil {
							t.Fatal(err)
						}
					}
					f.assignZone(t, models.Zone{ID: "zone-new", ProviderID: provID, ExternalID: apexZone, Name: apexZone})
					f.setAddress(t, address, "")
					f.runAnchors(t)
					f.runAnchors(t)

					if rows, err := f.d.ListAgentAnchorCleanups(); err != nil || len(rows) != 0 {
						t.Fatalf("queue = %+v (%v), want it empty", rows, err)
					}
					a := f.getAgent(t)
					if prov == "replaced" && address == next {
						if got := f.contents(t, string(apexFakeConfig), setAnchor, "A"); got != apexIP4 || !strings.Contains(a.DNSError, "already exists") {
							t.Fatalf("A = %q, dns_error = %q, want an untouched record and a conflict", got, a.DNSError)
						}
						if auditCount(t, f.d, "a_record_left_unknown") != 1 {
							t.Fatal("the record left behind is not in the audit log")
						}
						return
					}
					f.wantRecord(t, setAnchor, "A", address, a.DNSRecordID)
					if a.DNSRecordOwned != (prov != "replaced") || a.DNSError != "" || a.DNSRecordZoneID != "zone-new" {
						t.Fatalf("owned = %v, zone %q, dns_error = %q", a.DNSRecordOwned, a.DNSRecordZoneID, a.DNSError)
					}
				})
			}
		}
	}
}

// TestReclaimedAnchorCorrectionRetried: when the address of a record taken
// back cannot be corrected at once, the next pass does it, also for a static
// agent, and the failure shows as dns_error until then.
func TestReclaimedAnchorCorrectionRetried(t *testing.T) {
	const next = "203.0.113.11"
	for _, mode := range []models.DNSMode{models.DNSModeDDNS, models.DNSModeStatic} {
		t.Run(string(mode), func(t *testing.T) {
			f := newRecordSetFixture(t)
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.DNSMode = mode })
			f.setAddress(t, apexIP4, "")
			f.r.anchorRenameGrace = time.Hour
			f.runAnchors(t)
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
			f.runAnchors(t)
			f.r.anchorRenameGrace = 0
			updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN, a.PublicIP = setAnchor, next })
			f.dns.refuseUpdates = 2
			for range 2 {
				f.runAnchors(t)
				if got := f.contents(t, string(apexFakeConfig), setAnchor, "A"); got != apexIP4 {
					t.Fatalf("A after the refused update = %q", got)
				}
				if a := f.getAgent(t); mode == models.DNSModeStatic && !strings.Contains(a.DNSError, "could not update") {
					t.Fatalf("dns_error = %q, want the failed update", a.DNSError)
				}
			}
			f.runAnchors(t)
			a := f.getAgent(t)
			f.wantRecord(t, setAnchor, "A", next, a.DNSRecordID)
			if !a.DNSRecordOwned || a.DNSError != "" {
				t.Fatalf("owned = %v, dns_error = %q", a.DNSRecordOwned, a.DNSError)
			}
			if n := auditCount(t, f.d, "a_record_reclaimed"); n != 1 {
				t.Fatalf("a_record_reclaimed audited %d times, want 1", n)
			}
		})
	}
}

// queuedRetry leaves a static agent, whose domain points at it, with its own
// record at the old address in the cleanup queue: it was taken back after a
// rename and the correction to next failed.
func (f *recordSetFixture) queuedRetry(t *testing.T, next string) {
	t.Helper()
	updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.DNSMode = models.DNSModeStatic })
	f.setAddress(t, apexIP4, "")
	f.r.anchorRenameGrace = time.Hour
	f.runAnchors(t)
	updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN = "edge2." + apexZone })
	f.runAnchors(t)
	updateAgent(t, f.d, f.agent, func(a *models.Agent) { a.FQDN, a.PublicIP = setAnchor, next })
	f.domainPass()
	f.dns.refuseUpdates = 1
	f.runAnchors(t)
	f.dns.refuseUpdates = 0
	// The other name's record leaves the queue at once, the retry row waits.
	f.r.anchorRenameGrace = 0
	if a := f.getAgent(t); a.DNSRecordID != "" || !strings.Contains(a.DNSError, "could not update") {
		t.Fatalf("setup: stored id %q, dns_error %q", a.DNSRecordID, a.DNSError)
	}
	if recs := f.records(t, setApp, "CNAME"); len(recs) != 1 || recs[0].Content != setAnchor {
		t.Fatalf("setup: CNAME = %+v", recs)
	}
}

// TestQueuedAnchorAtCurrentName: a row for the agent's current name does not
// wait for the agent's domains, which always point there. Left in the queue, it
// would claim a record the operator creates later with the old address.
func TestQueuedAnchorAtCurrentName(t *testing.T) {
	const next = "203.0.113.11"
	wantEmpty := func(t *testing.T, f *recordSetFixture) {
		t.Helper()
		if rows, err := f.d.ListAgentAnchorCleanups(); err != nil || len(rows) != 0 {
			t.Fatalf("queue = %+v (%v), want it empty", rows, err)
		}
	}
	t.Run("operator removed the old record", func(t *testing.T) {
		f := newRecordSetFixture(t)
		f.queuedRetry(t, next)
		for _, rec := range f.records(t, setAnchor, "A") {
			if err := f.dns.DeleteRecord(context.Background(), apexFakeConfig, rec.ID); err != nil {
				t.Fatal(err)
			}
		}
		f.runAnchors(t)
		wantEmpty(t, f)
		f.create(t, "A", setAnchor, apexIP4)
		if err := f.d.DeleteDomain(f.dom); err != nil {
			t.Fatal(err)
		}
		f.runAnchors(t)
		if got := f.contents(t, string(apexFakeConfig), setAnchor, "A"); got != apexIP4+","+next && got != next+","+apexIP4 {
			t.Fatalf("A = %q, want the operator's %s kept", got, apexIP4)
		}
	})
	t.Run("family deselected", func(t *testing.T) {
		f := newRecordSetFixture(t)
		f.queuedRetry(t, next)
		updateAgent(t, f.d, f.agent, func(a *models.Agent) {
			a.AnchorFamilies, a.PublicIP6 = models.AnchorFamiliesV6, "2001:db8::11"
		})
		f.runAnchors(t)
		wantEmpty(t, f)
		if recs := f.records(t, setAnchor, "A"); len(recs) != 0 {
			t.Fatalf("A = %+v, want none", recs)
		}
	})
	t.Run("address already there", func(t *testing.T) {
		f := newRecordSetFixture(t)
		f.queuedRetry(t, next)
		f.create(t, "A", setAnchor, next)
		f.runAnchors(t)
		wantEmpty(t, f)
		a := f.getAgent(t)
		f.wantRecord(t, setAnchor, "A", next, a.DNSRecordID)
		if a.DNSRecordOwned {
			t.Fatal("the operator's record counts as NurProxy's own")
		}
		// Adopted once, and the released own record is not reported as adopted.
		if n := auditCount(t, f.d, "a_record_adopted"); n != 1 {
			t.Fatalf("a_record_adopted audited %d times, want 1", n)
		}
	})
}

// twoServersDNS is two name servers with their own copy of the same zones,
// told apart by the server in the configuration.
type twoServersDNS struct {
	*fakedns.Provider // ns1
	ns2               *fakedns.Provider
}

func (p twoServersDNS) at(raw json.RawMessage) *fakedns.Provider {
	if strings.Contains(string(raw), "ns2.") {
		return p.ns2
	}
	return p.Provider
}

func (p twoServersDNS) CreateRecord(ctx context.Context, raw json.RawMessage, rec provider.Record) (string, error) {
	return p.at(raw).CreateRecord(ctx, raw, rec)
}

func (p twoServersDNS) UpdateRecord(ctx context.Context, raw json.RawMessage, id string, rec provider.Record) error {
	return p.at(raw).UpdateRecord(ctx, raw, id, rec)
}

func (p twoServersDNS) DeleteRecord(ctx context.Context, raw json.RawMessage, id string) error {
	return p.at(raw).DeleteRecord(ctx, raw, id)
}

func (p twoServersDNS) GetRecord(ctx context.Context, raw json.RawMessage, id string) (*provider.Record, error) {
	return p.at(raw).GetRecord(ctx, raw, id)
}

func (p twoServersDNS) ListRecords(ctx context.Context, raw json.RawMessage, name, typ string) ([]provider.Record, error) {
	return p.at(raw).ListRecords(ctx, raw, name, typ)
}

// TestDomainMovesToOtherServerOfSameZone: the copy of the zone an operator put
// on another name server has the same record ids and external id, but its
// records are not NurProxy's: they are adopted and survive the domain. A zone
// row for the same server keeps the ownership.
func TestDomainMovesToOtherServerOfSameZone(t *testing.T) {
	for _, tc := range []struct {
		server  string
		managed bool
	}{{"ns1", true}, {"ns2", false}} {
		for _, subdomain := range []string{"app", "@"} {
			t.Run(tc.server+" "+subdomain, func(t *testing.T) {
				f := newRecordSetFixture(t)
				f.setAddress(t, apexIP4, "")
				dns := twoServersDNS{f.dns.Provider, fakedns.New()}
				provider.Register(dns)
				dom := f.getDomain(t)
				name, typ, content := setApp, "CNAME", setAnchor
				if subdomain == "@" {
					name, typ, content = apexZone, "A", apexIP4
					doms, err := f.d.ListDomains(db.DomainFilter{ZoneID: "zone-apex"})
					if err != nil {
						t.Fatal(err)
					}
					for i := range doms {
						if doms[i].Subdomain == "@" {
							dom = &doms[i]
						}
					}
				}
				f.r.reconcileDomainDNSByID(context.Background(), dom.ID)

				f.addProvider(t, "prov-2", tc.server, "another secret")
				if err := f.d.CreateZone(&models.Zone{ID: "zone-2", ProviderID: "prov-2", ExternalID: apexZone, Name: apexZone}); err != nil {
					t.Fatal(err)
				}
				cfg := []byte(`{"server":"` + tc.server + `.apex.test:53","zone_id":"` + apexZone + `"}`)
				if _, err := dns.CreateRecord(context.Background(), cfg, provider.Record{Type: typ, Name: name, Content: content}); err != nil && !tc.managed {
					t.Fatal(err)
				}
				dom, err := f.d.GetDomain(dom.ID)
				if err != nil {
					t.Fatal(err)
				}
				dom.ZoneID = "zone-2"
				if err := f.d.UpdateDomain(dom); err != nil {
					t.Fatal(err)
				}
				f.r.runDomainDNSPhases(context.Background())
				dom, err = f.d.GetDomain(dom.ID)
				if err != nil {
					t.Fatal(err)
				}
				id, managed := dom.DNSRecordID, dom.DNSManaged
				if subdomain == "@" {
					st := storedApex(t, f.d, dom.ID)["A"]
					id, managed = st.RecordID, st.Managed
				}
				if id == "" || managed != tc.managed {
					t.Fatalf("stored record %q, managed = %v, want %v (dns_error %q)", id, managed, tc.managed, dom.DNSError)
				}

				if err := f.d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
					t.Fatal(err)
				}
				f.r.TeardownDomainNow(dom.ID)
				recs, err := dns.ListRecords(context.Background(), cfg, name, typ)
				if err != nil {
					t.Fatal(err)
				}
				if left := len(recs) == 1; left == tc.managed {
					t.Fatalf("records after the domain was deleted = %+v, managed %v", recs, tc.managed)
				}
			})
		}
	}
}
