package reconciler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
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
	backupIP  = "203.0.113.20"
	backupIP2 = "198.51.100.77"
	otherIP4  = "198.51.100.66"
	otherIP6  = "2001:db8::66"
)

// staticApex is an apex domain on static agent-1 (IPv4 and IPv6) with the
// static backup agent-2 (IPv4 only). Both agents are named in the apex zone
// and have their anchors.
type staticApex struct {
	t      *testing.T
	d      *db.DB
	fake   *fakedns.Provider
	r      *Reconciler
	dom    *models.Domain
	now    time.Time
	a, b   string // agent ids
	aN, bN string // agent names
}

func newStaticApex(t *testing.T) *staticApex {
	t.Helper()
	s := &staticApex{t: t, d: testDB(t), now: time.Now().UTC(), b: "agent-2", aN: "agent1." + apexZone, bN: "agent2." + apexZone}
	fake, dom, agent := setupApex(t, s.d)
	s.fake, s.dom, s.a = fake, dom, agent.ID
	updateAgent(t, s.d, s.a, func(a *models.Agent) { a.FQDN = s.aN })
	addApexAgent(t, s.d, s.b, s.bN, backupIP)
	if _, err := s.d.SetDomainBackups(dom.ID, []string{"srv-" + s.b}, s.now); err != nil {
		t.Fatal(err)
	}
	if err := s.d.RecordStandbyApply(dom.ID, s.b, true, ""); err != nil {
		t.Fatal(err)
	}
	s.r = newFailoverReconciler(s.d, &s.now)
	s.anchors()
	s.pass()
	s.want("A", apexIP4)
	s.want("AAAA", apexIP6)
	return s
}

func (s *staticApex) anchors() {
	s.r.reconcileAgentDNSByID(context.Background(), s.a)
	s.r.reconcileAgentDNSByID(context.Background(), s.b)
}

func (s *staticApex) pass() { s.r.reconcileDomainDNSByID(context.Background(), s.dom.ID) }

func (s *staticApex) want(typ string, contents ...string) {
	s.t.Helper()
	if got := apexContents(s.t, s.fake, typ); !slices.Equal(got, contents) {
		s.t.Fatalf("%s at the apex = %v, want %v (dns_error %q)", typ, got, contents, domainDNSError(s.t, s.d, s.dom.ID))
	}
}

// down fails the domain over to the backup, up brings it back.
func (s *staticApex) down() {
	s.t.Helper()
	setLastSeen(s.t, s.d, s.a, s.now.Add(-10*time.Minute))
	s.pass()
}

func (s *staticApex) up() {
	s.t.Helper()
	for range 4 {
		s.now = s.now.Add(time.Hour)
		setLastSeen(s.t, s.d, s.a, s.now)
		setLastSeen(s.t, s.d, s.b, s.now)
		s.pass()
	}
}

func (s *staticApex) report(id, ip4, ip6 string) {
	s.t.Helper()
	updateAgent(s.t, s.d, id, func(a *models.Agent) { a.PublicIP, a.PublicIP6 = ip4, ip6 })
}

// forget drops the stored anchor contents, as in a database from before they
// were stored.
func (s *staticApex) forget(id string) {
	s.t.Helper()
	a, err := s.d.GetAgent(id)
	if err != nil {
		s.t.Fatal(err)
	}
	for _, typ := range []string{"A", "AAAA"} {
		if cur := anchorOf(a, typ); cur.id != "" {
			if _, err := s.d.SetAgentAnchorRecord(id, a.FQDN, typ, cur.id, cur.zoneID, cur.owned, ""); err != nil {
				s.t.Fatal(err)
			}
		}
	}
}

// editAnchor is the operator changing the agent's A record at the provider.
func (s *staticApex) editAnchor(name, ip string) {
	s.t.Helper()
	ctx := context.Background()
	recs, err := s.fake.ListRecords(ctx, apexFakeConfig, name, "A")
	if err != nil || len(recs) != 1 {
		s.t.Fatalf("anchor of %s = %+v, %v", name, recs, err)
	}
	if err := s.fake.UpdateRecord(ctx, apexFakeConfig, recs[0].ID, provider.Record{Type: "A", Name: name, Content: ip}); err != nil {
		s.t.Fatal(err)
	}
}

// TestApexStaticHeldAcrossFailover: a static agent that reports another
// address while the domain is on its backup gets the domain back with the
// address of its anchor, and the difference is audited once.
func TestApexStaticHeldAcrossFailover(t *testing.T) {
	s := newStaticApex(t)
	s.down()
	s.want("A", backupIP)
	s.want("AAAA")
	s.report(s.a, otherIP4, otherIP6)
	s.anchors()
	s.up()
	s.want("A", apexIP4)
	s.want("AAAA", apexIP6)
	s.pass()
	if n := auditCount(t, s.d, "dns_address_held"); n != 2 {
		t.Fatalf("dns_address_held audits = %d, want one per family", n)
	}
}

// TestApexStaticBackupUsesAnchor: the first failover to a static backup takes
// the address of the backup's anchor, not the one it reports by now.
func TestApexStaticBackupUsesAnchor(t *testing.T) {
	for _, tc := range []struct{ name, reported string }{
		{"another address", backupIP2},
		{"no address at the moment", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStaticApex(t)
			s.report(s.b, tc.reported, "")
			s.anchors()
			s.down()
			s.want("A", backupIP)
			s.pass()
			s.pass()
			held := 0
			if tc.reported != "" {
				held = 1
			}
			if n := auditCount(t, s.d, "dns_address_held"); n != held {
				t.Fatalf("dns_address_held audits = %d, want %d", n, held)
			}
		})
	}
}

// TestApexStaticAnchorContentUnknown: for an anchor from before its content
// was stored, the address is read at the provider.
func TestApexStaticAnchorContentUnknown(t *testing.T) {
	s := newStaticApex(t)
	s.forget(s.b)
	s.report(s.b, backupIP2, "")
	s.down()
	s.want("A", backupIP)
}

// failListDNS is the fake whose record listing fails for one name.
type failListDNS struct {
	*fakedns.Provider
	name string
}

func (p *failListDNS) ListRecords(ctx context.Context, raw json.RawMessage, name, typ string) ([]provider.Record, error) {
	if name == p.name {
		return nil, errors.New("rate limited")
	}
	return p.Provider.ListRecords(ctx, raw, name, typ)
}

// TestApexStaticAnchorUnreadable: when the anchor cannot be read, the stored
// address is used; without one nothing is written and the domain says why.
func TestApexStaticAnchorUnreadable(t *testing.T) {
	t.Run("stored address", func(t *testing.T) {
		s := newStaticApex(t)
		provider.Register(&failListDNS{Provider: s.fake, name: s.bN})
		s.report(s.b, backupIP2, "")
		s.down()
		s.want("A", backupIP)
	})
	t.Run("operator's address is not undone", func(t *testing.T) {
		s := newStaticApex(t)
		s.editAnchor(s.aN, otherIP4)
		s.pass()
		s.want("A", otherIP4)
		provider.Register(&failListDNS{Provider: s.fake, name: s.aN})
		s.pass()
		s.want("A", otherIP4)
	})
	t.Run("unknown address", func(t *testing.T) {
		s := newStaticApex(t)
		s.forget(s.b)
		s.report(s.b, backupIP2, "")
		provider.Register(&failListDNS{Provider: s.fake, name: s.bN})
		s.down()
		for range dnsReadFailureLimit {
			s.pass()
		}
		s.want("A", apexIP4)
		if msg := domainDNSError(t, s.d, s.dom.ID); !strings.Contains(msg, s.bN) {
			t.Fatalf("dns_error = %q, want the unreadable anchor named", msg)
		}
		if _, err := s.r.PreviewDomainDNSTakeover(context.Background(), s.dom.ID); err == nil {
			t.Fatal("takeover preview without a known address succeeded")
		}
		provider.Register(s.fake)
		s.pass()
		s.want("A", backupIP)
	})
}

// TestApexStaticOperatorMovesAnchor: the ways an operator moves a static
// anchor move the apex too.
func TestApexStaticOperatorMovesAnchor(t *testing.T) {
	t.Run("record changed at the provider", func(t *testing.T) {
		s := newStaticApex(t)
		s.editAnchor(s.aN, otherIP4)
		s.pass()
		s.want("A", otherIP4)
	})
	t.Run("DDNS mode and back", func(t *testing.T) {
		s := newStaticApex(t)
		mode := func(m models.DNSMode) {
			updateAgent(t, s.d, s.a, func(a *models.Agent) { a.DNSMode = m })
			s.anchors()
			s.pass()
		}
		s.report(s.a, otherIP4, otherIP6)
		mode(models.DNSModeDDNS)
		s.want("A", otherIP4)
		s.want("AAAA", otherIP6)
		mode(models.DNSModeStatic)
		s.report(s.a, "198.51.100.99", "2001:db8::99")
		s.down()
		s.up()
		s.want("A", otherIP4)
		s.want("AAAA", otherIP6)
	})
	t.Run("agent renamed", func(t *testing.T) {
		s := newStaticApex(t)
		s.report(s.a, otherIP4, otherIP6)
		updateAgent(t, s.d, s.a, func(a *models.Agent) { a.FQDN = "moved." + apexZone })
		s.pass() // no anchor at the new name yet
		s.want("A", apexIP4)
		s.anchors()
		s.pass()
		s.want("A", otherIP4)
		s.want("AAAA", otherIP6)
	})
	t.Run("family deselected and selected again", func(t *testing.T) {
		s := newStaticApex(t)
		s.report(s.a, apexIP4, otherIP6)
		families := func(f models.AnchorFamilies) {
			updateAgent(t, s.d, s.a, func(a *models.Agent) { a.AnchorFamilies = f })
			s.anchors()
			if err := s.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
				t.Fatal(err)
			}
			s.pass()
		}
		families(models.AnchorFamiliesV4)
		s.want("AAAA")
		families(models.AnchorFamiliesBoth)
		s.want("AAAA", otherIP6)
	})
}

// deleteAnchor is the operator deleting the agent's record of one type at the
// provider.
func (s *staticApex) deleteAnchor(typ, name string) {
	s.t.Helper()
	ctx := context.Background()
	recs, err := s.fake.ListRecords(ctx, apexFakeConfig, name, typ)
	if err != nil || len(recs) != 1 {
		s.t.Fatalf("anchor of %s = %+v, %v", name, recs, err)
	}
	if err := s.fake.DeleteRecord(ctx, apexFakeConfig, recs[0].ID); err != nil {
		s.t.Fatal(err)
	}
}

func (s *staticApex) create(typ, name, content string) {
	s.t.Helper()
	if _, err := s.fake.CreateRecord(context.Background(), apexFakeConfig, provider.Record{Type: typ, Name: name, Content: content}); err != nil {
		s.t.Fatal(err)
	}
}

// refused runs enough passes for a lasting problem to be reported and checks
// that the apex kept ip and the domain's DNS error contains msg.
func (s *staticApex) refused(ip, msg string) {
	s.t.Helper()
	for range dnsReadFailureLimit {
		s.pass()
	}
	s.want("A", ip)
	if got := domainDNSError(s.t, s.d, s.dom.ID); !strings.Contains(got, msg) {
		s.t.Fatalf("dns_error = %q, want %q in it", got, msg)
	}
}

// TestApexStaticAnchorGone: a static anchor deleted at the provider is not
// created again; the apex keeps its address, also over a failover.
func TestApexStaticAnchorGone(t *testing.T) {
	t.Run("as created", func(t *testing.T) {
		s := newStaticApex(t)
		s.deleteAnchor("A", s.aN)
		s.report(s.a, otherIP4, apexIP6)
		s.pass()
		s.want("A", apexIP4)
		s.down()
		s.up()
		s.want("A", apexIP4)
	})
	t.Run("moved by the operator before", func(t *testing.T) {
		s := newStaticApex(t)
		s.editAnchor(s.aN, otherIP4)
		s.pass()
		s.want("A", otherIP4)
		s.deleteAnchor("A", s.aN)
		s.pass()
		s.want("A", otherIP4)
		s.down()
		s.up()
		s.want("A", otherIP4)
	})
	t.Run("address unknown", func(t *testing.T) {
		s := newStaticApex(t)
		s.forget(s.b)
		s.deleteAnchor("A", s.bN)
		s.report(s.b, backupIP2, "")
		s.down()
		s.refused(apexIP4, "is gone")
		s.create("A", s.bN, backupIP)
		s.pass()
		s.want("A", backupIP)
	})
}

// TestApexStaticAnchorSeveral: of several addresses at the anchor's name the
// apex keeps the one it has; when none is known, nothing is written.
func TestApexStaticAnchorSeveral(t *testing.T) {
	t.Run("second value added", func(t *testing.T) {
		s := newStaticApex(t)
		s.editAnchor(s.aN, otherIP4)
		s.pass()
		for _, ip := range []string{"198.51.100.5", apexIP4} {
			s.create("A", s.aN, ip)
			s.pass()
			s.want("A", otherIP4)
		}
		if msg := domainDNSError(t, s.d, s.dom.ID); msg != "" {
			t.Fatalf("dns_error = %q", msg)
		}
	})
	t.Run("none known", func(t *testing.T) {
		s := newStaticApex(t)
		s.deleteAnchor("A", s.aN)
		s.create("A", s.aN, "198.51.100.5")
		s.create("A", s.aN, "198.51.100.6")
		s.refused(apexIP4, "several A records")
	})
}

// TestApexStaticOneFamilyUnknown: when only the backup's IPv6 address is not
// known, a failover still moves the A record. No AAAA with the reported address
// is written and the domain names the problem. The AAAA of the agent that is
// down goes, unless the backup's anchor merely could not be read.
func TestApexStaticOneFamilyUnknown(t *testing.T) {
	const backupIP6 = "2001:db8::20"
	// setup gives the backup an IPv6 anchor whose address is not stored.
	setup := func(t *testing.T) *staticApex {
		s := newStaticApex(t)
		s.report(s.b, backupIP, backupIP6)
		s.anchors()
		s.forget(s.b)
		s.report(s.b, backupIP2, otherIP6)
		return s
	}
	// gone leaves the backup's A anchor as the only readable one.
	gone := func(t *testing.T) *staticApex {
		s := setup(t)
		s.deleteAnchor("AAAA", s.bN)
		return s
	}
	failed := func(s *staticApex, msg string) {
		s.t.Helper()
		if got := domainDNSError(s.t, s.d, s.dom.ID); !strings.Contains(got, "AAAA record for "+apexZone) || !strings.Contains(got, msg) {
			s.t.Fatalf("dns_error = %q, want the AAAA record and %q in it", got, msg)
		}
	}
	t.Run("anchor gone", func(t *testing.T) {
		s := gone(t)
		s.down()
		for range 2 {
			s.want("A", backupIP)
			s.want("AAAA")
			failed(s, "is gone")
			s.pass()
		}
		s.create("AAAA", s.bN, backupIP6)
		s.pass()
		s.want("AAAA", backupIP6)
		if msg := domainDNSError(t, s.d, s.dom.ID); msg != "" {
			t.Fatalf("dns_error = %q after the anchor is back", msg)
		}
	})
	t.Run("several records", func(t *testing.T) {
		s := newStaticApex(t)
		s.create("AAAA", s.bN, "2001:db8::5")
		s.create("AAAA", s.bN, "2001:db8::6")
		s.report(s.b, backupIP, otherIP6)
		s.anchors()
		s.down()
		s.want("A", backupIP)
		s.want("AAAA")
		failed(s, "several AAAA records")
		s.up()
		s.want("A", apexIP4)
		s.want("AAAA", apexIP6)
	})
	t.Run("read fails", func(t *testing.T) {
		s := setup(t)
		// The A address is stored, so only the AAAA one needs the read.
		if err := s.d.SetAgentAnchorSeen(s.b, s.bN, "A", s.anchor("A").id, s.anchor("A").content, backupIP); err != nil {
			t.Fatal(err)
		}
		provider.Register(&failListDNS{Provider: s.fake, name: s.bN})
		s.down()
		s.want("A", backupIP)
		s.want("AAAA", apexIP6)
		if msg := domainDNSError(t, s.d, s.dom.ID); msg != "" {
			t.Fatalf("dns_error = %q after a single failed read", msg)
		}
		for range dnsReadFailureLimit {
			s.pass()
		}
		s.want("AAAA", apexIP6)
		failed(s, "cannot read the AAAA record")
		provider.Register(s.fake)
		s.pass()
		s.want("AAAA", backupIP6)
	})
	t.Run("takeover", func(t *testing.T) {
		s := gone(t)
		s.create("A", apexZone, "198.51.100.7")
		s.create("AAAA", apexZone, "2001:db8::7")
		setLastSeen(t, s.d, s.a, s.now.Add(-10*time.Minute))
		plan, err := s.r.PreviewDomainDNSTakeover(context.Background(), s.dom.ID)
		if err != nil {
			t.Fatal(err)
		}
		if plan.Target != backupIP || slices.ContainsFunc(plan.Delete, func(rec models.DNSRecordInfo) bool { return rec.Type == "AAAA" }) {
			t.Fatalf("takeover plan = %+v, want %s and no AAAA deleted", plan, backupIP)
		}
		if _, err := s.r.TakeoverDomainDNS(context.Background(), s.dom.ID, nil); err != nil {
			t.Fatal(err)
		}
		s.want("A", backupIP)
		s.want("AAAA", apexIP6, "2001:db8::7")
		s.pass()
		s.want("A", backupIP)
		s.want("AAAA", "2001:db8::7") // the operator's record stays
		failed(s, "is gone")
	})
}

// anchor returns the backup's stored anchor of one type.
func (s *staticApex) anchor(typ string) storedAnchor {
	s.t.Helper()
	a, err := s.d.GetAgent(s.b)
	if err != nil {
		s.t.Fatal(err)
	}
	return anchorOf(a, typ)
}

// TestApexStaticMovedAnchorUnreadable: after the operator moved the anchor and
// a failover, a failed read does not bring the address NurProxy once wrote back.
func TestApexStaticMovedAnchorUnreadable(t *testing.T) {
	s := newStaticApex(t)
	s.editAnchor(s.aN, otherIP4)
	s.pass()
	s.down()
	s.want("A", backupIP)
	provider.Register(&failListDNS{Provider: s.fake, name: s.aN})
	s.up()
	s.want("A", otherIP4)
}

// TestApexStaticForeignRecord: a record at the static backup's name that
// NurProxy did not adopt is what a CNAME would lead to, so the apex uses it,
// not the reported address.
func TestApexStaticForeignRecord(t *testing.T) {
	setup := func(t *testing.T, typ, content string) (*staticApex, string) {
		s, name := newStaticApex(t), "agent3."+apexZone
		s.create(typ, name, content)
		updateAgent(t, s.d, s.b, func(a *models.Agent) { a.FQDN, a.PublicIP = name, backupIP2 })
		s.anchors()
		if a, err := s.d.GetAgent(s.b); err != nil || a.DNSRecordID != "" || a.DNSError == "" {
			t.Fatalf("agent = %+v, %v, want a conflict and no anchor", a, err)
		}
		return s, name
	}
	t.Run("another address", func(t *testing.T) {
		s, _ := setup(t, "A", backupIP)
		s.down()
		s.want("A", backupIP)
	})
	t.Run("agent reports no address", func(t *testing.T) {
		s, name := setup(t, "A", backupIP)
		updateAgent(t, s.d, s.b, func(a *models.Agent) { a.PublicIP = "" })
		s.down()
		s.want("A", backupIP)
		s.want("AAAA")
		s.up()
		provider.Register(&failListDNS{Provider: s.fake, name: name})
		for range 20 { // failover waits after a gap in the passes, as in up
			s.now = s.now.Add(30 * time.Second)
			setLastSeen(t, s.d, s.a, s.now)
			setLastSeen(t, s.d, s.b, s.now)
			s.pass()
		}
		s.down()
		s.want("A", backupIP) // the address read before
	})
	t.Run("agent reports no address and unreadable", func(t *testing.T) {
		s, name := setup(t, "A", backupIP)
		updateAgent(t, s.d, s.b, func(a *models.Agent) { a.PublicIP = "" })
		provider.Register(&failListDNS{Provider: s.fake, name: name})
		s.down()
		s.want("A", apexIP4)
		s.want("AAAA", apexIP6)
		provider.Register(s.fake)
		s.pass()
		s.want("A", backupIP)
	})
	t.Run("unreadable", func(t *testing.T) {
		s, name := setup(t, "A", backupIP)
		provider.Register(&failListDNS{Provider: s.fake, name: name})
		s.down()
		s.refused(apexIP4, "cannot read the A record")
	})
	t.Run("CNAME", func(t *testing.T) {
		s, _ := setup(t, "CNAME", "host.example.net")
		s.down()
		s.refused(apexIP4, "has a CNAME")
	})
}

// TestApexStaticNoAnchor: with nothing in the DNS to copy, a static agent's
// reported address is used and logged once. While the record is this agent's
// it stays, but after a failover there and back the newly reported one counts.
func TestApexStaticNoAnchor(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	logged := func(ip string, want int) {
		t.Helper()
		if n := strings.Count(out.String(), "using "+ip+", which it reports"); n != want {
			t.Fatalf("%s logged %d times, want %d:\n%s", ip, n, want, out.String())
		}
	}
	t.Run("name outside the agent's zones", func(t *testing.T) {
		s := newStaticApex(t)
		updateAgent(t, s.d, s.a, func(a *models.Agent) { a.FQDN = "agent1.elsewhere.test" })
		s.report(s.a, otherIP4, otherIP6)
		s.pass()
		s.want("A", apexIP4)
		logged(otherIP4, 0)
		s.down()
		s.up()
		s.want("A", otherIP4)
		logged(otherIP4, 1)
	})
	t.Run("anchor not created yet", func(t *testing.T) {
		s := newStaticApex(t)
		updateAgent(t, s.d, s.b, func(a *models.Agent) { a.FQDN, a.PublicIP = "agent3."+apexZone, backupIP2 })
		s.down()
		s.want("A", backupIP2)
		s.pass()
		logged(backupIP2, 1)
	})
}

// TestApexStaticTakeoverUsesAnchor: a takeover right after the failover writes
// the address of the backup's anchor too.
func TestApexStaticTakeoverUsesAnchor(t *testing.T) {
	s := newStaticApex(t)
	ctx := context.Background()
	s.report(s.b, backupIP2, "")
	if _, err := s.fake.CreateRecord(ctx, apexFakeConfig, provider.Record{Type: "A", Name: apexZone, Content: "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	s.down()
	plan, err := s.r.PreviewDomainDNSTakeover(ctx, s.dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Target != backupIP {
		t.Fatalf("takeover target = %s, want %s", plan.Target, backupIP)
	}
	if _, err := s.r.TakeoverDomainDNS(ctx, s.dom.ID, nil); err != nil {
		t.Fatal(err)
	}
	s.want("A", backupIP)
}

// TestApexDDNSBackupFollows: a backup in DDNS mode still brings its reported
// address along.
func TestApexDDNSBackupFollows(t *testing.T) {
	s := newStaticApex(t)
	updateAgent(t, s.d, s.b, func(a *models.Agent) { a.DNSMode, a.PublicIP = models.DNSModeDDNS, backupIP2 })
	s.down()
	s.want("A", backupIP2)
}
