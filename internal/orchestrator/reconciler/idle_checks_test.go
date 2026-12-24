package reconciler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/provider/desec"
	"github.com/NurRobin/NurProxy/internal/provider/desec/desectest"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const desecZone = "small.test"

// desecFixture is the real deSEC provider against the fake API: one agent in
// DDNS mode and domains d0..d2 in one zone.
type desecFixture struct {
	d     *db.DB
	fake  *desectest.Fake
	r     *Reconciler
	now   time.Time
	agent *models.Agent
	doms  []*models.Domain
}

func newDesecFixture(t *testing.T, domains int) *desecFixture {
	t.Helper()
	f := &desecFixture{d: testDB(t), fake: desectest.New("tok"), now: time.Now().UTC()}
	f.fake.AddDomain(desecZone, 3600)
	srv := httptest.NewServer(f.fake)
	t.Cleanup(srv.Close)
	t.Setenv(desec.BaseURLEnv, srv.URL+"/api/v1")
	provider.Register(&desec.Provider{})
	registerMockProvider(t)

	_, _, agent, backend, _ := setupScenario(t, f.d)
	f.agent = agent
	if err := f.d.CreateProvider(&models.Provider{ID: "prov-desec", Type: desec.ID, Name: "deSEC", Config: `{"api_token":"tok"}`}); err != nil {
		t.Fatal(err)
	}
	if err := f.d.CreateZone(&models.Zone{ID: "zone-desec", ProviderID: "prov-desec", ExternalID: desecZone, Name: desecZone}); err != nil {
		t.Fatal(err)
	}
	if err := f.d.AddAgentZone(agent.ID, "zone-desec"); err != nil {
		t.Fatal(err)
	}
	updateAgent(t, f.d, agent.ID, func(a *models.Agent) {
		a.FQDN, a.DNSMode, a.PublicIP = "edge."+desecZone, models.DNSModeDDNS, "203.0.113.10"
	})
	for i := range domains {
		dom := &models.Domain{Subdomain: fmt.Sprintf("d%d", i), ZoneID: "zone-desec", ServerID: backend.ID, Port: 8080,
			SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
		if err := f.d.CreateDomain(dom); err != nil {
			t.Fatal(err)
		}
		f.doms = append(f.doms, dom)
	}
	f.r = New(f.d, newMockAgentClient(), time.Minute)
	f.r.clock = func() time.Time { return f.now }
	return f
}

// cycles runs n reconcile cycles' DNS phases one minute apart and returns how
// many requests reached deSEC.
func (f *desecFixture) cycles(t *testing.T, n int) int {
	t.Helper()
	before, _ := f.fake.Requests()
	for range n {
		f.r.runDomainDNSPhases(context.Background())
		if err := f.r.reconcileAgentDNS(context.Background()); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(time.Minute)
	}
	after, _ := f.fake.Requests()
	return after - before
}

func (f *desecFixture) records(t *testing.T, sub, typ string) []string {
	t.Helper()
	set := f.fake.RRset(desecZone, sub, typ)
	if set == nil {
		return nil
	}
	return set.Records
}

// A small idle deSEC account (limit: 2000 requests a day) uses at most about
// half of it; changes of the wanted state still act on the next pass, and drift
// is repaired within the check interval.
func TestIdleReadsStayWithinDesecDailyLimit(t *testing.T) {
	f := newDesecFixture(t, 3)
	f.cycles(t, 3)
	if got := f.records(t, "d0", "CNAME"); !slices.Equal(got, []string{"edge." + desecZone + "."}) {
		t.Fatalf("setup: d0 = %v", got)
	}
	// Four hours: 2000 a day are 333.
	if n := f.cycles(t, 240); n > 170 {
		t.Fatalf("%d requests in 4 idle hours, want at most 170", n)
	} else if n == 0 {
		t.Fatal("drift is not looked for at all")
	}

	// A new address reaches DNS on the next pass.
	updateAgent(t, f.d, f.agent.ID, func(a *models.Agent) { a.PublicIP = "203.0.113.20" })
	f.cycles(t, 1)
	if got := f.records(t, "edge", "A"); !slices.Equal(got, []string{"203.0.113.20"}) {
		t.Fatalf("anchor after an address change = %v", got)
	}
	// So does a new target of the domains.
	updateAgent(t, f.d, f.agent.ID, func(a *models.Agent) { a.FQDN = "edge2." + desecZone })
	f.r.runDomainDNSPhases(context.Background())
	if got := f.records(t, "d1", "CNAME"); !slices.Equal(got, []string{"edge2." + desecZone + "."}) {
		t.Fatalf("d1 after a new target = %v", got)
	}
	f.cycles(t, 5)

	// Somebody changes a record at deSEC.
	p, cfg := &desec.Provider{}, json.RawMessage(`{"api_token":"tok","zone_id":"`+desecZone+`"}`)
	recs, err := p.ListRecords(context.Background(), cfg, "d2."+desecZone, "CNAME")
	if err != nil || len(recs) != 1 {
		t.Fatalf("records = %v, %v", recs, err)
	}
	drift := func() {
		t.Helper()
		other := "elsewhere.example.org"
		if err := p.PatchRecord(context.Background(), cfg, recs[0].ID, provider.RecordPatch{Content: &other}); err != nil {
			t.Fatal(err)
		}
	}
	drift()
	f.cycles(t, 8)
	if domainDNSError(t, f.d, f.doms[2].ID) == "" {
		t.Fatal("a record changed at the provider was not noticed within 8 minutes")
	}
	// The conflict is not read again every minute either, but at once when the
	// operator asks.
	if n := f.cycles(t, 120); n > 90 {
		t.Fatalf("%d requests in 2 hours with a conflict, want at most 90", n)
	}
	if err := p.DeleteRecord(context.Background(), cfg, mustRecordID(t, p, cfg, "d2."+desecZone)); err != nil {
		t.Fatal(err)
	}
	f.r.ReconcileDomainDNSNow(f.doms[2].ID)
	if got := f.records(t, "d2", "CNAME"); !slices.Equal(got, []string{"edge2." + desecZone + "."}) {
		t.Fatalf("d2 after the operator's retry = %v", got)
	}
}

func mustRecordID(t *testing.T, p provider.Provider, cfg json.RawMessage, name string) string {
	t.Helper()
	recs, err := p.ListRecords(context.Background(), cfg, name, "CNAME")
	if err != nil || len(recs) != 1 {
		t.Fatalf("records at %s = %v, %v", name, recs, err)
	}
	return recs[0].ID
}

// A deSEC 429 with a long Retry-After stops every request to the account until
// then, and nothing else.
func TestDesecRetryAfterIsRespected(t *testing.T) {
	f := newDesecFixture(t, 3)
	f.fake.Throttle(1000, 3600)
	if n := f.cycles(t, 30); n != 1 {
		t.Fatalf("%d requests within Retry-After, want 1", n)
	}
	f.fake.Throttle(0, 0)
	f.now = f.now.Add(time.Hour)
	f.cycles(t, 1)
	if f.records(t, "d0", "CNAME") == nil {
		t.Fatal("no record after Retry-After")
	}
}

// An apex domain of a static agent reads the agent's name as well as its own;
// an unchanged one stays within the limit too, and so does a conflict there.
func TestIdleApexReadsStayWithinLimit(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(fmt.Sprintf("conflict=%t", conflict), func(t *testing.T) {
			f := newDesecFixture(t, 0)
			updateAgent(t, f.d, f.agent.ID, func(a *models.Agent) { a.DNSMode = models.DNSModeStatic })
			dom := &models.Domain{Subdomain: "@", ZoneID: "zone-desec", ServerID: "srv-1", Port: 8080, SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
			if err := f.d.CreateDomain(dom); err != nil {
				t.Fatal(err)
			}
			if conflict {
				cfg := json.RawMessage(`{"api_token":"tok","zone_id":"` + desecZone + `"}`)
				if _, err := (&desec.Provider{}).CreateRecord(context.Background(), cfg, provider.Record{Type: "A", Name: desecZone, Content: "198.51.100.9"}); err != nil {
					t.Fatal(err)
				}
			}
			f.cycles(t, 4)
			if got := domainDNSError(t, f.d, dom.ID) != ""; got != conflict {
				t.Fatalf("dns error = %q", domainDNSError(t, f.d, dom.ID))
			}
			if n := f.cycles(t, 240); n > 170 || n == 0 {
				t.Fatalf("%d requests in 4 idle hours, want 1 to 170", n)
			}
		})
	}
}

// Without a daily limit (Cloudflare) every cycle still looks for drift.
func TestUnlimitedProviderIsReadEveryCycle(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, _, _, dom := setupScenario(t, d)
	now := time.Now().UTC()
	r := newFailoverReconciler(d, &now)
	r.runDomainDNSPhases(context.Background())
	got, _ := d.GetDomain(dom.ID)
	for range 3 {
		mp.mu.Lock()
		rec := mp.records[got.DNSRecordID]
		rec.Content = "elsewhere.example.org"
		mp.records[got.DNSRecordID] = rec
		mp.mu.Unlock()
		now = now.Add(time.Minute)
		r.runDomainDNSPhases(context.Background())
		if c := cnameContent(t, d, mp, dom.ID); c != "agent1.example.com" {
			t.Fatalf("drift not fixed by the next cycle: %s", c)
		}
	}
}
