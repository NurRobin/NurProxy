package reconciler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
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
		if err := f.r.reconcileDeletions(context.Background()); err != nil {
			t.Fatal(err)
		}
		f.r.runDomainDNSPhases(context.Background())
		if err := f.r.reconcileAgentDNS(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := f.r.reconcileAgentAnchorCleanups(context.Background()); err != nil {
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

// rejectingDesec is deSEC with a token policy that forbids new CNAMEs while
// reject is set.
type rejectingDesec struct {
	*desec.Provider
	reject  *bool
	creates *int
}

func (p rejectingDesec) CreateRecord(ctx context.Context, cfg json.RawMessage, rec provider.Record) (string, error) {
	if *p.reject && rec.Type == "CNAME" {
		*p.creates++
		return "", fmt.Errorf("HTTP 403 (attempt %d)", *p.creates)
	}
	return p.Provider.CreateRecord(ctx, cfg, rec)
}

// Domains whose record is rejected again and again use up no more of the daily
// limit than healthy ones, and still get their record at once when the wanted
// state changes or the operator retries.
func TestRepeatedFailuresStayWithinDailyLimit(t *testing.T) {
	f := newDesecFixture(t, 2)
	reject, creates := true, 0
	provider.Register(rejectingDesec{&desec.Provider{}, &reject, &creates})
	f.cycles(t, 4)
	if creates < 6 {
		t.Fatalf("%d creates in the first 4 minutes, want the first failures repeated at once", creates)
	}
	creates = 0
	// Four hours: 2000 a day are 333.
	if n := f.cycles(t, 240) + creates; n > 200 || creates == 0 {
		t.Fatalf("%d requests in 4 hours, %d of them rejected creates, want at most 200 and some", n, creates)
	}

	creates = 0
	updateAgent(t, f.d, f.agent.ID, func(a *models.Agent) { a.FQDN = "edge2." + desecZone })
	f.cycles(t, 1)
	if creates != 2 {
		t.Fatalf("%d creates after a new target, want 2 at once", creates)
	}
	f.cycles(t, 60)
	reject = false
	f.r.ReconcileDomainDNSNow(f.doms[0].ID)
	if got := f.records(t, "d0", "CNAME"); !slices.Equal(got, []string{"edge2." + desecZone + "."}) {
		t.Fatalf("d0 after the operator's retry = %v", got)
	}
	f.cycles(t, 15)
	if got := f.records(t, "d1", "CNAME"); !slices.Equal(got, []string{"edge2." + desecZone + "."}) {
		t.Fatalf("d1 within the check interval = %v", got)
	}
}

// A change that failed may have been made all the same. Going back to the state
// settled before it is a change too and must reach the provider at once.
func TestIdleChecks_backToSettledStateAfterFailure(t *testing.T) {
	var c idleChecks
	loads := []readLoad{{account: "acc", perDay: 1000, reads: 1}}
	now := time.Now()
	due := func(state string) bool {
		now = now.Add(time.Second)
		ok := c.due("agent:a", state, "", loads, now)
		if ok {
			c.request(countRequests(context.Background(), "agent:a"), "acc")
		}
		return ok
	}
	if !due("A") {
		t.Fatal("first pass not due")
	}
	c.settled("agent:a", now)
	if due("A") {
		t.Fatal("settled and unchanged, yet due")
	}
	if !due("B") { // fails: never settled
		t.Fatal("changed state not due")
	}
	if !due("A") {
		t.Fatal("back at A after a failed change to B: not due")
	}
}

// The wait after repeated failures grows up to the check interval; a pass that
// a paused account stopped neither counts nor waits.
func TestIdleChecks_backsOffRepeatedFailures(t *testing.T) {
	var c idleChecks
	loads := []readLoad{{account: "acc", perDay: 144, reads: 1}} // interval 10 min
	now := time.Now()
	var ran []int
	pass := func(minute int, dnsError string, asks bool) {
		if !c.due("domain:1", "want", dnsError, loads, now.Add(time.Duration(minute)*time.Minute)) {
			return
		}
		ran = append(ran, minute)
		if asks {
			c.request(countRequests(context.Background(), "domain:1"), "acc")
		}
	}
	for m := range 40 {
		pass(m, fmt.Sprintf("failed at %d", m), true) // the text always differs
	}
	if want := []int{0, 1, 2, 4, 8, 16, 26, 36}; !slices.Equal(ran, want) {
		t.Fatalf("passes at minutes %v, want %v", ran, want)
	}
	ran = nil
	for m := 46; m < 50; m++ {
		pass(m, "paused", false)
	}
	if want := []int{46, 47, 48, 49}; !slices.Equal(ran, want) {
		t.Fatalf("passes while paused at minutes %v, want %v", ran, want)
	}
}

// brokenDesec is deSEC with calls that fail as long as fail, given the name of
// the call and the record's id or name, returns an error. listed, when set, runs
// after a listing was read and before its caller gets it.
type brokenDesec struct {
	*desec.Provider
	fail   func(op, record string) error
	listed func(name string)
}

func (p brokenDesec) CreateRecord(ctx context.Context, cfg json.RawMessage, rec provider.Record) (string, error) {
	if err := p.fail("create", rec.Name); err != nil {
		return "", err
	}
	return p.Provider.CreateRecord(ctx, cfg, rec)
}

func (p brokenDesec) PatchRecord(ctx context.Context, cfg json.RawMessage, id string, patch provider.RecordPatch) error {
	if err := p.fail("patch", id); err != nil {
		return err
	}
	return p.Provider.PatchRecord(ctx, cfg, id, patch)
}

func (p brokenDesec) DeleteRecord(ctx context.Context, cfg json.RawMessage, id string) error {
	if err := p.fail("delete", id); err != nil {
		return err
	}
	return p.Provider.DeleteRecord(ctx, cfg, id)
}

func (p brokenDesec) GetRecord(ctx context.Context, cfg json.RawMessage, id string) (*provider.Record, error) {
	if err := p.fail("get", id); err != nil {
		return nil, err
	}
	return p.Provider.GetRecord(ctx, cfg, id)
}

func (p brokenDesec) ListRecords(ctx context.Context, cfg json.RawMessage, name, typ string) ([]provider.Record, error) {
	if err := p.fail("list", name); err != nil {
		return nil, err
	}
	recs, err := p.Provider.ListRecords(ctx, cfg, name, typ)
	if p.listed != nil {
		p.listed(name)
	}
	return recs, err
}

// A change that waits while the provider is down or its write limit reached is
// written by the first cycle after that, however long it took. When only writes
// fail, the wait for the next try is a tenth of the outage so far.
func TestPendingChangeIsWrittenRightAfterOutage(t *testing.T) {
	const minutes = 35
	isWrite := func(op string) bool { return op != "get" && op != "list" }
	tests := []struct {
		name string
		// fail is the answer to op while left remains of the outage.
		fail        func(op string, left time.Duration) error
		maxRequests int // at deSEC during the outage
		cycles      int // after it until everything is written
	}{
		{"server error", func(string, time.Duration) error { return &desec.APIError{Status: 503} }, 0, 1},
		{"unreachable", func(string, time.Duration) error {
			return fmt.Errorf("desec: %w", &provider.UnavailableError{Err: errors.New("EOF")})
		}, 0, 1},
		{"server error on writes", func(op string, _ time.Duration) error {
			if isWrite(op) {
				return &desec.APIError{Status: 500}
			}
			return nil
		}, 100, 4},
		// The records are not read again and again while they cannot be written.
		{"write limit", func(op string, left time.Duration) error {
			if isWrite(op) {
				return &desec.APIError{Status: 429, RetryAfter: left}
			}
			return nil
		}, 20, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newDesecFixture(t, 3)
			var until time.Time
			provider.Register(brokenDesec{Provider: &desec.Provider{}, fail: func(op, _ string) error {
				if left := until.Sub(f.now); left > 0 {
					return tc.fail(op, left)
				}
				return nil
			}})
			f.cycles(t, 3)
			updateAgent(t, f.d, f.agent.ID, func(a *models.Agent) { a.PublicIP = "203.0.113.20" })
			moveDomainsTo(t, f, "agent-moved", "moved."+desecZone)
			until = f.now.Add(minutes * time.Minute)
			if n := f.cycles(t, minutes); n > tc.maxRequests {
				t.Errorf("%d requests during the outage, want at most %d", n, tc.maxRequests)
			}
			if got := f.records(t, "d0", "CNAME"); !slices.Equal(got, []string{"edge." + desecZone + "."}) {
				t.Fatalf("d0 during the outage = %v", got)
			}
			f.cycles(t, tc.cycles)
			for _, sub := range []string{"d0", "d1", "d2"} {
				if got := f.records(t, sub, "CNAME"); !slices.Equal(got, []string{"moved." + desecZone + "."}) {
					t.Errorf("%s %d cycles after the outage = %v", sub, tc.cycles, got)
				}
			}
			if got := f.records(t, "edge", "A"); !slices.Equal(got, []string{"203.0.113.20"}) {
				t.Errorf("anchor %d cycles after the outage = %v", tc.cycles, got)
			}
		})
	}
}

// Two hours of server errors use up no more of the daily limits (2000 requests,
// 300 writes, 100 of them per hour) than their share, and what changed during
// them is written soon after.
func TestLongOutageStaysWithinLimits(t *testing.T) {
	const minutes = 120
	t.Run("reads, nothing pending", func(t *testing.T) {
		f := newDesecFixture(t, 10)
		f.cycles(t, 3)
		f.fake.Fail(1<<30, 500)
		n := f.cycles(t, minutes)
		// One a minute, the first with the client's own retries, and one more
		// for each of the 11 records.
		if n > 140 || n < 60 {
			t.Fatalf("%d requests in 2 hours, want 60 to 140", n)
		}
		f.fake.Fail(0, 0)
		moveDomainsTo(t, f, "agent-moved", "moved."+desecZone)
		f.cycles(t, 1)
		for i := range f.doms {
			if got := f.records(t, fmt.Sprintf("d%d", i), "CNAME"); !slices.Equal(got, []string{"moved." + desecZone + "."}) {
				t.Errorf("d%d in the first cycle after the outage = %v", i, got)
			}
		}
	})
	t.Run("writes, changes pending", func(t *testing.T) {
		f := newDesecFixture(t, 10)
		down, calls, writes := false, 0, 0
		provider.Register(brokenDesec{Provider: &desec.Provider{}, fail: func(op, _ string) error {
			calls++
			if op == "get" || op == "list" {
				return nil
			}
			writes++
			if down {
				return &desec.APIError{Status: 500}
			}
			return nil
		}})
		f.cycles(t, 3)
		moveDomainsTo(t, f, "agent-moved", "moved."+desecZone)
		down, calls, writes = true, 0, 0
		f.cycles(t, minutes)
		if writes > 60 || writes < 20 || calls > 250 {
			t.Fatalf("%d calls in 2 hours, %d of them writes, want at most 250 and 20 to 60", calls, writes)
		}
		// The operator does not have to wait for the next try.
		before := writes
		f.r.ReconcileDomainDNSNow(f.doms[7].ID)
		if writes != before+1 {
			t.Fatalf("%d writes on the operator's retry, want 1", writes-before)
		}
		down = false
		f.cycles(t, 11)
		for i := range f.doms {
			if got := f.records(t, fmt.Sprintf("d%d", i), "CNAME"); !slices.Equal(got, []string{"moved." + desecZone + "."}) {
				t.Errorf("d%d after the outage = %v", i, got)
			}
		}
	})
}

// Records that alone answer with a server error neither hold up the others nor
// use up the daily limit.
func TestBrokenRecordHoldsUpNoOther(t *testing.T) {
	for _, broken := range []string{"get", "patch"} {
		t.Run(broken, func(t *testing.T) {
			f := newDesecFixture(t, 5)
			down, failed := false, 0
			provider.Register(brokenDesec{Provider: &desec.Provider{}, fail: func(op, id string) error {
				if down && op == broken && (strings.Contains(id, "d0."+desecZone) || strings.Contains(id, "d1."+desecZone)) {
					failed++
					return &desec.APIError{Status: 500}
				}
				return nil
			}})
			f.cycles(t, 3)
			moveDomainsTo(t, f, "agent-moved", "moved."+desecZone)
			down = true
			f.cycles(t, 4)
			for _, sub := range []string{"d2", "d3", "d4"} {
				if got := f.records(t, sub, "CNAME"); !slices.Equal(got, []string{"moved." + desecZone + "."}) {
					t.Errorf("%s = %v", sub, got)
				}
			}
			if failed == 0 {
				t.Fatal("setup: nothing failed")
			}
			failed = 0
			// Four hours: 2000 a day are 333.
			if n := f.cycles(t, 240) + failed; n > 333 {
				t.Errorf("%d requests in 4 hours, %d of them failed, want at most 333", n, failed)
			}
			down = false
			f.cycles(t, 15)
			for _, sub := range []string{"d0", "d1"} {
				if got := f.records(t, sub, "CNAME"); !slices.Equal(got, []string{"moved." + desecZone + "."}) {
					t.Errorf("%s after it works again = %v", sub, got)
				}
			}
		})
	}
}

// moveDomainsTo moves the fixture's domains to a server of a new agent.
func moveDomainsTo(t *testing.T, f *desecFixture, agentID, fqdn string) {
	t.Helper()
	agent := &models.Agent{ID: agentID, Name: agentID, FQDN: fqdn, Status: models.AgentStatusAdopted, DNSMode: models.DNSModeStatic}
	if err := f.d.CreateAgent(agent); err != nil {
		t.Fatal(err)
	}
	srv := &models.Server{ID: "srv-" + agentID, AgentID: agentID, Name: agentID, Address: "127.0.0.1"}
	if err := f.d.CreateServer(srv); err != nil {
		t.Fatal(err)
	}
	for _, dom := range f.doms {
		got, err := f.d.GetDomain(dom.ID)
		if err != nil {
			t.Fatal(err)
		}
		got.ServerID = srv.ID
		if err := f.d.UpdateDomain(got); err != nil {
			t.Fatal(err)
		}
	}
}

// Deletes that deSEC keeps rejecting, and a released anchor that has to stay
// because a domain's record cannot be moved off it, stay within the daily limit
// too. Once deSEC accepts the change it is made within the check interval, and
// at once when the operator asks where that is possible.
func TestRejectedDeletesStayWithinDailyLimit(t *testing.T) {
	rename := func(sub string) func(*testing.T, *desecFixture) {
		return func(t *testing.T, f *desecFixture) {
			(&renameFixture{d: f.d, dom: f.doms[0]}).update(t, renameTo(sub))
		}
	}
	tests := []struct {
		name   string
		op     string // the call deSEC rejects
		change func(*testing.T, *desecFixture)
		now    func(*desecFixture) // acts at once, nil: nothing does
		sub    string
		typ    string // the record that has to go
	}{
		{"renamed domain", "delete", rename("new"),
			func(f *desecFixture) { f.r.ReconcileDomainDNSNow(f.doms[0].ID) }, "d0", "CNAME"},
		{"deleted domain", "delete", func(t *testing.T, f *desecFixture) {
			if err := f.d.UpdateDomainStatus(f.doms[0].ID, models.DomainStatusDeleting, ""); err != nil {
				t.Fatal(err)
			}
		}, func(f *desecFixture) { f.r.TeardownDomainNow(f.doms[0].ID) }, "d0", "CNAME"},
		{"released anchor", "delete", func(t *testing.T, f *desecFixture) {
			updateAgent(t, f.d, f.agent.ID, func(a *models.Agent) { a.AnchorFamilies = models.AnchorFamiliesV6 })
		}, nil, "edge", "A"},
		{"renamed anchor in use", "patch", func(t *testing.T, f *desecFixture) {
			updateAgent(t, f.d, f.agent.ID, func(a *models.Agent) { a.FQDN = "edge2." + desecZone })
		}, nil, "edge", "A"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newDesecFixture(t, 2)
			f.r.anchorRenameGrace = 0
			reject, rejected := true, 0
			provider.Register(brokenDesec{Provider: &desec.Provider{}, fail: func(op, _ string) error {
				if reject && op == tc.op {
					rejected++
					return &desec.APIError{Status: 403}
				}
				return nil
			}})
			f.cycles(t, 3)
			tc.change(t, f)
			f.cycles(t, 6)
			if rejected < 3 {
				t.Fatalf("%d attempts in the first 6 minutes, want the first ones repeated at once", rejected)
			}
			rejected = 0
			// Four hours: 2000 a day are 333.
			if n := f.cycles(t, 240) + rejected; n > 300 || rejected == 0 {
				t.Fatalf("%d requests in 4 hours, %d of them rejected, want at most 300 and some", n, rejected)
			}
			if f.records(t, tc.sub, tc.typ) == nil {
				t.Fatal("the record is gone although its delete was rejected")
			}
			reject = false
			if tc.now != nil {
				tc.now(f)
			} else {
				f.cycles(t, 25)
			}
			if got := f.records(t, tc.sub, tc.typ); got != nil {
				t.Fatalf("record still there: %v", got)
			}
		})
	}
}

// Retry while a pass is running that has read the records before: they are read
// again although that pass settles afterwards.
func TestRetryDuringRunningPassReadsAgain(t *testing.T) {
	old := immediateDNSPassRetry
	immediateDNSPassRetry = 5 * time.Millisecond
	t.Cleanup(func() { immediateDNSPassRetry = old })
	f := newDesecFixture(t, 1)
	cfg := json.RawMessage(`{"api_token":"tok","zone_id":"` + desecZone + `"}`)
	direct := &desec.Provider{}
	id, err := direct.CreateRecord(context.Background(), cfg, provider.Record{Type: "CNAME", Name: "d0." + desecZone, Content: "elsewhere.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	retried := make(chan struct{})
	var once sync.Once
	provider.Register(brokenDesec{Provider: direct, fail: func(string, string) error { return nil }, listed: func(name string) {
		if name != "d0."+desecZone {
			return
		}
		once.Do(func() {
			if err := direct.DeleteRecord(context.Background(), cfg, id); err != nil {
				t.Error(err)
			}
			go func() {
				defer close(retried)
				f.r.ReconcileDomainDNSNow(f.doms[0].ID)
			}()
			waitFor(t, "the retry to start", func() bool {
				f.r.idle.mu.Lock()
				defer f.r.idle.mu.Unlock()
				return f.r.idle.entries[domainCheckKey(f.doms[0].ID)].forced
			})
		})
	}})
	f.r.runDomainDNSPhases(context.Background())
	<-retried
	if got := f.records(t, "d0", "CNAME"); !slices.Equal(got, []string{"edge." + desecZone + "."}) {
		t.Fatalf("d0 after the retry = %v", got)
	}
}

func TestIdleChecks_forgetDuringRunningPass(t *testing.T) {
	loads := []readLoad{{account: "acc", perDay: 1000, reads: 1}}
	now := time.Now()
	for name, settle := range map[string]func(*idleChecks){
		"settled":             func(c *idleChecks) { c.settled("agent:a", now) },
		"settled by conflict": func(c *idleChecks) { c.settledByConflicts("agent:a", 0, now) },
	} {
		t.Run(name, func(t *testing.T) {
			var c idleChecks
			due := func() bool { return c.due("agent:a", "want", "", loads, now) }
			if !due() {
				t.Fatal("first pass not due")
			}
			c.forget("agent:a")
			settle(&c)
			if !due() {
				t.Fatal("the running pass undid the retry")
			}
			settle(&c)
			if due() {
				t.Fatal("the retry counts more than once")
			}
		})
	}
}

// brokenWrites is a deSEC fixture whose writes have failed for so long that
// NurProxy waits minutes between its tries.
func brokenWrites(t *testing.T) (f *desecFixture, down *bool) {
	t.Helper()
	f, down = newDesecFixture(t, 3), new(bool)
	provider.Register(brokenDesec{Provider: &desec.Provider{}, fail: func(op, _ string) error {
		if *down && op != "get" && op != "list" {
			return &desec.APIError{Status: 500}
		}
		return nil
	}})
	f.cycles(t, 3)
	moveDomainsTo(t, f, "agent-moved", "moved."+desecZone)
	*down = true
	f.cycles(t, 110)
	for range 20 { // to the start of a wait
		for _, o := range f.r.pauses.outages {
			if o.until.Sub(f.now) > 8*time.Minute {
				return f, down
			}
		}
		f.cycles(t, 1)
	}
	t.Fatal("setup: no long wait between writes")
	return nil, nil
}

// TestNewDomainIsTriedDuringOutage: what the operator creates goes to the
// provider at once, however long the wait for repeated writes has become.
func TestNewDomainIsTriedDuringOutage(t *testing.T) {
	f, down := brokenWrites(t)
	create := func(sub string) {
		t.Helper()
		dom := &models.Domain{Subdomain: sub, ZoneID: "zone-desec", ServerID: "srv-1", Port: 8080, SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
		if err := f.d.CreateDomain(dom); err != nil {
			t.Fatal(err)
		}
		f.r.ReconcileDomainDNSNow(dom.ID)
	}
	create("n1") // still down; takes the one extra try of this wait
	*down = false
	create("n2")
	if got := f.records(t, "n2", "CNAME"); len(got) != 1 {
		t.Fatalf("CNAME of the new domain = %v, want it written at once", got)
	}
}

// TestFailOutage: the wait between tries only grows where writes are scarce,
// and outages nobody asked about for long are forgotten.
func TestFailOutage(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, few := range []bool{false, true} {
		var p providerPauses
		now, longest := start, time.Duration(0)
		for now.Sub(start) < 3*time.Hour {
			until, renewed := p.failOutage("a", outagePass{id: "x"}, few, now, "", nil)
			if !renewed {
				t.Fatalf("fewWrites=%v: failure at %s did not renew the wait", few, now)
			}
			longest, now = max(longest, until.Sub(now)), until
		}
		if want := map[bool]time.Duration{false: outageProbeMin, true: outageProbeMax}[few]; longest != want {
			t.Errorf("fewWrites=%v: longest wait %s, want %s", few, longest, want)
		}
		p.failOutage("b", outagePass{id: "x"}, few, now.Add(time.Hour), "", nil)
		if p.inOutage("a") || !p.inOutage("b") {
			t.Errorf("fewWrites=%v: outages = %v, want only b", few, p.outages)
		}
	}
}

// TestIdleChecks_forgetBetweenDueAndRequest: a pass on a provider without a
// limit has no entry, and forget may make one while it runs.
func TestIdleChecks_forgetBetweenDueAndRequest(t *testing.T) {
	var c idleChecks
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	loads := []readLoad{{account: "a", reads: 1}}
	if !c.due("domain:1", "x", "", loads, now) {
		t.Fatal("pass without a limit is not due")
	}
	c.forget("domain:1")
	ctx := countRequests(context.Background(), "domain:1")
	c.request(ctx, "a")
	c.unavailable(ctx, now)
	c.heldByOutage(ctx, "a", now)
	c.failedByOutage(ctx, "a", now, true, nil)
	c.outageOver(ctx, "a")
	c.conflict("domain:1")
	c.settledByConflicts("domain:1", 1, now)
	c.settled("domain:1", now)
	if !c.due("domain:1", "x", "", loads, now) || len(c.entries) != 0 {
		t.Fatalf("entries = %v, want none for a provider without a limit", c.entries)
	}
}

// TestIdleChecks_sparesPassThatDidNotFail: the one pass that may probe during
// the next wait is never one that already failed in this outage.
func TestIdleChecks_sparesPassThatDidNotFail(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	loads := []readLoad{{account: "a", perDay: 1000, reads: 1}}
	for range 50 { // the entries are in a map
		var c idleChecks
		failed := map[string]bool{}
		for _, key := range []string{"domain:0", "domain:1", "domain:2", "domain:3"} {
			if !c.due(key, "x", "", loads, start) {
				t.Fatalf("%s is not due", key)
			}
			ctx := countRequests(context.Background(), key)
			if key != "domain:0" {
				c.heldByOutage(ctx, "a", time.Time{})
			}
			if key < "domain:2" {
				failed[c.outagePass(ctx).id] = true
			}
		}
		until := start.Add(time.Hour)
		c.failedByOutage(countRequests(context.Background(), "domain:0"), "a", until, true, failed)
		for key, e := range c.entries {
			if want := key != "domain:2"; e.heldUntil.Equal(until) != want {
				t.Fatalf("%s held = %v, want %v", key, !want, want)
			}
		}
	}
}
