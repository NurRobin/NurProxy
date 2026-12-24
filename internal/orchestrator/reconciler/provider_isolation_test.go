package reconciler

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// deadDNS is a second DNS provider whose reads never succeed: they block until
// gate is closed, or fail with a timeout at once when gate is nil.
type deadDNS struct {
	*mockDNSProvider
	gate    chan struct{}
	entered chan struct{} // receives once per read, never blocks
	reads   atomic.Int32
	err     error // the read error; nil means a timeout
}

func (p *deadDNS) read() error {
	p.reads.Add(1)
	select {
	case p.entered <- struct{}{}:
	default:
	}
	if p.gate != nil {
		<-p.gate
	}
	if p.err != nil {
		return p.err
	}
	return fmt.Errorf("dead: %w", context.DeadlineExceeded)
}

func (p *deadDNS) GetRecord(context.Context, json.RawMessage, string) (*provider.Record, error) {
	return nil, p.read()
}

func (p *deadDNS) ListRecords(context.Context, json.RawMessage, string, string) ([]provider.Record, error) {
	return nil, p.read()
}

// addDeadProvider registers a deadDNS and adds n domains to a zone on it.
func addDeadProvider(t *testing.T, d *db.DB, n int, gate chan struct{}) (*deadDNS, []*models.Domain) {
	t.Helper()
	return addNamedDeadProvider(t, d, "dead", n, gate)
}

// addNamedDeadProvider is addDeadProvider with the provider's type, which is
// also in the ids it creates.
func addNamedDeadProvider(t *testing.T, d *db.DB, name string, n int, gate chan struct{}) (*deadDNS, []*models.Domain) {
	t.Helper()
	mp := newMockDNSProvider()
	mp.id = name
	dead := &deadDNS{mockDNSProvider: mp, gate: gate, entered: make(chan struct{}, 1)}
	provider.Register(dead)
	if err := d.CreateProvider(&models.Provider{ID: "prov-" + name, Type: name, Name: name, Config: `{"api_token":"x"}`}); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateZone(&models.Zone{ID: "zone-" + name, ProviderID: "prov-" + name, ExternalID: "ext-" + name, Name: name + ".example"}); err != nil {
		t.Fatal(err)
	}
	var doms []*models.Domain
	for i := range n {
		dom := &models.Domain{Subdomain: fmt.Sprintf("d%d", i), ZoneID: "zone-" + name, ServerID: "srv-1", Port: 8080,
			SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
		if err := d.CreateDomain(dom); err != nil {
			t.Fatal(err)
		}
		doms = append(doms, dom)
	}
	return dead, doms
}

// waitFor polls cond, which other goroutines make true, for up to 10 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
	}
}

// While a cycle hangs in two providers that do not answer, each of them is
// asked, and domains at another provider are created by the same cycle, by an API-triggered pass, and fail
// over.
func TestDeadProviderHoldsUpNoOtherProvider(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	dom, primary, backup := setupFailover(t, d)
	start := time.Now().UTC().Truncate(time.Second)
	var late atomic.Bool // the clock moves while the cycle runs
	now := func() time.Time {
		if late.Load() {
			return start.Add(10 * time.Second)
		}
		return start
	}
	r := newFailoverReconciler(d, &start)
	r.clock = now

	// Two of them: one after the other the cycle would never reach the second,
	// whatever the order.
	gate := make(chan struct{})
	dead, _ := addNamedDeadProvider(t, d, "dead", 3, gate)
	dead2, _ := addNamedDeadProvider(t, d, "dead2", 3, gate)
	cycle := make(chan struct{})
	go func() {
		defer close(cycle)
		r.runDomainDNSPhases(context.Background())
	}()
	defer func() { close(gate); <-cycle }()
	waitFor(t, "the cycle to ask both hanging providers", func() bool { return dead.reads.Load() > 0 && dead2.reads.Load() > 0 })

	f := &renameFixture{d: d, mp: mp, r: r, dom: dom}
	waitFor(t, "the cycle to create the healthy provider's record", func() bool {
		got, err := d.GetDomain(dom.ID)
		return err == nil && got.DNSRecordID != ""
	})

	added := &models.Domain{Subdomain: "added", ZoneID: dom.ZoneID, ServerID: dom.ServerID, Port: 8080,
		SSLMode: models.SSLModeAuto, Status: models.DomainStatusPending}
	if err := d.CreateDomain(added); err != nil {
		t.Fatal(err)
	}
	if !r.reconcileDomainDNSNow(added.ID) {
		t.Fatal("the immediate pass was refused while another provider hangs")
	}
	if _, ok := f.recordAt("added.example.com"); !ok {
		t.Fatal("no record for the domain added meanwhile")
	}

	late.Store(true)
	setLastSeen(t, d, primary.ID, now().Add(-121*time.Second))
	setLastSeen(t, d, backup.ID, now())
	r.failoverTimerStep(&failoverTimer{fired: map[int64]time.Time{}})
	if got := cnameContent(t, d, mp, dom.ID); got != backup.FQDN {
		t.Fatalf("CNAME -> %s, want the backup %s", got, backup.FQDN)
	}
}

// The timer's own pass for a domain at a hanging provider does not delay the
// due passes at other providers, neither in the same step nor in later ones.
func TestFailoverTimer_deadProviderDelaysNoOther(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	dom, primary, backup := setupFailover(t, d)
	now := time.Now().UTC().Truncate(time.Second)
	r := newFailoverReconciler(d, &now)
	if err := r.reconcileDNS(context.Background()); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	dead, doms := addDeadProvider(t, d, 1, gate)
	if err := d.AddAgentZone(backup.ID, "zone-dead"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetDomainBackups(doms[0].ID, []string{"srv-2"}, now); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordStandbyApply(doms[0].ID, backup.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	setLastSeen(t, d, primary.ID, now.Add(-121*time.Second))
	setLastSeen(t, d, backup.ID, now)

	var running sync.WaitGroup
	ft := &failoverTimer{fired: map[int64]time.Time{}, async: func(f func()) { running.Go(f) }}
	defer func() { close(gate); running.Wait() }()
	if wait := r.failoverTimerStep(ft); wait > failoverTimerRetry {
		t.Fatalf("wait = %s with passes running, want at most %s", wait, failoverTimerRetry)
	}
	<-dead.entered
	waitFor(t, "the failover at the healthy provider", func() bool { return cnameContent(t, d, mp, dom.ID) == backup.FQDN })
	r.failoverTimerStep(ft)
	if n := dead.reads.Load(); n != 1 {
		t.Fatalf("%d passes started at the hanging provider, want 1", n)
	}
}

// A provider that times out is asked once per cycle, not once per domain, and
// every domain on it still reports the failure.
func TestTimedOutProviderIsAskedOncePerCycle(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	_, _, _, _, dom := setupScenario(t, d)
	now := time.Now().UTC()
	r := newFailoverReconciler(d, &now)
	dead, doms := addDeadProvider(t, d, 8, nil)

	for cycle := int32(1); cycle <= 3; cycle++ {
		r.runDomainDNSPhases(context.Background())
		if n := dead.reads.Load(); n != cycle {
			t.Fatalf("cycle %d: the dead provider was asked %d times in total, want %d", cycle, n, cycle)
		}
		now = now.Add(time.Minute)
	}
	for _, dd := range doms {
		if domainDNSError(t, d, dd.ID) == "" {
			t.Fatalf("domain %s at the dead provider shows no error", dd.Subdomain)
		}
	}
	if cnameContent(t, d, mp, dom.ID) == "" || domainDNSError(t, d, dom.ID) != "" {
		t.Fatal("the healthy provider's domain is affected")
	}

	// An error that is no timeout pauses nothing.
	dead.err = fmt.Errorf("bad gateway")
	before := dead.reads.Load()
	r.runDomainDNSPhases(context.Background())
	if n := dead.reads.Load() - before; n != 8 {
		t.Fatalf("asked %d times after a plain error, want 8", n)
	}
}

type limitError struct{ wait time.Duration }

func (e limitError) Error() string                  { return "limit reached" }
func (e limitError) RetryIn() (time.Duration, bool) { return e.wait, true }

// After a 429 the account is left alone until Retry-After has passed.
func TestRateLimitedAccountIsLeftAlone(t *testing.T) {
	d := testDB(t)
	registerMockProvider(t)
	setupScenario(t, d)
	now := time.Now().UTC()
	r := newFailoverReconciler(d, &now)
	dead, _ := addDeadProvider(t, d, 4, nil)
	dead.err = limitError{10 * time.Minute}
	for range 10 {
		r.runDomainDNSPhases(context.Background())
		now = now.Add(59 * time.Second)
	}
	if n := dead.reads.Load(); n != 1 {
		t.Fatalf("asked %d times within Retry-After, want 1", n)
	}
	now = now.Add(time.Minute)
	r.runDomainDNSPhases(context.Background())
	if n := dead.reads.Load(); n != 2 {
		t.Fatalf("asked %d times after Retry-After, want 2", n)
	}
}

// A write limit stops writes to that zone only: reads and other zones of the
// account go on.
func TestWriteLimitStopsWritesToTheZoneOnly(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	now := time.Now().UTC()
	r := newFailoverReconciler(d, &now)
	p := r.wrapDNS(mp)
	ctx := context.Background()
	zoneA, zoneB := json.RawMessage(`{"api_token":"x","zone_id":"a"}`), json.RawMessage(`{"api_token":"x","zone_id":"b"}`)
	rec := provider.Record{Type: "A", Name: "x.example.com", Content: "203.0.113.1"}

	mp.createErr = limitError{time.Hour}
	if _, err := p.CreateRecord(ctx, zoneA, rec); err == nil {
		t.Fatal("setup: create did not fail")
	}
	mp.createErr = nil
	if _, err := p.CreateRecord(ctx, zoneA, rec); err == nil {
		t.Fatal("write to the limited zone went through")
	}
	if _, err := p.ListRecords(ctx, zoneA, "x.example.com", ""); err != nil {
		t.Fatalf("read of the limited zone: %v", err)
	}
	if _, err := p.CreateRecord(ctx, zoneB, rec); err != nil {
		t.Fatalf("write to another zone: %v", err)
	}
	now = now.Add(time.Hour)
	if _, err := p.CreateRecord(ctx, zoneA, rec); err != nil {
		t.Fatalf("write after the wait: %v", err)
	}
}

// A long gap between two passes of a domain is no orchestrator outage while the
// failover timer kept ticking: the due failover is not held for a settle
// period. Without ticks it is.
func TestFailover_longCycleIsNoOutage(t *testing.T) {
	for _, ticking := range []bool{true, false} {
		t.Run(fmt.Sprintf("ticking=%t", ticking), func(t *testing.T) {
			d := testDB(t)
			mp := registerMockProvider(t)
			dom, primary, backup := setupFailover(t, d)
			now := time.Now().UTC().Truncate(time.Second)
			r := newFailoverReconciler(d, &now)
			r.alive.tick(now)
			r.reconcileDomainDNSByID(context.Background(), dom.ID)
			for range 60 {
				now = now.Add(5 * time.Second)
				if ticking {
					r.alive.tick(now)
				}
			}
			setLastSeen(t, d, primary.ID, now.Add(-121*time.Second))
			setLastSeen(t, d, backup.ID, now)
			r.reconcileDomainDNSByID(context.Background(), dom.ID)
			want := primary.FQDN
			if ticking {
				want = backup.FQDN
			}
			if got := cnameContent(t, d, mp, dom.ID); got != want {
				t.Fatalf("CNAME -> %s, want %s", got, want)
			}
		})
	}
}

// While heartbeats or failover decisions cannot be stored (a full disk), the
// ticks go on, but every last_seen gets old. When writing works again and the
// backup's heartbeat is the first one stored, the domain must not leave a
// primary that was up all along.
func TestFailover_unwritableDatabaseIsAnOutage(t *testing.T) {
	for _, tc := range []struct{ name, table string }{{"heartbeats", "agents"}, {"decisions", "domain_failover"}} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "np.db")
			d, err := db.Open(path, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Close() })
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { raw.Close() })
			exec := func(q string) {
				t.Helper()
				if _, err := raw.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			mp := registerMockProvider(t)
			dom, primary, backup := setupFailover(t, d)
			now := time.Now().UTC().Truncate(time.Second)
			r := newFailoverReconciler(d, &now)
			ft := &failoverTimer{fired: map[int64]time.Time{}}
			setLastSeen(t, d, primary.ID, now)
			setLastSeen(t, d, backup.ID, now)
			r.failoverTimerStep(ft)
			r.reconcileDomainDNSByID(context.Background(), dom.ID)

			exec(`CREATE TRIGGER full_disk BEFORE UPDATE ON ` + tc.table + ` BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
			if tc.table == "agents" {
				if err := d.UpdateAgentHeartbeat(primary.ID, ""); err == nil {
					t.Fatal("setup: the heartbeat was stored")
				}
				for range 60 {
					now = now.Add(5 * time.Second)
					r.failoverTimerStep(&failoverTimer{fired: map[int64]time.Time{dom.ID: now.Add(time.Hour)}})
				}
			} else {
				for range 60 {
					now = now.Add(5 * time.Second)
					r.failoverTimerStep(ft)
				}
			}
			exec(`DROP TRIGGER full_disk`)
			setLastSeen(t, d, backup.ID, now)
			r.reconcileDomainDNSByID(context.Background(), dom.ID)
			if got := cnameContent(t, d, mp, dom.ID); got != primary.FQDN {
				t.Fatalf("CNAME -> %s, want %s held for the settle period", got, primary.FQDN)
			}
		})
	}
}

// slowDeleteDNS holds each delete until release is closed.
type slowDeleteDNS struct {
	*mockDNSProvider
	started chan struct{}
	release chan struct{}
}

func (p *slowDeleteDNS) DeleteRecord(ctx context.Context, cfg json.RawMessage, id string) error {
	close(p.started)
	<-p.release
	return p.mockDNSProvider.DeleteRecord(ctx, cfg, id)
}

// A domain is renamed to a name while the record another domain left there is
// being deleted. It must not take that record back, or it would hold one that
// is gone a moment later.
func TestCleanupAndRenameToTheSameName(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	slow := &slowDeleteDNS{mockDNSProvider: mp, started: make(chan struct{}), release: make(chan struct{})}
	provider.Register(slow)
	_, zone, _, _, dom := setupScenario(t, d)
	r := New(d, newMockAgentClient(), time.Minute)
	ctx := context.Background()
	id := mp.seedRecord(provider.Record{Type: "CNAME", Name: "freed.example.com", Content: "agent1.example.com"})
	if err := d.QueueDomainDNSRecord(db.DomainDNSCleanup{DomainID: 999, FQDN: "freed.example.com", RecordID: id, Owned: true,
		Content: "agent1.example.com", ZoneID: zone.ID, ProviderID: "prov-1", ZoneExternalID: zone.ExternalID}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		if err := r.cleanupDomainDNS(ctx, 0); err != nil {
			t.Error(err)
		}
	})
	<-slow.started
	dom.Subdomain = "freed"
	if err := d.UpdateDomain(dom); err != nil {
		t.Error(err)
	}
	passed := make(chan struct{})
	wg.Go(func() {
		defer close(passed)
		r.reconcileDomainDNSByID(ctx, dom.ID)
	})
	select {
	case <-passed: // only when it does not wait for the delete
	case <-time.After(200 * time.Millisecond):
	}
	close(slow.release)
	wg.Wait()

	got, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mp.getRecord(got.DNSRecordID); !ok {
		t.Fatalf("the domain holds record %q, which is gone at the provider", got.DNSRecordID)
	}
}
