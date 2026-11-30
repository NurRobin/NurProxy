package reconciler

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestNeedPush(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	const every = 30 * time.Minute
	// healthy is an agent that runs "r1", pushed 10 min ago, reported 10 s ago.
	healthy := agentSync{
		revisions: true, reportAt: now.Add(-10 * time.Second), reportedRev: "r1",
		pushedRev: "r1", pushedAt: now.Add(-10 * time.Minute),
	}
	with := func(f func(*agentSync)) agentSync {
		st := healthy
		f(&st)
		return st
	}
	cases := []struct {
		name string
		st   agentSync
		in   pushInput
		want bool
	}{
		{"healthy idle agent", healthy, pushInput{desiredRev: "r1"}, false},
		{"switch off: interval 0", healthy, pushInput{desiredRev: "r1", resyncEvery: -1}, true},
		{"a: agent without the feature", with(func(s *agentSync) { s.revisions = false }), pushInput{desiredRev: "r1"}, true},
		{"a: no report for 2 min", with(func(s *agentSync) { s.reportAt = now.Add(-3 * time.Minute) }), pushInput{desiredRev: "r1"}, true},
		{"b: desired state changed", healthy, pushInput{desiredRev: "r2"}, true},
		{"b: agent restarted, reports none", with(func(s *agentSync) { s.reportedRev = "" }), pushInput{desiredRev: "r1"}, true},
		{"b: changed while a push settles", with(func(s *agentSync) { s.pushedAt = now.Add(-20 * time.Second) }), pushInput{desiredRev: "r2"}, true},
		{"b: waits while a push settles", with(func(s *agentSync) { s.pushedRev, s.pushedAt = "r2", now.Add(-20*time.Second) }), pushInput{desiredRev: "r2"}, false},
		{"b: clean ACK newer than the beat confirms", with(func(s *agentSync) {
			s.pushedRev, s.pushedAt = "r2", now.Add(-time.Minute)
			s.ackedRev, s.ackClean, s.ackedAt = "r2", true, now.Add(-50*time.Second)
			s.reportAt = now.Add(-55 * time.Second)
		}), pushInput{desiredRev: "r2"}, false},
		{"b: failed ACK does not confirm", with(func(s *agentSync) {
			s.ackedRev, s.ackClean, s.ackedAt = "r2", false, now.Add(-5*time.Second)
		}), pushInput{desiredRev: "r2"}, true},
		{"c: agent asks for resync", with(func(s *agentSync) { s.resync = true }), pushInput{desiredRev: "r1"}, true},
		{"c: resync waits while a push settles", with(func(s *agentSync) { s.resync, s.pushedAt = true, now.Add(-10*time.Second) }), pushInput{desiredRev: "r1"}, false},
		{"d: dirty", with(func(s *agentSync) { s.dirty = true }), pushInput{desiredRev: "r1"}, true},
		{"d: dirty even while settling", with(func(s *agentSync) { s.dirty, s.pushedAt = true, now.Add(-time.Second) }), pushInput{desiredRev: "r1"}, true},
		{"e: route not healthy", healthy, pushInput{desiredRev: "r1", unhealthy: true}, true},
		{"e: not healthy even while settling", with(func(s *agentSync) { s.pushedAt = now.Add(-time.Second) }), pushInput{desiredRev: "r1", unhealthy: true}, true},
		{"f: no push for the interval", with(func(s *agentSync) { s.pushedAt = now.Add(-every) }), pushInput{desiredRev: "r1"}, true},
		{"f: never pushed", with(func(s *agentSync) { s.pushedAt = time.Time{} }), pushInput{desiredRev: "r1"}, true},
		{"backoff holds e", with(func(s *agentSync) {
			s.failStreak, s.failRev, s.retryAt = 2, "r1", now.Add(time.Minute)
		}), pushInput{desiredRev: "r1", unhealthy: true}, false},
		{"backoff holds b and c", with(func(s *agentSync) {
			s.failStreak, s.failRev, s.retryAt = 1, "r1", now.Add(time.Minute)
			s.reportedRev, s.resync = "", true
		}), pushInput{desiredRev: "r1"}, false},
		{"backoff over", with(func(s *agentSync) {
			s.failStreak, s.failRev, s.retryAt = 3, "r1", now.Add(-time.Second)
		}), pushInput{desiredRev: "r1", unhealthy: true}, true},
		{"backoff only for the failed revision", with(func(s *agentSync) {
			s.failStreak, s.failRev, s.retryAt = 3, "r1", now.Add(time.Hour)
		}), pushInput{desiredRev: "r2"}, true},
		{"backoff does not hold dirty", with(func(s *agentSync) {
			s.failStreak, s.failRev, s.retryAt, s.dirty = 3, "r1", now.Add(time.Hour), true
		}), pushInput{desiredRev: "r1"}, true},
		{"backoff does not hold the full sync", with(func(s *agentSync) {
			s.failStreak, s.failRev, s.retryAt, s.pushedAt = 3, "r1", now.Add(time.Hour), now.Add(-every)
		}), pushInput{desiredRev: "r1"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in
			in.now = now
			if in.resyncEvery == 0 {
				in.resyncEvery = every
			}
			if got, why := needPush(tc.st, in); got != tc.want {
				t.Fatalf("needPush = %v (%s), want %v", got, why, tc.want)
			}
		})
	}
}

func TestFailBackoff(t *testing.T) {
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want {
		if got := failBackoff(i + 1); got != w {
			t.Errorf("failBackoff(%d) = %s, want %s", i+1, got, w)
		}
	}
}

// revHub is a connected hub that records each push with its revision.
type revHub struct {
	*goldenHub
	mu   sync.Mutex
	revs []string
}

func (h *revHub) PublishIntentSetRev(agentID string, set proxymodel.IntentSet, rev string) bool {
	h.mu.Lock()
	h.revs = append(h.revs, rev)
	h.mu.Unlock()
	return h.PublishIntentSet(agentID, set)
}

func (h *revHub) PublishManagedIntentSetRev(agentID string, env helperprotocol.ManagedIntentSetEnvelope, rev string) bool {
	h.mu.Lock()
	h.revs = append(h.revs, rev)
	h.mu.Unlock()
	return h.PublishManagedIntentSet(agentID, env)
}

func (h *revHub) pushes() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.revs...)
}

// gateRig is a reconciler with one active domain on a connected agent and a
// clock the test moves.
type gateRig struct {
	t     *testing.T
	r     *Reconciler
	hub   *revHub
	agent *models.Agent
	dom   *models.Domain
	now   time.Time
}

func newGateRig(t *testing.T) *gateRig {
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)
	if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusActive, ""); err != nil {
		t.Fatal(err)
	}
	g := &gateRig{t: t, agent: agent, dom: dom, now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	g.hub = &revHub{goldenHub: newGoldenHub(agent.ID)}
	g.r = New(d, newMockAgentClient(), time.Minute)
	g.r.SetHub(g.hub)
	g.r.clock = func() time.Time { return g.now }
	return g
}

func (g *gateRig) cycle() {
	g.t.Helper()
	if err := g.r.reconcileRoutes(context.Background(), g.agent); err != nil {
		g.t.Fatal(err)
	}
}

func (g *gateRig) beat(rev string, resync bool) {
	g.r.NoteAgentSync(g.agent.ID, models.AgentSyncReport{
		Features: []string{models.AgentFeatureDesiredRevision}, AppliedRevision: rev, Resync: resync, ResyncReason: "test",
	})
}

func (g *gateRig) expectPushes(n int, step string) {
	g.t.Helper()
	if got := len(g.hub.pushes()); got != n {
		g.t.Fatalf("%s: %d pushes so far, want %d", step, got, n)
	}
}

// The reconcile cycle pushes an agent that reports revisions only when
// needPush says so, and the switch restores a push every cycle.
func TestCycleGate(t *testing.T) {
	g := newGateRig(t)
	g.cycle() // no report yet: pushed as before
	g.expectPushes(1, "first cycle")
	rev := g.hub.pushes()[0]
	if rev == "" {
		t.Fatal("push carried no revision")
	}

	g.now = g.now.Add(5 * time.Second)
	g.beat(rev, false)
	for i := range 5 {
		g.now = g.now.Add(time.Minute)
		g.beat(rev, false)
		g.cycle()
		g.expectPushes(1, "idle cycle "+string(rune('1'+i)))
	}
	if at := g.r.RoutesConfirmedAt(g.agent.ID); !at.Equal(g.now) {
		t.Fatalf("RoutesConfirmedAt = %s, want the last beat %s", at, g.now)
	}

	// b: the agent lost its state (restart) and reports none.
	g.now = g.now.Add(time.Minute)
	g.beat("", false) // pushes at once, no cycle needed
	g.expectPushes(2, "agent reports no revision")
	if got := g.hub.pushes()[1]; got != rev {
		t.Fatalf("unchanged desired state got revision %q, want %q", got, rev)
	}
	g.now = g.now.Add(time.Minute)
	g.beat(rev, false)
	g.cycle()
	g.expectPushes(2, "agent caught up")

	// c: resync request.
	g.now = g.now.Add(time.Minute)
	g.beat(rev, true)
	g.expectPushes(3, "resync")
	g.beat(rev, true) // settling: the agent has not applied it yet
	g.cycle()
	g.expectPushes(3, "resync settling")
	g.now = g.now.Add(time.Minute)
	g.beat(rev, false)

	// e: a domain not active is pushed every cycle.
	if err := g.r.db.UpdateDomainStatus(g.dom.ID, models.DomainStatusDegraded, "waiting for cert"); err != nil {
		t.Fatal(err)
	}
	g.cycle()
	g.now = g.now.Add(time.Minute)
	g.cycle()
	g.expectPushes(5, "degraded domain")
	if err := g.r.db.UpdateDomainStatus(g.dom.ID, models.DomainStatusActive, ""); err != nil {
		t.Fatal(err)
	}
	g.now = g.now.Add(time.Minute)
	g.beat(rev, false)
	g.cycle()
	g.expectPushes(5, "active again")

	// b: a change the cycle finds by itself (no PushAgentRoutes).
	g.dom.Port, g.dom.Status = 9090, models.DomainStatusActive
	if err := g.r.db.UpdateDomain(g.dom); err != nil {
		t.Fatal(err)
	}
	g.cycle()
	g.expectPushes(6, "desired state changed")
	newRev := g.hub.pushes()[5]
	if newRev == rev {
		t.Fatal("changed desired state kept its revision")
	}
	g.now = g.now.Add(time.Minute)
	g.beat(newRev, false)

	// f: the periodic full sync.
	g.now = g.now.Add(defaultRouteResyncInterval)
	g.beat(newRev, false)
	g.cycle()
	g.expectPushes(7, "periodic full sync")

	// d: drift transition or operator push.
	g.now = g.now.Add(time.Minute)
	g.beat(newRev, false)
	g.r.MarkAgentDirty(g.agent.ID)
	g.cycle()
	g.expectPushes(8, "dirty")
	g.now = g.now.Add(time.Minute)
	g.beat(newRev, false)
	g.cycle()
	g.expectPushes(8, "dirty cleared by the push")

	// Switch: route_resync_interval at or below reconciler_interval.
	for _, v := range []string{"0", "60"} {
		if err := g.r.db.SetSetting("route_resync_interval", v); err != nil {
			t.Fatal(err)
		}
		before := len(g.hub.pushes())
		g.cycle()
		g.cycle()
		g.expectPushes(before+2, "route_resync_interval="+v)
	}
	if err := g.r.db.SetSetting("route_resync_interval", "300"); err != nil {
		t.Fatal(err)
	}
	before := len(g.hub.pushes())
	g.now = g.now.Add(time.Minute)
	g.beat(newRev, false)
	g.cycle()
	g.expectPushes(before, "route_resync_interval=300, idle")
	g.now = g.now.Add(5 * time.Minute)
	g.beat(newRev, false)
	g.cycle()
	g.expectPushes(before+1, "route_resync_interval=300 elapsed")

	// a: an agent that stops announcing the feature is pushed every cycle.
	g.r.NoteAgentSync(g.agent.ID, models.AgentSyncReport{AppliedRevision: newRev})
	before = len(g.hub.pushes())
	g.cycle()
	g.cycle()
	g.expectPushes(before+2, "agent without the feature")
}

// A desired state that keeps failing the same way is pushed after 1, 2, 4 …
// minutes instead of every cycle; a change or an operator push resets it.
func TestCycleGateBacksOffRepeatedFailure(t *testing.T) {
	g := newGateRig(t)
	if err := g.r.db.UpdateDomainStatus(g.dom.ID, models.DomainStatusError, "apply failed"); err != nil {
		t.Fatal(err)
	}
	g.cycle()
	rev := g.hub.pushes()[0]
	fail := proxymodel.ApplyAck{Revision: rev, Reports: []proxymodel.ArtifactReport{{ArtifactID: "dom-1", Error: "nginx -t failed"}}}
	g.r.NoteRoutesAck(g.agent.ID, fail)
	g.beat("", false)

	pushesAt := []int{}
	for minute := 1; minute <= 8; minute++ {
		g.now = g.now.Add(time.Minute)
		g.beat("", false)
		before := len(g.hub.pushes())
		g.cycle()
		if len(g.hub.pushes()) > before {
			pushesAt = append(pushesAt, minute)
			g.r.NoteRoutesAck(g.agent.ID, fail)
		}
	}
	// ACK at 0 → retry at 1; ACK at 1 → 2 min → 3; ACK at 3 → 4 min → 7.
	want := []int{1, 3, 7}
	if len(pushesAt) != len(want) {
		t.Fatalf("pushed at minutes %v, want %v", pushesAt, want)
	}
	for i := range want {
		if pushesAt[i] != want[i] {
			t.Fatalf("pushed at minutes %v, want %v", pushesAt, want)
		}
	}

	// "Retry" in the dashboard pushes through PushAgentRoutes: it goes out and
	// ends the backoff.
	before := len(g.hub.pushes())
	if err := g.r.PushAgentRoutes(g.agent.ID); err != nil {
		t.Fatal(err)
	}
	g.expectPushes(before+1, "operator retry")
	g.now = g.now.Add(time.Second)
	g.cycle()
	g.expectPushes(before+2, "backoff reset")
}

// The revision is stable for an unchanged desired state and moves with the
// certificate content.
func TestDesiredRevisionStable(t *testing.T) {
	g := newGateRig(t)
	host := "app.example.com"
	if err := g.r.db.UpsertCertificate(&models.Certificate{ID: "c-1", Host: host, Names: []string{host}, CertPEM: "C1", KeyPEM: "K1"}); err != nil {
		t.Fatal(err)
	}
	revision := func() string {
		t.Helper()
		snap, err := g.r.db.LoadAgentPushSnapshot(g.agent.ID)
		if err != nil {
			t.Fatal(err)
		}
		b := buildDesired(g.agent, snap, g.now)
		rev, err := g.r.desiredRevision(g.agent, snap, b, g.now)
		if err != nil {
			t.Fatal(err)
		}
		return rev
	}
	first := revision()
	for range 100 {
		if got := revision(); got != first {
			t.Fatalf("revision changed without a change: %s vs %s", got, first)
		}
	}
	// The push carries the same revision the cycle computes.
	if err := g.r.PushAgentRoutes(g.agent.ID); err != nil {
		t.Fatal(err)
	}
	if got := g.hub.pushes()[0]; got != first {
		t.Fatalf("push revision %s, cycle revision %s", got, first)
	}
	if err := g.r.db.UpsertCertificate(&models.Certificate{ID: "c-1", Host: host, Names: []string{host}, CertPEM: "C2", KeyPEM: "K1"}); err != nil {
		t.Fatal(err)
	}
	if revision() == first {
		t.Fatal("renewed certificate kept the revision")
	}
}
