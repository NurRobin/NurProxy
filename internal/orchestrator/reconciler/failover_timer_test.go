package reconciler

import (
	"context"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/failover"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// The timer moves the record when the active agent's heartbeat runs out,
// without a reconcile cycle, and only once per deadline.
func TestFailoverTimer_switchesAtTheDownDeadline(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	dom, primary, backup := setupFailover(t, d)
	now := time.Now().UTC()
	r := newFailoverReconciler(d, &now)
	if err := r.reconcileDNS(context.Background()); err != nil {
		t.Fatal(err)
	}
	ft := &failoverTimer{fired: map[int64]time.Time{}}

	// LastSeen is stored with second precision.
	now = now.Truncate(time.Second)
	// Last heartbeat 100 s ago: down at 90 s + 30 s, so 20 s from now.
	setLastSeen(t, d, primary.ID, now.Add(-100*time.Second))
	setLastSeen(t, d, backup.ID, now)
	if wait := r.failoverTimerStep(ft); wait > failoverTimerPoll {
		t.Fatalf("wait = %s, want at most the poll interval", wait)
	}
	if got := cnameContent(t, d, mp, dom.ID); got != primary.FQDN {
		t.Fatalf("moved before the deadline: %s", got)
	}

	// 16 s later the deadline is 4 s away; the timer waits exactly that long.
	now = now.Add(16 * time.Second)
	if wait := r.failoverTimerStep(ft); wait != 4*time.Second+failoverTimerSlack {
		t.Fatalf("wait = %s, want 4s plus slack", wait)
	}

	now = now.Add(5 * time.Second)
	r.failoverTimerStep(ft)
	if got := cnameContent(t, d, mp, dom.ID); got != backup.FQDN {
		t.Fatalf("after the down deadline CNAME -> %s, want the backup %s", got, backup.FQDN)
	}
	if n := auditCount(t, d, "failover"); n != 1 {
		t.Fatalf("failover audit entries = %d, want 1", n)
	}
	st, _ := d.GetDomainFailover(dom.ID)
	evaluated := *st.EvaluatedAt

	// Nothing left to wait for: no further pass.
	now = now.Add(time.Second)
	r.failoverTimerStep(ft)
	if st, _ := d.GetDomainFailover(dom.ID); !st.EvaluatedAt.Equal(evaluated) {
		t.Fatalf("timer ran another pass without a new deadline: %s -> %s", evaluated, st.EvaluatedAt)
	}
}

// A held DNS lock makes the timer retry shortly instead of dropping the
// deadline until the next cycle.
func TestFailoverTimer_retriesWhileTheDNSLockIsHeld(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	dom, primary, backup := setupFailover(t, d)
	now := time.Now().UTC()
	r := newFailoverReconciler(d, &now)
	if err := r.reconcileDNS(context.Background()); err != nil {
		t.Fatal(err)
	}
	ft := &failoverTimer{fired: map[int64]time.Time{}}
	setLastSeen(t, d, primary.ID, now.Add(-100*time.Second))
	setLastSeen(t, d, backup.ID, now)
	now = now.Add(21 * time.Second)

	r.domainDNSLock(dom.ID).Lock()
	wait := r.failoverTimerStep(ft)
	r.domainDNSLock(dom.ID).Unlock()
	if wait != failoverTimerRetry {
		t.Fatalf("wait with the lock held = %s, want the retry %s", wait, failoverTimerRetry)
	}
	if got := cnameContent(t, d, mp, dom.ID); got != primary.FQDN {
		t.Fatalf("moved while the lock was held: %s", got)
	}

	r.failoverTimerStep(ft)
	if got := cnameContent(t, d, mp, dom.ID); got != backup.FQDN {
		t.Fatalf("after the retry CNAME -> %s, want the backup %s", got, backup.FQDN)
	}
}

// When the timer's down pass finds every candidate down (a backup beating in
// phase with the primary, just past DownAfter), the backup's next heartbeat
// ends all-down at once instead of on the next cycle, and the switch follows
// the settle period that starts then.
func TestFailoverTimer_allDownEndsOnTheNextHeartbeat(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	dom, primary, backup := setupFailover(t, d)
	if err := d.SetSetting("failover_settle", "10"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	r := newFailoverReconciler(d, &now)
	if err := r.reconcileDNS(context.Background()); err != nil {
		t.Fatal(err)
	}
	ft := &failoverTimer{fired: map[int64]time.Time{}}

	now = now.Truncate(time.Second)
	setLastSeen(t, d, primary.ID, now.Add(-100*time.Second))
	setLastSeen(t, d, backup.ID, now.Add(-100*time.Second))
	now = now.Add(21 * time.Second)
	r.failoverTimerStep(ft)
	if st, _ := d.GetDomainFailover(dom.ID); !st.AllDown {
		t.Fatalf("setup: want all-down, got %+v", st)
	}

	// The backup reports a moment later: the timer runs a pass now, which
	// ends all-down and starts the settle period.
	now = now.Add(time.Second)
	setLastSeen(t, d, backup.ID, now)
	now = now.Add(failoverTimerSlack)
	if wait := r.failoverTimerStep(ft); wait > failoverTimerPoll {
		t.Fatalf("wait = %s, want at most the poll interval", wait)
	}
	st, _ := d.GetDomainFailover(dom.ID)
	if st.AllDown || st.SettleSince == nil || !st.SettleSince.Equal(now) {
		t.Fatalf("after the backup's heartbeat: %+v, want all-down ended and settling from %s", st, now)
	}
	if got := cnameContent(t, d, mp, dom.ID); got != primary.FQDN {
		t.Fatalf("switched during the settle period: %s", got)
	}

	now = now.Add(10*time.Second + failoverTimerSlack)
	r.failoverTimerStep(ft)
	if got := cnameContent(t, d, mp, dom.ID); got != backup.FQDN {
		t.Fatalf("after the settle period CNAME -> %s, want the backup %s", got, backup.FQDN)
	}
}

// A pending failback completes when FailbackAfter has passed, not on the
// next cycle.
func TestFailoverTimer_failsBackAtThePendingDeadline(t *testing.T) {
	d := testDB(t)
	mp := registerMockProvider(t)
	dom, primary, backup := setupFailover(t, d)
	if err := d.SetSetting("failover_failback_delay", "60"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	r := newFailoverReconciler(d, &now)
	ctx := context.Background()
	if err := r.reconcileDNS(ctx); err != nil {
		t.Fatal(err)
	}
	setLastSeen(t, d, primary.ID, now.Add(-10*time.Minute))
	if err := r.reconcileDNS(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cnameContent(t, d, mp, dom.ID); got != backup.FQDN {
		t.Fatalf("setup: CNAME -> %s, want the backup", got)
	}

	// The primary is back; a cycle starts the failback delay.
	now = now.Add(time.Second)
	setLastSeen(t, d, primary.ID, now)
	setLastSeen(t, d, backup.ID, now)
	if err := r.reconcileDNS(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := d.GetDomainFailover(dom.ID); st.PendingServerID == "" {
		t.Fatalf("no pending failback: %+v", st)
	}
	ft := &failoverTimer{fired: map[int64]time.Time{}}
	now = now.Add(30 * time.Second)
	setLastSeen(t, d, primary.ID, now)
	setLastSeen(t, d, backup.ID, now)
	r.failoverTimerStep(ft)
	if got := cnameContent(t, d, mp, dom.ID); got != backup.FQDN {
		t.Fatalf("failed back before the delay: %s", got)
	}
	now = now.Add(31 * time.Second)
	r.failoverTimerStep(ft)
	if got := cnameContent(t, d, mp, dom.ID); got != primary.FQDN {
		t.Fatalf("after the failback delay CNAME -> %s, want the primary %s", got, primary.FQDN)
	}
}

func TestNextFailoverDeadline(t *testing.T) {
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(s int) *time.Time { v := base.Add(time.Duration(s) * time.Second); return &v }
	p := failover.Policy{DownAfter: 120 * time.Second, Failback: true, FailbackAfter: 300 * time.Second, Settle: 90 * time.Second}
	cands := func(primarySeen, backupSeen *time.Time) []failover.Candidate {
		return []failover.Candidate{
			{ServerID: "a", Eligible: true, LastSeen: primarySeen},
			{ServerID: "b", Eligible: true, LastSeen: backupSeen},
		}
	}
	tests := []struct {
		name    string
		cands   []failover.Candidate
		st      models.DomainFailoverState
		p       failover.Policy
		want    *time.Time
		wantNil bool
	}{
		{name: "never evaluated: primary down deadline", cands: cands(at(0), at(50)), p: p, want: at(120)},
		{name: "active is the backup", cands: cands(at(0), at(50)), st: models.DomainFailoverState{ActiveServerID: "b", EvaluatedAt: at(10)}, p: p, want: at(170)},
		{name: "deadline already evaluated", cands: cands(at(0), at(0)), st: models.DomainFailoverState{ActiveServerID: "a", EvaluatedAt: at(200)}, p: p, wantNil: true},
		{name: "pending failback is earlier", cands: cands(at(100), at(200)), st: models.DomainFailoverState{ActiveServerID: "b", PendingServerID: "a", PendingSince: at(0), EvaluatedAt: at(250)}, p: p, want: at(300)},
		{name: "failback off ignores pending", cands: cands(at(100), at(250)), st: models.DomainFailoverState{ActiveServerID: "b", PendingServerID: "a", PendingSince: at(0), EvaluatedAt: at(250)}, p: failover.Policy{DownAfter: p.DownAfter, FailbackAfter: p.FailbackAfter}, want: at(370)},
		{name: "settle end", cands: cands(at(0), at(0)), st: models.DomainFailoverState{ActiveServerID: "a", SettleSince: at(100), EvaluatedAt: at(150)}, p: p, want: at(190)},
		{name: "start-up settle end", cands: cands(at(-500), at(0)), st: models.DomainFailoverState{ActiveServerID: "a", EvaluatedAt: at(5)}, p: failover.Policy{DownAfter: p.DownAfter, Settle: p.Settle, StartedAt: base}, want: at(90)},
		{name: "all down: a heartbeat after the evaluation is due", cands: cands(at(0), at(130)), st: models.DomainFailoverState{ActiveServerID: "a", AllDown: true, EvaluatedAt: at(121)}, p: failover.Policy{DownAfter: p.DownAfter}, want: at(130)},
		{name: "all down: heartbeats before the evaluation are not", cands: cands(at(0), at(1)), st: models.DomainFailoverState{ActiveServerID: "a", AllDown: true, EvaluatedAt: at(122)}, p: failover.Policy{DownAfter: p.DownAfter}, wantNil: true},
		{name: "all down: an ineligible candidate does not count", cands: []failover.Candidate{{ServerID: "a", Eligible: true, LastSeen: at(0)}, {ServerID: "b", LastSeen: at(130)}}, st: models.DomainFailoverState{ActiveServerID: "a", AllDown: true, EvaluatedAt: at(121)}, p: failover.Policy{DownAfter: p.DownAfter}, wantNil: true},
		{name: "active no longer a candidate", cands: cands(at(0), at(0)), st: models.DomainFailoverState{ActiveServerID: "gone", EvaluatedAt: at(1)}, p: failover.Policy{DownAfter: p.DownAfter}, wantNil: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := nextFailoverDeadline(tt.cands, tt.st, tt.p)
			if tt.wantNil {
				if ok {
					t.Fatalf("deadline %s, want none", got)
				}
				return
			}
			if !ok || !got.Equal(*tt.want) {
				t.Fatalf("deadline %s (%v), want %s", got, ok, tt.want)
			}
		})
	}
}
