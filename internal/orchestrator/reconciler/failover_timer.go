package reconciler

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/failover"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const (
	// failoverTimerPoll is how often the failover timer re-reads the
	// deadlines, so heartbeats, new backups and settings changes reach it
	// without the cycle.
	failoverTimerPoll = 5 * time.Second
	// failoverTimerRetry is the wait before a due domain is tried again when
	// its DNS lock was held or its provider's passes were still running.
	failoverTimerRetry = time.Second
	// failoverTimerSlack is added to a deadline before it is acted on:
	// failover.Policy.Healthy still counts an agent as up at exactly
	// LastSeen+DownAfter.
	failoverTimerSlack = 10 * time.Millisecond
)

// failoverTimer remembers, per domain, the latest deadline a pass was run
// for, so a domain whose pass does not store a new evaluation (a tunnel that
// is not ready, a deleting domain) is not run again for the same deadline.
type failoverTimer struct {
	mu    sync.Mutex
	fired map[int64]time.Time
	// running are the DNS providers whose due passes are running now.
	running map[string]bool
	// async runs the passes of one provider; nil runs them inline (tests).
	async func(func())
}

// failoverDeadline is the earliest point at which failover.Decide may come
// to a different answer for one domain than at its last evaluation.
type failoverDeadline struct {
	domainID int64
	// providerID is the DNS provider of the domain's zone.
	providerID string
	at         time.Time
}

// runFailoverTimer runs a domain's DNS pass as soon as its failover decision
// can change, instead of waiting for the next reconcile cycle: when the
// active agent's heartbeat runs out (LastSeen + DownAfter), when a pending
// failback has waited FailbackAfter, and when a settle period ends. It stops
// with ctx.
func (r *Reconciler) runFailoverTimer(ctx context.Context) {
	ft := &failoverTimer{fired: make(map[int64]time.Time), async: func(f func()) { go f() }}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			timer.Reset(r.failoverTimerStep(ft))
		}
	}
}

// failoverTimerStep starts the passes that are due at r.clock() and returns how
// long to wait before the next step. The passes of one DNS provider run one
// after the other, apart from those of other providers and from the step, so a
// provider that does not answer delays no other provider's failover.
func (r *Reconciler) failoverTimerStep(ft *failoverTimer) time.Duration {
	now := r.clock().UTC()
	r.alive.storeFailures(r.db.HeartbeatFailures())
	r.alive.tick(now)
	deadlines, err := r.failoverDeadlines()
	if err != nil {
		log.Printf("reconciler: failover timer: %v", err)
		return failoverTimerPoll
	}
	wait := failoverTimerPoll
	due := map[string][]failoverDeadline{}
	known := make(map[int64]bool, len(deadlines))
	ft.mu.Lock()
	for _, dl := range deadlines {
		known[dl.domainID] = true
		if !dl.at.After(ft.fired[dl.domainID]) {
			continue
		}
		at := dl.at.Add(failoverTimerSlack)
		if now.Before(at) {
			wait = min(wait, at.Sub(now))
			continue
		}
		if ft.running[dl.providerID] {
			wait = min(wait, failoverTimerRetry)
			continue
		}
		due[dl.providerID] = append(due[dl.providerID], dl)
	}
	for id := range ft.fired {
		if !known[id] {
			delete(ft.fired, id)
		}
	}
	if ft.running == nil {
		ft.running = map[string]bool{}
	}
	for providerID := range due {
		ft.running[providerID] = true
	}
	ft.mu.Unlock()

	run := ft.async
	if run == nil {
		run = func(f func()) { f() }
	}
	for providerID, dls := range due {
		run(func() { r.runFailoverPasses(ft, providerID, dls) })
	}
	ft.mu.Lock()
	defer ft.mu.Unlock()
	for _, dls := range due {
		for _, dl := range dls {
			if dl.at.After(ft.fired[dl.domainID]) {
				// Still running, or another pass holds the domain's DNS
				// lock. That one may have evaluated the domain before the
				// deadline, so look again shortly instead of dropping it.
				wait = min(wait, failoverTimerRetry)
			}
		}
	}
	return wait
}

// runFailoverPasses runs the due passes of the domains at one DNS provider.
func (r *Reconciler) runFailoverPasses(ft *failoverTimer, providerID string, due []failoverDeadline) {
	defer func() {
		ft.mu.Lock()
		delete(ft.running, providerID)
		ft.mu.Unlock()
	}()
	for _, dl := range due {
		if !r.reconcileDomainDNSNow(dl.domainID) {
			continue
		}
		ft.mu.Lock()
		ft.fired[dl.domainID] = dl.at
		ft.mu.Unlock()
	}
}

// failoverDeadlines returns, for each domain with backups, the earliest
// deadline after its last evaluation at which failover.Decide may decide
// differently. A deadline already behind the last evaluation was seen by
// that pass and is left out; a domain never evaluated counts every deadline.
// Domains without a deadline are left out.
func (r *Reconciler) failoverDeadlines() ([]failoverDeadline, error) {
	doms, err := r.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return nil, err
	}
	if err := r.db.FillDomainFailover(doms); err != nil {
		return nil, err
	}
	states, err := r.db.ListDomainFailoverStates()
	if err != nil {
		return nil, err
	}
	providerOf, err := r.zoneProviders()
	if err != nil {
		return nil, err
	}
	p := r.failoverPolicy()
	var out []failoverDeadline
	for i := range doms {
		dom := &doms[i]
		if len(dom.BackupServerIDs) == 0 || dom.CertOnly || dom.Status == models.DomainStatusDeleting {
			continue
		}
		cands, err := r.db.DomainCandidates(dom)
		if err != nil || len(cands) < 2 {
			// An unresolvable domain is the cycle's to report.
			continue
		}
		if at, ok := nextFailoverDeadline(db.FailoverCandidates(cands), states[dom.ID], p); ok {
			out = append(out, failoverDeadline{domainID: dom.ID, providerID: providerOf[dom.ZoneID], at: at})
		}
	}
	return out, nil
}

// nextFailoverDeadline is the earliest of these that lies after
// st.EvaluatedAt: the active candidate's LastSeen + DownAfter, the pending
// failback's PendingSince + FailbackAfter, the end of the settle period, and,
// while all candidates are down, any eligible candidate's LastSeen.
//
// The last one is an event rather than a deadline: the first heartbeat after
// all-down ends it (and starts a settle period), so it must not wait for the
// cycle. It matters when DownAfter is close to the heartbeat interval: firing
// exactly at the active agent's deadline can catch a backup that beats in
// phase with it just past DownAfter (LastSeen has second precision), and the
// pass records all-down although the backup reports a moment later.
func nextFailoverDeadline(cands []failover.Candidate, st models.DomainFailoverState, p failover.Policy) (time.Time, bool) {
	var best time.Time
	consider := func(at time.Time) {
		if at.IsZero() || (st.EvaluatedAt != nil && !at.After(*st.EvaluatedAt)) {
			return
		}
		if best.IsZero() || at.Before(best) {
			best = at
		}
	}
	active := 0
	if st.ActiveServerID != "" {
		active = -1
		for i := range cands {
			if cands[i].ServerID == st.ActiveServerID {
				active = i
				break
			}
		}
	}
	if active >= 0 && cands[active].LastSeen != nil {
		consider(cands[active].LastSeen.Add(p.DownAfter))
	}
	if p.Failback && st.PendingServerID != "" && st.PendingSince != nil {
		consider(st.PendingSince.Add(p.FailbackAfter))
	}
	if st.AllDown {
		for i := range cands {
			if cands[i].Eligible && cands[i].LastSeen != nil {
				consider(*cands[i].LastSeen)
			}
		}
	}
	if p.Settle > 0 {
		settleFrom := p.StartedAt
		if st.SettleSince != nil && st.SettleSince.After(settleFrom) {
			settleFrom = *st.SettleSince
		}
		if !settleFrom.IsZero() {
			consider(settleFrom.Add(p.Settle))
		}
	}
	return best, !best.IsZero()
}
