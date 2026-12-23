package reconciler

import (
	"context"
	"log"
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
	// another DNS pass held the lock.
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
	fired map[int64]time.Time
}

// failoverDeadline is the earliest point at which failover.Decide may come
// to a different answer for one domain than at its last evaluation.
type failoverDeadline struct {
	domainID int64
	at       time.Time
}

// runFailoverTimer runs a domain's DNS pass as soon as its failover decision
// can change, instead of waiting for the next reconcile cycle: when the
// active agent's heartbeat runs out (LastSeen + DownAfter), when a pending
// failback has waited FailbackAfter, and when a settle period ends. It stops
// with ctx.
func (r *Reconciler) runFailoverTimer(ctx context.Context) {
	ft := &failoverTimer{fired: make(map[int64]time.Time)}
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

// failoverTimerStep runs the passes that are due at r.clock() and returns how
// long to wait before the next step.
func (r *Reconciler) failoverTimerStep(ft *failoverTimer) time.Duration {
	now := r.clock().UTC()
	deadlines, err := r.failoverDeadlines()
	if err != nil {
		log.Printf("reconciler: failover timer: %v", err)
		return failoverTimerPoll
	}
	wait := failoverTimerPoll
	known := make(map[int64]bool, len(deadlines))
	for _, dl := range deadlines {
		known[dl.domainID] = true
		if !dl.at.After(ft.fired[dl.domainID]) {
			continue
		}
		due := dl.at.Add(failoverTimerSlack)
		if now.Before(due) {
			wait = min(wait, due.Sub(now))
			continue
		}
		if !r.reconcileDomainDNSNow(dl.domainID) {
			// A cycle or another immediate pass holds the DNS lock. The
			// cycle may have evaluated this domain before the deadline, so
			// try again shortly instead of dropping it.
			wait = min(wait, failoverTimerRetry)
			continue
		}
		ft.fired[dl.domainID] = dl.at
	}
	for id := range ft.fired {
		if !known[id] {
			delete(ft.fired, id)
		}
	}
	return wait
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
			out = append(out, failoverDeadline{domainID: dom.ID, at: at})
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
