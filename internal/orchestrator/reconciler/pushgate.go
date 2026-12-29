package reconciler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// Push on change. An agent that announces models.AgentFeatureDesiredRevision
// reports in every heartbeat which desired state it applied last (its
// revision) and asks for a resync when it sees local divergence. The cycle
// then pushes such an agent only when needPush says so, instead of every
// reconcile cycle.
const (
	// defaultRouteResyncInterval is the full sync every agent gets even when
	// nothing changed (route_resync_interval).
	defaultRouteResyncInterval = 30 * time.Minute
	// pushSettle is how long after a push a heartbeat may still show the
	// state before it: an apply takes a while and a beat may have been on its
	// way already.
	pushSettle = 45 * time.Second
	// syncReportTTL is how long a heartbeat's revision report counts. An
	// agent without a fresh one is pushed every cycle, as before revisions.
	syncReportTTL = 2 * time.Minute
	// failBackoffBase and failBackoffMax bound the wait before an unchanged
	// desired state that failed with the same error is pushed again.
	failBackoffBase = time.Minute
	failBackoffMax  = 15 * time.Minute
)

// agentSync is what the orchestrator knows about one agent's applied desired
// state. It lives in memory only: after a restart the stream reconnect fills
// it from the revision the agent names (NoteStreamRevision) or pushes the
// agent, and the next heartbeat completes it.
type agentSync struct {
	// From the heartbeat.
	reportAt     time.Time
	revisions    bool // the agent announced desired_revision
	reportedRev  string
	resync       bool
	resyncReason string
	// resyncAt is when the agent started asking for the current resync.
	resyncAt time.Time

	desiredRev string // the revision last computed for the agent
	pushedRev  string // the revision of the last published push
	pushedAt   time.Time

	// From the apply-ACK.
	ackedRev string
	ackedAt  time.Time
	ackClean bool

	// Backoff for a desired state that keeps failing the same way. failAt
	// is the last failed ACK. failHealth is the route health signature the
	// first cycle after that ACK saw (failHealthKnown): a cycle that sees
	// another one has a reason to push beyond the known failure.
	failRev, failSig string
	failStreak       int
	failAt, retryAt  time.Time
	failHealth       string
	failHealthKnown  bool

	// dirty asks for a push regardless of revisions: an operator action or a
	// drift transition.
	dirty bool
	// confirmedAt is when the agent last showed it runs desiredRev.
	confirmedAt time.Time
}

// syncTracker holds agentSync per agent.
type syncTracker struct {
	mu     sync.Mutex
	agents map[string]*agentSync
}

func (t *syncTracker) with(agentID string, fn func(st *agentSync)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.agents == nil {
		t.agents = map[string]*agentSync{}
	}
	st := t.agents[agentID]
	if st == nil {
		st = &agentSync{}
		t.agents[agentID] = st
	}
	fn(st)
}

// retain forgets the agents not in ids (deleted ones).
func (t *syncTracker) retain(ids map[string]struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id := range t.agents {
		if _, ok := ids[id]; !ok {
			delete(t.agents, id)
		}
	}
}

func (t *syncTracker) get(agentID string) agentSync {
	var out agentSync
	t.with(agentID, func(st *agentSync) { out = *st })
	return out
}

// pushInput is what a cycle knows when it asks needPush.
type pushInput struct {
	now        time.Time
	desiredRev string
	// unhealthy: a domain of the agent is not active or one of its route
	// artifacts is applying or failed, or the cycle just changed a status.
	unhealthy bool
	// healthSig is healthSignature of the agent's routes this cycle.
	healthSig string
	// resyncEvery is the full sync interval; zero or less pushes every
	// cycle (route_resync_interval at or below reconciler_interval).
	resyncEvery time.Duration
}

// needPush decides whether a reconcile cycle pushes an agent, and why.
//
//	a) the agent sent no fresh revision report (it predates the feature,
//	   or has not beaten since the orchestrator started)
//	b) the desired state changed since the last push, or the agent's
//	   reported revision is not the desired one
//	c) it asked for a resync
//	d) dirty
//	e) not every route is healthy (as before revisions)
//	f) no push for resyncEvery
//
// While the desired state that failed backs off, b and e wait unless the
// route health moved away from what the failed ACK left (another domain went
// pending, the failing one recovered), and c waits unless the agent started
// asking after that ACK. A report that differs and c also wait pushSettle
// after a push for its answer.
func needPush(st agentSync, in pushInput) (bool, string) {
	switch {
	case in.resyncEvery <= 0:
		return true, "every cycle"
	case !st.revisions || in.now.Sub(st.reportAt) > syncReportTTL:
		return true, "no revision report"
	case st.dirty:
		return true, "changed"
	case st.pushedAt.IsZero() || in.now.Sub(st.pushedAt) >= in.resyncEvery:
		return true, "periodic full sync"
	}
	settled := in.now.Sub(st.pushedAt) >= pushSettle
	backoff := backingOff(st, in.now, in.desiredRev)
	if st.resync && settled && (!backoff || st.resyncAt.After(st.failAt)) {
		return true, "agent asked for resync: " + st.resyncReason
	}
	if backoff {
		if st.failHealthKnown && in.healthSig != st.failHealth {
			return true, healthChanged
		}
		return false, "backing off"
	}
	if in.unhealthy {
		return true, "not all routes healthy"
	}
	if st.pushedRev != "" && in.desiredRev != st.pushedRev {
		// Changed since the last push without anyone asking for a push
		// (detection landed, a time-based certificate choice).
		return true, "desired state changed"
	}
	if !settled {
		return false, "push settling"
	}
	if !confirmed(st, in.desiredRev) {
		return true, "agent runs another revision"
	}
	return false, ""
}

// healthChanged is needPush's reason when the route health moved during a
// backoff.
const healthChanged = "route health changed during backoff"

// backingOff reports whether desiredRev is the revision that failed and its
// retry is not due yet.
func backingOff(st agentSync, now time.Time, desiredRev string) bool {
	return st.failStreak > 0 && st.failRev == desiredRev && now.Before(st.retryAt)
}

// confirmed reports whether the agent showed it runs rev: in its last
// heartbeat, or in a clean ACK newer than that heartbeat.
func confirmed(st agentSync, rev string) bool {
	if rev == "" {
		return false
	}
	return st.reportedRev == rev || (st.ackClean && st.ackedRev == rev && st.ackedAt.After(st.reportAt))
}

// routeResyncInterval reads route_resync_interval (seconds). A value at or
// below the reconcile interval, or 0, returns 0: push every cycle.
func (r *Reconciler) routeResyncInterval() time.Duration {
	every := defaultRouteResyncInterval
	if v, err := r.db.GetSetting("route_resync_interval"); err == nil && v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
			every = time.Duration(secs) * time.Second
		}
	}
	if every <= r.currentInterval() {
		return 0
	}
	return every
}

// cycleWantsPush is the reconcile cycle's push decision for a connected
// agent. For an agent with revisions it builds the desired state to compute
// its revision; the status changes the build finds are stored as on a push.
func (r *Reconciler) cycleWantsPush(agent *models.Agent) bool {
	now := r.clock()
	every := r.routeResyncInterval()
	st := r.sync.get(agent.ID)
	if every <= 0 || !st.revisions || now.Sub(st.reportAt) > syncReportTTL {
		return true
	}
	snap, err := r.db.LoadAgentPushSnapshot(agent.ID)
	if err != nil {
		log.Printf("reconciler: loading desired state of agent %s: %v", agent.ID, err)
		return true
	}
	b := buildDesired(agent, snap, now)
	r.applyDesiredWrites(b.writes)
	rev, err := r.desiredRevision(agent, snap, b, now)
	if err != nil {
		log.Printf("reconciler: revision of agent %s: %v", agent.ID, err)
		return true
	}
	health := healthSignature(snap, b.writes)
	var push bool
	var why string
	r.sync.with(agent.ID, func(st *agentSync) {
		st.desiredRev = rev
		if confirmed(*st, rev) && st.reportedRev == rev {
			st.confirmedAt = st.reportAt
		}
		if st.failStreak > 0 && !st.failHealthKnown {
			st.failHealth, st.failHealthKnown = health, true
		}
		push, why = needPush(*st, pushInput{now: now, desiredRev: rev, unhealthy: len(b.writes) > 0 || unhealthy(snap), healthSig: health, resyncEvery: every})
		if why == healthChanged {
			// Push once for this health, not every cycle until the ACK.
			st.failHealth = health
		}
	})
	// Routine reasons stay quiet; these are rare and worth a line.
	if push && (strings.HasPrefix(why, "agent asked for resync") || why == "agent runs another revision" || why == healthChanged) {
		log.Printf("reconciler: pushing agent %s: %s (reported %q, desired %q)", agent.ID, why, st.reportedRev, rev)
	}
	return push
}

// unhealthy reports whether a domain of the snapshot is not active or one of
// its route artifacts waits for or failed its apply. Until that clears the
// agent is pushed every cycle, as before revisions: some states only move on
// the next apply-ACK.
func unhealthy(snap *db.AgentPushSnapshot) bool {
	for i := range snap.Domains {
		if snap.Domains[i].Status != models.DomainStatusActive {
			return true
		}
	}
	for i := range snap.Standby {
		if snap.Standby[i].Domain.Status != models.DomainStatusActive {
			return true
		}
	}
	for _, a := range snap.Artifacts {
		if a.ApplyState == models.ArtifactStateApplying || a.ApplyState == models.ArtifactStateApplyFailed {
			return true
		}
	}
	return false
}

// healthSignature condenses which domains of the snapshot are not active and
// which route artifacts are applying or failed, with the status changes the
// cycle's build found applied over them. During a backoff a different
// signature means something besides the known failure changed.
func healthSignature(snap *db.AgentPushSnapshot, writes []desiredWrite) string {
	domains := map[int64]models.DomainStatus{}
	for i := range snap.Domains {
		domains[snap.Domains[i].ID] = snap.Domains[i].Status
	}
	var items []string
	for i := range snap.Standby {
		d := &snap.Standby[i].Domain
		if d.Status != models.DomainStatusActive {
			items = append(items, "s\x00"+strconv.FormatInt(d.ID, 10)+"\x00"+string(d.Status))
		}
	}
	artifacts := map[string]models.ArtifactApplyState{}
	for id, a := range snap.Artifacts {
		artifacts[id] = a.ApplyState
	}
	for _, w := range writes {
		if w.artifactID != "" {
			artifacts[w.artifactID] = models.ArtifactStateApplyFailed
		} else {
			domains[w.domainID] = w.status
		}
	}
	for id, status := range domains {
		if status != models.DomainStatusActive {
			items = append(items, "d\x00"+strconv.FormatInt(id, 10)+"\x00"+string(status))
		}
	}
	for id, state := range artifacts {
		if state == models.ArtifactStateApplying || state == models.ArtifactStateApplyFailed {
			items = append(items, "a\x00"+id+"\x00"+string(state))
		}
	}
	if len(items) == 0 {
		return ""
	}
	sort.Strings(items)
	sum := sha256.Sum256([]byte(strings.Join(items, "\n")))
	return hex.EncodeToString(sum[:8])
}

// revisionInput is what a desired-state revision covers. Certificates stand
// in through a digest of their stored bytes, so no key is decrypted.
type revisionInput struct {
	Backend   string                   `json:"backend"`
	Intents   []proxymodel.RouteIntent `json:"intents"`
	Keep      []string                 `json:"keep"`
	CertKeep  []string                 `json:"cert_keep"`
	Certs     []revisionCert           `json:"certs"`
	Helper    string                   `json:"helper,omitempty"`
	Deletions json.RawMessage          `json:"deletions,omitempty"`
}

type revisionCert struct {
	Host        string `json:"host"`
	Store       string `json:"store"`
	Digest      string `json:"digest"`
	Materialize bool   `json:"materialize"`
}

// desiredRevision fingerprints the desired state b would push to agent. It
// changes whenever the pushed set would: intents, keep paths, the certs and
// their content, the backend and, for a helper-managed agent, its helper and
// pending deletions. An unstable input would only cost an extra push.
func (r *Reconciler) desiredRevision(agent *models.Agent, snap *db.AgentPushSnapshot, b desiredBuild, now time.Time) (string, error) {
	needs, keep := certPlan(snap, b.desired, now)
	digests, err := r.db.CertDigests(storeHosts(needs))
	if err != nil {
		return "", err
	}
	return r.revisionOf(agent, b, needs, keep, digests)
}

func storeHosts(needs []certNeed) []string {
	stores := make([]string, 0, len(needs))
	for _, n := range needs {
		stores = append(stores, n.storeHost)
	}
	return stores
}

// revisionOf is desiredRevision over a cert plan and the digests of its
// stored certificates.
func (r *Reconciler) revisionOf(agent *models.Agent, b desiredBuild, needs []certNeed, keep []string, digests map[string]string) (string, error) {
	in := revisionInput{Backend: backendForAgent(agent), Keep: slices.Clone(b.keepExtra), CertKeep: keep}
	sort.Strings(in.Keep)
	in.Intents = sortedIntents(intentsFromDesired(b.desired, in.Backend))
	for _, n := range needs {
		// A cert not stored is left out of the push, and so of the revision.
		if d, ok := digests[n.storeHost]; ok {
			in.Certs = append(in.Certs, revisionCert{Host: n.host, Store: n.storeHost, Digest: d, Materialize: n.materialize})
		}
	}
	sort.Slice(in.Certs, func(i, j int) bool { return in.Certs[i].Host < in.Certs[j].Host })
	if in.Backend == "nginx" || in.Backend == "apache" {
		if helper, err := r.db.GetRecoveryHelper(agent.ID); err == nil {
			in.Helper = helper.HelperInstanceID
		}
		deletions, err := r.db.ListManagedRouteTombstones(agent.ID)
		if err != nil {
			return "", fmt.Errorf("loading managed route tombstones: %w", err)
		}
		if in.Deletions, err = json.Marshal(deletionsOutsideDesired(deletions, in.Intents)); err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16]), nil
}

// notePushed records a published push of rev.
func (r *Reconciler) notePushed(agentID, rev string) {
	now := r.clock()
	r.sync.with(agentID, func(st *agentSync) {
		st.pushedRev, st.pushedAt, st.dirty = rev, now, false
		if rev != "" {
			st.desiredRev = rev
		}
	})
}

// markDirty makes the next cycle push agentID whatever the revisions say,
// and ends a failure backoff: something changed.
func (r *Reconciler) markDirty(agentID string) {
	r.sync.with(agentID, func(st *agentSync) {
		st.dirty = true
		st.failStreak, st.retryAt = 0, time.Time{}
	})
}

// MarkAgentDirty is markDirty for the API, which calls it when an artifact's
// drift state changes.
func (r *Reconciler) MarkAgentDirty(agentID string) {
	r.markDirty(agentID)
}

// NoteRoutesAck records the agent's apply-ACK and lets the agent's push
// worker send a change it held back for the push this ACK answers.
func (r *Reconciler) NoteRoutesAck(agentID string, ack proxymodel.ApplyAck) {
	now := r.clock()
	sig := failureSignature(ack)
	r.sync.with(agentID, func(st *agentSync) {
		st.ackedRev, st.ackedAt, st.ackClean = ack.Revision, now, sig == ""
		switch {
		case sig == "":
			st.failStreak, st.failRev, st.failSig, st.retryAt = 0, "", "", time.Time{}
			st.failHealth, st.failHealthKnown = "", false
			if ack.Revision != "" && ack.Revision == st.desiredRev {
				st.confirmedAt = now
			}
		case ack.Revision == "":
			// No revision, no backoff: such an agent is pushed as before.
		default:
			if st.failStreak > 0 && st.failRev == ack.Revision && st.failSig == sig {
				st.failStreak++
			} else {
				st.failStreak, st.failRev, st.failSig = 1, ack.Revision, sig
			}
			st.failAt, st.retryAt = now, now.Add(failBackoff(st.failStreak))
			// The next cycle records the health this failure left.
			st.failHealth, st.failHealthKnown = "", false
		}
	})
	r.pushes.acked(agentID, ack.Revision)
}

// failBackoff is 1, 2, 4, 8 and then 15 minutes.
func failBackoff(streak int) time.Duration {
	d := failBackoffBase
	for i := 1; i < streak && d < failBackoffMax; i++ {
		d *= 2
	}
	return min(d, failBackoffMax)
}

// failureSignature condenses an ACK's per-artifact errors and its
// apply-level error; empty for a clean apply. Parts that differ between runs
// of the same failure (timestamps, pids, temp file names, ids) are masked
// first, or every retry would look like a new failure and reset the backoff.
func failureSignature(ack proxymodel.ApplyAck) string {
	var errs []string
	for _, rep := range ack.Reports {
		if rep.Error != "" {
			errs = append(errs, rep.ArtifactID+"\x00"+normalizeFailure(rep.Error))
		}
	}
	if ack.ApplyError != "" {
		errs = append(errs, "\x00apply\x00"+normalizeFailure(ack.ApplyError))
	}
	if len(errs) == 0 {
		return ""
	}
	sort.Strings(errs)
	sum := sha256.Sum256([]byte(strings.Join(errs, "\n")))
	return hex.EncodeToString(sum[:8])
}

// volatileFailure matches what changes between two runs of the same failure:
// timestamps (nginx/apache/caddy log prefixes, RFC 3339, caddy's "ts"), an
// nginx "pid#tid:", a UUID, and the random suffix of a temp file.
var volatileFailure = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`\d{4}[/-]\d{2}[/-]\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?`), "<time>"},
	{regexp.MustCompile(`"ts":\s*[0-9.eE+-]+`), `"ts":<time>`},
	{regexp.MustCompile(`\b\d+#\d+:`), "<pid>:"},
	{regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`), "<id>"},
	{regexp.MustCompile(`(\.nurproxy-[a-z-]+-|/tmp/[^\s/:]*?)\d{4,}`), "${1}<tmp>"},
}

func normalizeFailure(msg string) string {
	for _, v := range volatileFailure {
		msg = v.re.ReplaceAllString(msg, v.with)
	}
	return msg
}

// NoteAgentSync records a heartbeat's revision report. An agent that runs
// another revision than the desired one, or asks for a resync, is pushed now
// instead of on the next cycle, unless a push just went out or a failing
// state backs off; a resync the agent started asking for after the failure
// does not wait for the backoff.
func (r *Reconciler) NoteAgentSync(agentID string, rep models.AgentSyncReport) {
	r.noteTunnelFeatures(agentID, rep.Features)
	now := r.clock()
	revisions := slices.Contains(rep.Features, models.AgentFeatureDesiredRevision)
	var push bool
	r.sync.with(agentID, func(st *agentSync) {
		if rep.Resync && !st.resync {
			st.resyncAt = now
		}
		st.reportAt, st.revisions = now, revisions
		st.reportedRev, st.resync, st.resyncReason = rep.AppliedRevision, rep.Resync, rep.ResyncReason
		if !revisions {
			return
		}
		if st.desiredRev != "" && st.reportedRev == st.desiredRev {
			st.confirmedAt = now
		}
		if st.pushedAt.IsZero() || now.Sub(st.pushedAt) < pushSettle {
			return
		}
		if st.resync && (!backingOff(*st, now, st.desiredRev) || st.resyncAt.After(st.failAt)) {
			push = true
			return
		}
		if backingOff(*st, now, st.desiredRev) {
			return
		}
		push = st.desiredRev != "" && st.reportedRev != st.desiredRev
	})
	if !push {
		return
	}
	if rep.Resync {
		log.Printf("reconciler: agent %s asked for a resync: %s", agentID, rep.ResyncReason)
	}
	if r.hub != nil && r.hub.Connected(agentID) && !r.pushes.schedule(agentID, false) {
		if err := r.pushAgentNow(agentID); err != nil {
			log.Printf("reconciler: push to agent %s: %v", agentID, err)
		}
	}
}

// maxStreamRevision bounds the Last-Event-ID an agent may send; a revision is
// 32 hex characters.
const maxStreamRevision = 64

// NoteStreamRevision records the revision an agent named when it opened its
// stream (models.LastEventIDHeader) like a heartbeat's revision report, and
// reports whether the agent already runs its desired state, so the connect
// push can be left out. It is false, and the caller pushes as before, when
// the revision differs, a change waits for its push, a route is not healthy
// or the desired state cannot be built.
//
// After an orchestrator restart nothing was pushed yet; the matching revision
// then counts as the last push, so the cycle does not send a full sync at once.
func (r *Reconciler) NoteStreamRevision(agentID, rev string) bool {
	if rev == "" || len(rev) > maxStreamRevision {
		return false
	}
	now := r.clock()
	r.sync.with(agentID, func(st *agentSync) {
		st.reportAt, st.revisions = now, true
		st.reportedRev, st.resync, st.resyncReason = rev, false, ""
	})
	agent, err := r.db.GetAgent(agentID)
	if err != nil {
		log.Printf("reconciler: loading agent %s: %v", agentID, err)
		return false
	}
	snap, err := r.db.LoadAgentPushSnapshot(agentID)
	if err != nil {
		log.Printf("reconciler: loading desired state of agent %s: %v", agentID, err)
		return false
	}
	b := buildDesired(agent, snap, now)
	if len(b.writes) > 0 || unhealthy(snap) {
		return false
	}
	desired, err := r.desiredRevision(agent, snap, b, now)
	if err != nil {
		log.Printf("reconciler: revision of agent %s: %v", agentID, err)
		return false
	}
	inSync := false
	r.sync.with(agentID, func(st *agentSync) {
		st.desiredRev = desired
		if desired != rev || st.dirty {
			return
		}
		inSync = true
		st.confirmedAt = now
		if st.pushedAt.IsZero() {
			st.pushedRev, st.pushedAt = rev, now
		}
	})
	if inSync {
		// A push still in flight on the old stream is answered: the agent
		// runs its revision.
		r.pushes.acked(agentID, rev)
	}
	return inSync
}

// RoutesConfirmedAt is when agentID last showed it runs its desired state
// (zero if unknown). The dashboard's "last synced" uses it, so an agent that
// is no longer pushed while idle still shows a current time.
func (r *Reconciler) RoutesConfirmedAt(agentID string) time.Time {
	return r.sync.get(agentID).confirmedAt
}
