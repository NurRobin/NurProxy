package api

import (
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// offlineNoticeTTL is how long the dashboard shows that an agent served
// without the orchestrator after a restart.
const offlineNoticeTTL = 7 * 24 * time.Hour

// offlineClockSlack is how far an agent's clock may run ahead before its
// offline start report is taken for garbage.
const offlineClockSlack = time.Hour

// offlineStarts keeps each agent's latest offline start report in memory.
type offlineStarts struct {
	mu     sync.Mutex
	agents map[string]models.OfflineStartNotice
}

// note stores report for agentID and reports whether it is new. The agent
// sends the same report again when the answer to the beat that carried it
// was lost; that one is not new.
func (o *offlineStarts) note(agentID string, report models.OfflineStart, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if prev, ok := o.agents[agentID]; ok && prev.Since.Equal(report.Since) {
		return false
	}
	if o.agents == nil {
		o.agents = map[string]models.OfflineStartNotice{}
	}
	o.agents[agentID] = models.OfflineStartNotice{OfflineStart: report, ReportedAt: now.UTC()}
	return true
}

// attach adds the reports younger than offlineNoticeTTL to agents.
func (o *offlineStarts) attach(agents []models.Agent, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := range agents {
		n, ok := o.agents[agents[i].ID]
		if !ok || now.Sub(n.ReportedAt) > offlineNoticeTTL {
			continue
		}
		agents[i].OfflineStart = &n
	}
}

func (o *offlineStarts) forget(agentID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.agents, agentID)
}

// validOfflineStart reports whether an offline start report is plausible:
// a start in the past (within the clock slack) and a served time that fits
// between that start and now.
func validOfflineStart(r models.OfflineStart, now time.Time) bool {
	if r.Since.IsZero() || r.ServedSeconds < 0 || r.Since.After(now.Add(offlineClockSlack)) {
		return false
	}
	served := time.Duration(r.ServedSeconds) * time.Second
	return served <= now.Sub(r.Since)+offlineClockSlack
}

// noteOfflineStart records an agent's report that it started from its stored
// state while the orchestrator was unreachable, and audits it once.
func (s *Server) noteOfflineStart(r *http.Request, agentID string, report *models.OfflineStart, now time.Time) {
	if report == nil {
		return
	}
	if !validOfflineStart(*report, now) {
		log.Printf("agent %s sent an implausible offline_start report (since %s, %d s); ignoring it", agentID, report.Since.Format(time.RFC3339), report.ServedSeconds)
		return
	}
	if !s.offlineStarts.note(agentID, *report, now) {
		return
	}
	served := (time.Duration(report.ServedSeconds) * time.Second).String()
	s.audit(r, "agent", agentID, "agent_served_offline",
		fmt.Sprintf("served its last applied state for %s without the orchestrator after a restart at %s", served, report.Since.UTC().Format(time.RFC3339)))
}
