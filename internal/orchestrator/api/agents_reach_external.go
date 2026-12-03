package api

import (
	"context"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/reachext"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/reach"
)

// The external check (REQ-769, AC-769.1): an operator asks a public check
// service to connect to the agent's public address on 80 and 443. It only
// ever runs on request, never on a schedule, and the service sees nothing
// but the address and the port.
const (
	// reachExtPerAgent is the least time between two external checks of
	// one agent.
	reachExtPerAgent = time.Minute
	// reachExtWindow and reachExtMaxInWindow bound the external checks of
	// the whole orchestrator, to stay a polite user of a free service.
	reachExtWindow      = 10 * time.Minute
	reachExtMaxInWindow = 10
	// reachExtRunLimit bounds one external check of an agent.
	reachExtRunLimit = 45 * time.Second
)

// reachExternal holds the external check service and its rate limits. A nil
// svc means the check is switched off (NP_REACH_EXTERNAL=false).
type reachExternal struct {
	svc     reachext.Service
	mu      sync.Mutex
	last    map[string]time.Time
	recent  []time.Time
	running map[string]bool
}

// SetExternalReach wires the external check service; nil switches the
// external check off, and the dashboard then shows no button for it.
func (s *Server) SetExternalReach(svc reachext.Service) {
	s.reachExt.mu.Lock()
	defer s.reachExt.mu.Unlock()
	s.reachExt.svc = svc
}

func (s *Server) externalReachService() reachext.Service {
	s.reachExt.mu.Lock()
	defer s.reachExt.mu.Unlock()
	return s.reachExt.svc
}

// admit takes a slot for an external check of the agent. It
// returns 0 when the check may start, otherwise how long to wait (-1 while
// a check of the agent is still running).
func (re *reachExternal) admit(agentID string, now time.Time) time.Duration {
	re.mu.Lock()
	defer re.mu.Unlock()
	if re.last == nil {
		re.last = map[string]time.Time{}
		re.running = map[string]bool{}
	}
	if re.running[agentID] {
		return -1
	}
	if at, ok := re.last[agentID]; ok && now.Sub(at) < reachExtPerAgent {
		return reachExtPerAgent - now.Sub(at)
	}
	kept := re.recent[:0]
	for _, at := range re.recent {
		if now.Sub(at) < reachExtWindow {
			kept = append(kept, at)
		}
	}
	re.recent = kept
	if len(re.recent) >= reachExtMaxInWindow {
		return reachExtWindow - now.Sub(re.recent[0])
	}
	re.recent = append(re.recent, now)
	re.last[agentID] = now
	re.running[agentID] = true
	return 0
}

func (re *reachExternal) done(agentID string) {
	re.mu.Lock()
	defer re.mu.Unlock()
	delete(re.running, agentID)
}

func (re *reachExternal) isRunning(agentID string) bool {
	re.mu.Lock()
	defer re.mu.Unlock()
	return re.running[agentID]
}

// reachExternalInfo tells the dashboard which service the button uses.
type reachExternalInfo struct {
	Name    string `json:"name"`
	Vantage string `json:"vantage"`
	// Families are the address families the service can check.
	Families []string `json:"families"`
}

func externalInfo(svc reachext.Service) *reachExternalInfo {
	if svc == nil {
		return nil
	}
	info := &reachExternalInfo{Name: svc.Name(), Vantage: svc.Vantage(), Families: []string{}}
	for _, f := range []string{"v4", "v6"} {
		if svc.Supports(f) {
			info.Families = append(info.Families, f)
		}
	}
	return info
}

// POST /api/v1/agents/{id}/reachability/external
//
// Starts an external check now; the result shows up in GET .../reachability
// within about half a minute. 404 when the external check is switched off,
// 409 for an agent that is not adopted or while its check runs, 429 with
// Retry-After when the rate limit says no.
func (s *Server) handleCheckAgentReachabilityExternal(w http.ResponseWriter, r *http.Request) {
	svc := s.externalReachService()
	if svc == nil {
		writeError(w, http.StatusNotFound, "the external reachability check is switched off")
		return
	}
	id := pathParam(r, "id")
	agent, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	if agent.Status != models.AgentStatusAdopted {
		writeError(w, http.StatusConflict, "agent is not adopted")
		return
	}
	if agent.PublicIP == "" && agent.PublicIP6 == "" {
		writeError(w, http.StatusConflict, "agent reports no public address")
		return
	}
	switch wait := s.reachExt.admit(id, time.Now()); {
	case wait < 0:
		writeError(w, http.StatusConflict, "an external check of this agent is already running")
		return
	case wait > 0:
		secs := int(math.Ceil(wait.Seconds()))
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("too many external checks, try again in %d s", secs))
		return
	}
	s.audit(r, "agent", id, "reachability_external_check", "external reachability check via "+svc.Name()+" requested")
	go func() {
		defer s.reachExt.done(id)
		ctx, cancel := context.WithTimeout(s.lifetimeContext(), reachExtRunLimit)
		defer cancel()
		s.runExternalReach(ctx, agent, svc)
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"message": "check started", "service": svc.Name()})
}

// runExternalReach checks every reported family of the agent on 80 and 443
// through svc and stores the rows under the service's vantage. Only an
// address reach.Eligible accepts goes to the service; a CGNAT, private or
// unparsable address gets its verdict without a call. A dry-run
// orchestrator never calls the service.
func (s *Server) runExternalReach(ctx context.Context, agent *models.Agent, svc reachext.Service) {
	dry := s.reachDryRun()
	if dry {
		svc = reachext.Simulated{Service: svc}
	}
	vantage := svc.Vantage()
	type cell struct {
		family string
		port   int
	}
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		rows []models.AgentReachability
	)
	put := func(c cell, res reach.Result) {
		mu.Lock()
		defer mu.Unlock()
		rows = append(rows, models.AgentReachability{
			AgentID: agent.ID, Family: c.family, Port: c.port, State: res.State, Cause: res.Cause,
			Vantage: vantage, Detail: truncateRunes(res.Detail, models.ReachRunMaxDetail), CheckedAt: time.Now().UTC(),
		})
	}
	for _, f := range []struct{ name, raw string }{{"v4", agent.PublicIP}, {"v6", agent.PublicIP6}} {
		if f.raw == "" {
			continue
		}
		addr, err := netip.ParseAddr(f.raw)
		for _, port := range []int{80, 443} {
			c := cell{f.name, port}
			switch {
			case err != nil:
				put(c, reach.Result{State: models.ReachUnknown, Cause: models.ReachCauseNotPublic, Detail: "the reported address does not parse"})
				continue
			case !svc.Supports(f.name):
				put(c, reachext.Unsupported(svc, f.name))
				continue
			}
			if ok, res := reach.Eligible(addr, dry && addr.Unmap().IsLoopback()); !ok {
				put(c, res)
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				put(c, svc.CheckTCP(ctx, addr, port))
			}()
		}
	}
	wg.Wait()
	if err := s.db.ReplaceExternalReachability(agent.ID, vantage, rows); err != nil {
		log.Printf("reachability: external check of agent %s: %v", agent.ID, err)
	}
}

// externalVantageName names an external row's vantage: the service's name
// when it is the configured one, else the part after the prefix.
func externalVantageName(vantage string, svc reachext.Service) string {
	if svc != nil && svc.Vantage() == vantage {
		return svc.Name()
	}
	return strings.TrimPrefix(vantage, models.ReachVantageExternalPrefix)
}
