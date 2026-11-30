package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// liveReportTTL is how long an agent's backend checks and retry state count.
// An agent beats every 30 seconds; after four missed beats what it last said
// about its backends describes the past, and showing it would claim knowledge
// nobody has.
const liveReportTTL = 2 * time.Minute

// maxProbesPerBeat bounds what one heartbeat may put into memory.
const maxProbesPerBeat = 1024

// agentLive is what an agent last reported about things that change by the
// minute and are worthless after a restart: backend reachability, the
// built-in proxy's restart attempts, and the features it announced.
type agentLive struct {
	at time.Time
	// probesKnown is false for an agent that does not check backends (it
	// predates the feature): its servers are "unknown", never "reachable".
	probesKnown bool
	probes      map[models.ProbeTarget]models.BackendProbe
	retry       *models.ProxyRetry
	features    []string
}

// liveStore keeps the latest agentLive per agent in memory.
type liveStore struct {
	mu     sync.Mutex
	agents map[string]agentLive
}

// record stores an agent's report from a heartbeat. probes is nil when the
// agent sent none (as opposed to an empty list: asked, nothing to check).
func (l *liveStore) record(agentID string, now time.Time, probes *[]models.BackendProbe, retry *models.ProxyRetry, features []string) {
	live := agentLive{at: now, retry: retry, features: features}
	if probes != nil {
		live.probesKnown = true
		live.probes = make(map[models.ProbeTarget]models.BackendProbe, len(*probes))
		for i, p := range *probes {
			if i >= maxProbesPerBeat {
				break
			}
			live.probes[models.ProbeTarget{Address: p.Address, Port: p.Port}] = p
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.agents == nil {
		l.agents = map[string]agentLive{}
	}
	l.agents[agentID] = live
}

// get returns the agent's report while it is fresh.
func (l *liveStore) get(agentID string, now time.Time) (agentLive, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	live, ok := l.agents[agentID]
	if !ok || now.Sub(live.at) > liveReportTTL {
		return agentLive{}, false
	}
	return live, true
}

// forget drops an agent's report (the agent was deleted).
func (l *liveStore) forget(agentID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.agents, agentID)
}

// backendPorts returns, per server, the ports traffic is sent to: the port of
// every domain served from it, of every path route to it, and of every domain
// it stands by for as a failover server. Certificate-only domains and domains
// being deleted send nothing.
func backendPorts(domains []models.Domain) map[string][]int {
	seen := map[string]map[int]bool{}
	add := func(serverID string, port int) {
		if serverID == "" || port < 1 || port > 65535 {
			return
		}
		if seen[serverID] == nil {
			seen[serverID] = map[int]bool{}
		}
		seen[serverID][port] = true
	}
	for i := range domains {
		d := &domains[i]
		if d.CertOnly || d.Status == models.DomainStatusDeleting {
			continue
		}
		add(d.ServerID, d.Port)
		for _, backup := range d.BackupServerIDs {
			add(backup, d.Port)
		}
		for _, route := range d.ProxyConfig.Routes {
			add(route.ServerID, route.Port)
		}
	}
	out := make(map[string][]int, len(seen))
	for id, ports := range seen {
		for p := range ports {
			out[id] = append(out[id], p)
		}
		sort.Ints(out[id])
	}
	return out
}

// usedBackendPorts loads every domain and returns backendPorts for them.
func (s *Server) usedBackendPorts() (map[string][]int, error) {
	domains, err := s.db.ListDomains(db.DomainFilter{})
	if err != nil {
		return nil, fmt.Errorf("listing domains: %w", err)
	}
	if err := s.db.FillDomainFailover(domains); err != nil {
		return nil, fmt.Errorf("loading failover servers: %w", err)
	}
	return backendPorts(domains), nil
}

// probeTargets is the list of backends an agent is asked to check: each of
// its servers with every port in use on it. Never nil, so the heartbeat
// answer always carries the field.
func (s *Server) probeTargets(agentID string) []models.ProbeTarget {
	targets := []models.ProbeTarget{}
	servers, err := s.db.ListServersByAgent(agentID)
	if err != nil {
		log.Printf("heartbeat: listing servers of agent %s for backend checks: %v", agentID, err)
		return targets
	}
	ports, err := s.usedBackendPorts()
	if err != nil {
		log.Printf("heartbeat: backend checks for agent %s: %v", agentID, err)
		return targets
	}
	seen := map[models.ProbeTarget]bool{}
	for _, srv := range servers {
		for _, port := range ports[srv.ID] {
			t := models.ProbeTarget{Address: srv.Address, Port: port}
			if !seen[t] {
				seen[t] = true
				targets = append(targets, t)
			}
		}
	}
	return targets
}

// serverProbes returns the agent's latest check per port in use on srv, or
// nil when nothing is known: the agent does not check backends, has not
// reported lately, or has not checked this server yet. A non-nil empty list
// means the agent checks, and nothing sends traffic to this server.
func serverProbes(live agentLive, known bool, srv models.Server, ports []int) *[]models.ServerProbe {
	if !known || !live.probesKnown {
		return nil
	}
	out := make([]models.ServerProbe, 0, len(ports))
	for _, port := range ports {
		p, ok := live.probes[models.ProbeTarget{Address: srv.Address, Port: port}]
		if !ok {
			continue
		}
		out = append(out, models.ServerProbe{Port: port, OK: p.OK, Since: p.Since, CheckedAt: p.CheckedAt, Error: p.Error})
	}
	if len(ports) > 0 && len(out) == 0 {
		return nil
	}
	return &out
}

// attachLive adds the in-memory heartbeat state to agents for the API.
func (s *Server) attachLive(agents []models.Agent) {
	now := time.Now()
	for i := range agents {
		live, ok := s.live.get(agents[i].ID, now)
		if !ok {
			continue
		}
		agents[i].Features = live.features
		// A retry report only makes sense while the proxy is down.
		if !agents[i].CaddyRunning {
			agents[i].ProxyRetry = live.retry
		}
	}
}

// Reasons a proxy restart request is refused with 409.
const (
	proxyRestartNotBuiltIn   = "not_builtin"
	proxyRestartDisconnected = "agent_disconnected"
	proxyRestartUnsupported  = "unsupported"
)

// POST /api/v1/agents/{id}/proxy/restart
//
// Asks the agent to restart its built-in proxy now: a stopped one is started
// without waiting for the next automatic attempt, a running one is stopped
// and started again (a short interruption). The request travels down the
// agent's stream; the outcome shows up in the agent's state with its next
// heartbeat. Refused with 409 and a reason when the agent runs an existing
// proxy (not_builtin), has no open stream (agent_disconnected) or predates
// the feature (unsupported).
func (s *Server) handleRestartAgentProxy(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	agent, err := s.db.GetAgent(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	refuse := func(reason, msg string) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": msg, "reason": reason})
	}
	if agent.ProxyMode == "existing" {
		refuse(proxyRestartNotBuiltIn, "this agent manages an existing proxy; restart that service on the host")
		return
	}
	if s.hub == nil || !s.hub.Connected(id) {
		refuse(proxyRestartDisconnected, "agent is not connected")
		return
	}
	live, ok := s.live.get(id, time.Now())
	if !ok || !slices.Contains(live.features, models.AgentFeatureProxyRestart) {
		refuse(proxyRestartUnsupported, "this agent version cannot restart its proxy on request; upgrade the agent")
		return
	}
	if !s.hub.Publish(id, agenthub.Event{Type: agenthub.EventProxyRestart, Data: json.RawMessage(`{}`)}) {
		refuse(proxyRestartDisconnected, "agent is not connected")
		return
	}
	s.audit(r, "agent", id, "proxy_restart", "restart of the built-in proxy requested")
	writeJSON(w, http.StatusAccepted, map[string]string{"message": "restart requested"})
}
