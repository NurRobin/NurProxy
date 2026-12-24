package api

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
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
	// instances holds, per agent, whether its latest beat reported its
	// instance (models.Agent.InstanceReported). It has no TTL: the instance
	// only changes with a restart, and a restarted agent beats again.
	instances map[string]bool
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

// noteInstance stores whether the agent's latest beat reported its instance.
func (l *liveStore) noteInstance(agentID string, reported bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.instances == nil {
		l.instances = map[string]bool{}
	}
	l.instances[agentID] = reported
}

// instanceReported reports whether the agent's latest beat since the
// orchestrator started reported its instance.
func (l *liveStore) instanceReported(agentID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.instances[agentID]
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
	delete(l.instances, agentID)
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

// backendPair is one port in use on one server: what a backend check is about
// from the operator's side. Two servers with the same address share a check.
type backendPair struct {
	serverID string
	target   models.ProbeTarget
}

// backendPairs lists every port in use on each of the agent's servers.
func (s *Server) backendPairs(agentID string) ([]backendPair, error) {
	servers, err := s.db.ListServersByAgent(agentID)
	if err != nil {
		return nil, fmt.Errorf("listing servers: %w", err)
	}
	ports, err := s.usedBackendPorts()
	if err != nil {
		return nil, err
	}
	var pairs []backendPair
	for _, srv := range servers {
		for _, port := range ports[srv.ID] {
			pairs = append(pairs, backendPair{serverID: srv.ID, target: models.ProbeTarget{Address: srv.Address, Port: port}})
		}
	}
	return pairs, nil
}

// probeTargets is the list of backends an agent is asked to check: each of
// its servers with every port in use on it. Never nil, so the heartbeat
// answer always carries the field.
func probeTargets(pairs []backendPair) []models.ProbeTarget {
	targets := []models.ProbeTarget{}
	seen := map[models.ProbeTarget]bool{}
	for _, p := range pairs {
		if !seen[p.target] {
			seen[p.target] = true
			targets = append(targets, p.target)
		}
	}
	return targets
}

// backendEventDelay is how long a backend check must keep its result before
// the change is written to the audit log. A container restart or a deploy
// takes a backend away for seconds; that is not an outage worth a
// notification.
const backendEventDelay = 60 * time.Second

// backendNoLongerChecked is the wording of a backend_recovered entry that
// closes an outage because its target went out of use, not because it
// answered again: "<address>:<port> no longer checked from <agent> (was down
// for <duration>)". The webhook headline is chosen by it.
const backendNoLongerChecked = "no longer checked from"

// maxProbeErrorInAudit caps the agent-supplied error text in an audit entry.
const maxProbeErrorInAudit = 200

// backendTrack follows one backendPair across heartbeats.
type backendTrack struct {
	ok bool
	// first is when the orchestrator first received the current result.
	first time.Time
	// reported is set once backend_down was written and until
	// backend_recovered follows; downSince is when that outage began.
	reported  bool
	downSince time.Time
}

type agentBackends struct {
	at     time.Time
	tracks map[backendPair]*backendTrack
}

// backendEvent is an audit entry the watch asks for.
type backendEvent struct {
	serverID, action, details string
}

// backendWatch turns the stream of backend checks into backend_down and
// backend_recovered events, one per server, each only after the new result
// held for backendEventDelay. A reported outage whose target stops being in
// use is closed with a backend_recovered that says so.
type backendWatch struct {
	mu     sync.Mutex
	agents map[string]*agentBackends
}

// forget drops what is known about an agent's backends: it was deleted or
// went offline. An outage reported before is not followed by a "recovered".
func (bw *backendWatch) forget(agentID string) {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	delete(bw.agents, agentID)
}

// observe takes one heartbeat's checks and returns the events to write.
// probes is nil when the agent sent none. lastReported says whether the
// newest backend event already written for a server and target is a
// backend_down, and when; it is asked once per pair that is new to the watch
// (after an orchestrator restart), so an outage that is still going on is
// not reported twice and its end is still noticed.
func (bw *backendWatch) observe(agentID, agentName string, now time.Time, pairs []backendPair,
	probes *[]models.BackendProbe, lastReported func(backendPair) (bool, time.Time)) []backendEvent {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.agents == nil {
		bw.agents = map[string]*agentBackends{}
	}
	ab := bw.agents[agentID]
	// After a gap in the heartbeats nothing is known about the time between.
	if ab == nil || now.Sub(ab.at) > liveReportTTL {
		ab = &agentBackends{}
		bw.agents[agentID] = ab
	}
	ab.at = now
	if probes == nil {
		ab.tracks = nil
		return nil
	}
	results := make(map[models.ProbeTarget]models.BackendProbe, len(*probes))
	for i, p := range *probes {
		if i >= maxProbesPerBeat {
			break
		}
		results[models.ProbeTarget{Address: p.Address, Port: p.Port}] = p
	}

	var events []backendEvent
	next := make(map[backendPair]*backendTrack, len(pairs))
	for _, pair := range pairs {
		track := ab.tracks[pair]
		p, checked := results[pair.target]
		if !checked {
			if track != nil {
				next[pair] = track
			}
			continue
		}
		if track == nil {
			track = &backendTrack{ok: p.OK, first: now}
			if down, at := lastReported(pair); down {
				track.reported, track.downSince = true, at
				if began := probeSince(now, p); !p.OK && began.Before(at) {
					track.downSince = began
				}
			}
		} else if track.ok != p.OK {
			track.ok, track.first = p.OK, now
		}
		next[pair] = track

		// The agent knows when the result began; the orchestrator only when
		// it first heard of it. The earlier of the two counts.
		since := track.first
		if began := probeSince(now, p); began.Before(since) {
			since = began
		}
		if now.Sub(since) < backendEventDelay {
			continue
		}
		target := fmt.Sprintf("%s:%d", pair.target.Address, pair.target.Port)
		switch {
		case !p.OK && !track.reported:
			track.reported, track.downSince = true, since
			events = append(events, backendEvent{pair.serverID, "backend_down",
				fmt.Sprintf("%s unreachable from %s: %s", target, agentName, probeErrorText(p.Error))})
		case p.OK && track.reported:
			track.reported = false
			down := since.Sub(track.downSince).Round(time.Second)
			if down < 0 {
				down = 0
			}
			events = append(events, backendEvent{pair.serverID, "backend_recovered",
				fmt.Sprintf("%s reachable again from %s (down for %s)", target, agentName, down)})
		}
	}
	// A pair that is no longer in use (port or address changed, domain or
	// server deleted) is dropped by not carrying it over. An outage reported
	// for it would stay open forever, so it is closed here.
	var gone []backendPair
	for pair, track := range ab.tracks {
		if _, kept := next[pair]; !kept && track.reported {
			gone = append(gone, pair)
		}
	}
	slices.SortFunc(gone, func(a, b backendPair) int {
		return cmp.Or(cmp.Compare(a.serverID, b.serverID), cmp.Compare(a.target.Address, b.target.Address), cmp.Compare(a.target.Port, b.target.Port))
	})
	for _, pair := range gone {
		down := now.Sub(ab.tracks[pair].downSince).Round(time.Second)
		if down < 0 {
			down = 0
		}
		events = append(events, backendEvent{pair.serverID, "backend_recovered",
			fmt.Sprintf("%s:%d %s %s (was down for %s)", pair.target.Address, pair.target.Port, backendNoLongerChecked, agentName, down)})
	}
	ab.tracks = next
	return events
}

// probeSince is when the result of p began, on the orchestrator's clock. The
// agent's clock may be off by minutes, so its timestamps are never compared
// with the orchestrator's: only how long the result held by the agent's own
// clock is taken over. Without that it is now.
func probeSince(now time.Time, p models.BackendProbe) time.Time {
	if p.Since == nil {
		return now
	}
	held := p.CheckedAt.Sub(*p.Since)
	if held < 0 {
		held = 0
	}
	return now.Add(-held)
}

// probeErrorText makes the agent's error fit one audit line.
func probeErrorText(msg string) string {
	msg = strings.Join(strings.Fields(msg), " ")
	if msg == "" {
		return "no connection"
	}
	if r := []rune(msg); len(r) > maxProbeErrorInAudit {
		msg = string(r[:maxProbeErrorInAudit-1]) + "…"
	}
	return msg
}

// watchBackends writes the backend events of one heartbeat to the audit log.
func (s *Server) watchBackends(r *http.Request, agent *models.Agent, pairs []backendPair, probes *[]models.BackendProbe) {
	name := agent.Name
	if name == "" {
		name = agent.FQDN
	}
	events := s.backends.observe(agent.ID, name, time.Now(), pairs, probes, func(p backendPair) (bool, time.Time) {
		action, at, err := s.db.LastBackendEvent(p.serverID, fmt.Sprintf("%s:%d ", p.target.Address, p.target.Port))
		if err != nil {
			log.Printf("heartbeat: reading the last backend event of server %s: %v", p.serverID, err)
		}
		return action == "backend_down", at
	})
	for _, ev := range events {
		s.auditAs(r, models.AuditSourceAgent, "server", ev.serverID, ev.action, ev.details)
	}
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
		agents[i].InstanceReported = s.live.instanceReported(agents[i].ID)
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

// publishFeatureEvent sends a payload-less stream event to an agent that
// announced feature in its last heartbeat. It reports whether a live stream
// took the event; an agent without the feature is never sent it.
func (s *Server) publishFeatureEvent(agentID, feature, eventType string) bool {
	if s.hub == nil {
		return false
	}
	live, ok := s.live.get(agentID, time.Now())
	if !ok || !slices.Contains(live.features, feature) {
		return false
	}
	return s.hub.Publish(agentID, agenthub.Event{Type: eventType, Data: json.RawMessage(`{}`)})
}

// Reasons a detection refresh is refused with 409.
const (
	detectDisconnected = "agent_disconnected"
	detectUnsupported  = "unsupported"
)

// POST /api/v1/agents/{id}/detect
//
// Asks the agent to drop its cached proxy detection and report a fresh one
// with its next heartbeat, a few seconds later. The setup assistant and the
// certificate adoption dialog call it while they are open. Refused with 409
// when the agent has no open stream or predates the feature; the agent then
// still refreshes its detection by itself within minutes.
func (s *Server) handleAgentDetectNow(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	if _, err := s.db.GetAgent(id); err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	refuse := func(reason, msg string) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": msg, "reason": reason})
	}
	if s.hub == nil || !s.hub.Connected(id) {
		refuse(detectDisconnected, "agent is not connected")
		return
	}
	if live, ok := s.live.get(id, time.Now()); !ok || !slices.Contains(live.features, models.AgentFeatureDetectNow) {
		refuse(detectUnsupported, "this agent version refreshes its detection only on its own schedule")
		return
	}
	if !s.publishFeatureEvent(id, models.AgentFeatureDetectNow, agenthub.EventDetectNow) {
		refuse(detectDisconnected, "agent is not connected")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"message": "detection requested"})
}
