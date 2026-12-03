package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/reach"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// Reachability checks from the orchestrator (REQ-769). A check runs after
// adoption, after the agent's address changed, on request and every
// reachEvery; it never changes a domain's status.
const (
	reachEvery = 6 * time.Hour
	// reachProbeTTL is how long the agent keeps its probe route up.
	reachProbeTTL = 30
	// reachMaxParallel bounds how many agents are checked at once.
	reachMaxParallel = 4
	// reachAlertQuiet is the least time between two edge_unreachable alerts
	// of one agent while it stays unreachable.
	reachAlertQuiet = 6 * time.Hour
)

// reachRunner schedules the checks and holds what they need between the
// event to the agent and its ready answer. The zero value is ready to use.
type reachRunner struct {
	mu sync.Mutex
	// due is when an agent's next check may start.
	due     map[string]time.Time
	running map[string]bool
	// waiting maps a probe nonce to its agent and the channel of its ready
	// message.
	waiting map[string]reachWait
	// privatePeer is set for agents whose last heartbeat came from a
	// private address: the orchestrator then sits in the agent's network.
	privatePeer map[string]bool
	// confirm is set when a check found the agent unreachable and a second
	// check is due before an alert goes out; alerted is when the last alert
	// went out.
	confirm map[string]bool
	alerted map[string]time.Time

	// Knobs, zero for the defaults (tests shorten them).
	readyWait    time.Duration
	retryAfter   time.Duration
	confirmAfter time.Duration
	tick         time.Duration
	dial         reach.Dialer
}

type reachWait struct {
	agentID string
	ch      chan models.ReachProbeReady
}

func (rr *reachRunner) init() {
	if rr.due == nil {
		rr.due = map[string]time.Time{}
		rr.running = map[string]bool{}
		rr.waiting = map[string]reachWait{}
		rr.privatePeer = map[string]bool{}
		rr.confirm = map[string]bool{}
		rr.alerted = map[string]time.Time{}
	}
}

func durationOr(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// requestReachCheck makes an agent's check due after delay. An earlier due
// time already set is kept.
func (s *Server) requestReachCheck(agentID string, delay time.Duration) {
	rr := &s.reach
	rr.mu.Lock()
	defer rr.mu.Unlock()
	rr.init()
	at := time.Now().Add(delay)
	if cur, ok := rr.due[agentID]; ok && cur.Before(at) {
		return
	}
	rr.due[agentID] = at
}

// noteReachPeer remembers whether an agent's heartbeat came from a private
// address (see reachRunner.privatePeer).
func (s *Server) noteReachPeer(agentID string, r *http.Request) {
	_, public := publicPeer(r)
	rr := &s.reach
	rr.mu.Lock()
	defer rr.mu.Unlock()
	rr.init()
	rr.privatePeer[agentID] = !public
}

// StartReachLoop runs the scheduled reachability checks until ctx ends.
func (s *Server) StartReachLoop(ctx context.Context) {
	go func() {
		tick := durationOr(s.reach.tick, 2*time.Second)
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		sem := make(chan struct{}, reachMaxParallel)
		// The first periodic sweep waits a minute, so agents have reconnected
		// and reported their address after an orchestrator restart.
		nextSweep := time.Now().Add(time.Minute)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if now := time.Now(); now.After(nextSweep) {
				s.sweepReachDue()
				nextSweep = now.Add(10 * time.Minute)
			}
			for _, id := range s.takeDueReach() {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				go func(id string) {
					defer func() { <-sem }()
					s.runReachCheck(ctx, id)
				}(id)
			}
		}
	}()
}

// takeDueReach returns the agents whose check is due and marks them running.
func (s *Server) takeDueReach() []string {
	rr := &s.reach
	rr.mu.Lock()
	defer rr.mu.Unlock()
	rr.init()
	now := time.Now()
	var out []string
	for id, at := range rr.due {
		if at.After(now) || rr.running[id] {
			continue
		}
		delete(rr.due, id)
		rr.running[id] = true
		out = append(out, id)
	}
	return out
}

// sweepReachDue makes every adopted agent with an address due whose last
// check is older than reachEvery.
func (s *Server) sweepReachDue() {
	last, err := s.db.LastReachabilityChecks(models.ReachVantageOrchestrator)
	if err != nil {
		log.Printf("reachability: %v", err)
		return
	}
	agents, err := s.db.ListAgentsBrief()
	if err != nil {
		log.Printf("reachability: %v", err)
		return
	}
	for _, a := range agents {
		if a.Status != models.AgentStatusAdopted || (a.PublicIP == "" && a.PublicIP6 == "") {
			continue
		}
		if at, ok := last[a.ID]; !ok || time.Since(at) >= reachEvery {
			s.requestReachCheck(a.ID, 0)
		}
	}
}

func (s *Server) reachRunning(agentID string) bool {
	s.reach.mu.Lock()
	defer s.reach.mu.Unlock()
	return s.reach.running[agentID] || !s.reach.due[agentID].IsZero()
}

// reachSoon is how close a due check must be to count as "checking" for the
// dashboard. The confirmation check after a failure is minutes away; until
// then the result stands and nothing is shown as running.
const reachSoon = 30 * time.Second

// reachChecking reports whether a check of the agent runs or starts soon.
func (s *Server) reachChecking(agentID string) bool {
	s.reach.mu.Lock()
	defer s.reach.mu.Unlock()
	due := s.reach.due[agentID]
	return s.reach.running[agentID] || (!due.IsZero() && time.Until(due) <= reachSoon)
}

// randomHex returns n random bytes as hex.
func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// askReachProbe sends the agent a reach_probe event and waits for its ready
// message. It returns nil when the agent cannot take part (not connected,
// older version) or did not answer in time.
func (s *Server) askReachProbe(ctx context.Context, agentID string) (*models.ReachProbeReady, string) {
	if s.hub == nil || !s.hub.Connected(agentID) {
		return nil, ""
	}
	if live, ok := s.live.get(agentID, time.Now()); !ok || !slices.Contains(live.features, models.AgentFeatureReachProbe) {
		return nil, ""
	}
	req := models.ReachProbeRequest{Nonce: randomHex(16), Answer: randomHex(16), TTL: reachProbeTTL}
	ch := make(chan models.ReachProbeReady, 1)
	rr := &s.reach
	rr.mu.Lock()
	rr.init()
	rr.waiting[req.Nonce] = reachWait{agentID: agentID, ch: ch}
	rr.mu.Unlock()
	defer func() {
		rr.mu.Lock()
		delete(rr.waiting, req.Nonce)
		rr.mu.Unlock()
	}()
	data, _ := json.Marshal(req)
	if !s.hub.Publish(agentID, agenthub.Event{Type: agenthub.EventReachProbe, Data: data}) {
		return nil, ""
	}
	select {
	case ready := <-ch:
		if !ready.Installed {
			return &ready, ""
		}
		return &ready, req.Answer
	case <-time.After(durationOr(rr.readyWait, 10*time.Second)):
		return nil, ""
	case <-ctx.Done():
		return nil, ""
	}
}

// POST /api/v1/agents/{id}/reach/ready
//
// The agent confirms that its probe route is live (or why it is not). Only a
// nonce the orchestrator sent to this very agent is accepted.
func (s *Server) handleAgentReachReady(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	var ready models.ReachProbeReady
	if err := readJSON(r, &ready); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ready.Error = truncateRunes(ready.Error, 300)
	if len(ready.Simulated) > 2 {
		writeError(w, http.StatusBadRequest, "too many simulated families")
		return
	}
	rr := &s.reach
	rr.mu.Lock()
	wait, ok := rr.waiting[ready.Nonce]
	rr.mu.Unlock()
	if !ok || wait.agentID != id {
		writeError(w, http.StatusNotFound, "no such probe")
		return
	}
	select {
	case wait.ch <- ready:
	default:
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// reachIdentity finds an active domain of the agent with a central
// certificate: its name is sent as SNI on 443 and the certificate's
// fingerprint proves an existing-mode proxy answered.
func (s *Server) reachIdentity(agentID string) (sni string, fingerprints []string) {
	domains, err := s.db.ListDomainsByAgent(agentID)
	if err != nil {
		return "", nil
	}
	for _, d := range domains {
		if d.Status != models.DomainStatusActive {
			continue
		}
		zone, err := s.db.GetZone(d.ZoneID)
		if err != nil || zone == nil {
			continue
		}
		fqdn := d.FQDN(zone.Name)
		if sni == "" {
			sni = fqdn
		}
		for _, host := range []string{fqdn, "*." + zone.Name} {
			cert, err := s.db.GetCertificate(host)
			if err != nil {
				continue
			}
			if fp := leafFingerprint(cert.CertPEM); fp != "" {
				return fqdn, []string{fp}
			}
		}
	}
	return sni, nil
}

// leafFingerprint is the hex SHA-256 of the first certificate in a PEM bundle.
func leafFingerprint(bundle string) string {
	block, _ := pem.Decode([]byte(bundle))
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

func (s *Server) reachDryRun() bool { return s.dnsDryRun || s.acmeDryRun }

// runReachCheck checks one agent and stores the result.
func (s *Server) runReachCheck(ctx context.Context, agentID string) {
	rr := &s.reach
	defer func() {
		rr.mu.Lock()
		delete(rr.running, agentID)
		rr.mu.Unlock()
	}()
	agent, err := s.db.GetAgent(agentID)
	if err != nil || agent.Status != models.AgentStatusAdopted {
		return
	}
	rows := s.checkAgentReach(ctx, agent)
	if err := s.db.ReplaceAgentReachability(agentID, models.ReachVantageOrchestrator, rows); err != nil {
		log.Printf("reachability: agent %s: %v", agentID, err)
		return
	}
	s.alertReach(agent, rows)
}

// checkAgentReach probes every reported family on 80 and 443.
func (s *Server) checkAgentReach(ctx context.Context, agent *models.Agent) []models.AgentReachability {
	type family struct{ name, addr string }
	var families []family
	for _, f := range []family{{"v4", agent.PublicIP}, {"v6", agent.PublicIP6}} {
		if f.addr != "" {
			families = append(families, f)
		}
	}
	if len(families) == 0 {
		return nil
	}
	dry := s.reachDryRun()
	ready, answer := s.askReachProbe(ctx, agent.ID)
	nonce := ""
	if ready != nil && answer != "" {
		nonce = ready.Nonce
	}
	sni, fingerprints := s.reachIdentity(agent.ID)
	dial := s.reach.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}

	var rows []reach.Row
	for _, f := range families {
		addr, err := netip.ParseAddr(f.addr)
		for _, port := range []int{80, 443} {
			res := s.reachOne(ctx, addr, err == nil, port, dry, ready, nonce, answer, sni, fingerprints, dial, f.name)
			rows = append(rows, reach.Row{Family: f.name, Port: port, Result: res})
		}
	}
	// A dry-run orchestrator stands in loopback for a public address, so
	// the sandbox is never treated as a hairpin.
	s.reach.mu.Lock()
	hairpin := !dry && s.reach.privatePeer[agent.ID]
	s.reach.mu.Unlock()
	rows = reach.Finalize(rows, hairpin)

	now := time.Now().UTC()
	out := make([]models.AgentReachability, 0, len(rows))
	for _, r := range rows {
		out = append(out, models.AgentReachability{
			AgentID: agent.ID, Family: r.Family, Port: r.Port, State: r.State, Cause: r.Cause,
			Vantage: models.ReachVantageOrchestrator, Detail: truncateRunes(r.Detail, 300), CheckedAt: now,
		})
	}
	return out
}

func (s *Server) reachOne(ctx context.Context, addr netip.Addr, parsed bool, port int, dry bool,
	ready *models.ReachProbeReady, nonce, answer, sni string, fingerprints []string, dial reach.Dialer, family string) reach.Result {
	if !parsed {
		return reach.Result{State: models.ReachUnknown, Cause: models.ReachCauseNotPublic, Detail: "the reported address does not parse"}
	}
	loopback := dry && addr.Unmap().IsLoopback()
	if ok, res := reach.Eligible(addr, loopback); !ok {
		return res
	}
	if dry && !loopback {
		// The sandbox has no network: an address outside loopback is never
		// dialed. A dry-run agent may say what an outside prober would see.
		if ready != nil {
			return reach.Simulate(ready.Simulated[family])
		}
		return reach.Simulate("")
	}
	check := reach.Check{Addr: addr, Port: port, Nonce: nonce, Answer: answer, SNI: sni, Fingerprints: fingerprints}
	if loopback && ready != nil {
		if port == 80 {
			check.DialPort = ready.HTTPPort
		} else {
			check.DialPort = ready.HTTPSPort
		}
	}
	res := reach.Run(ctx, check, dial)
	if res.State != models.ReachReachable && nonce != "" {
		// A route apply on the agent clears the probe route for a moment;
		// one retry rules that out.
		select {
		case <-time.After(durationOr(s.reach.retryAfter, 2*time.Second)):
		case <-ctx.Done():
			return res
		}
		res = reach.Run(ctx, check, dial)
	}
	return res
}

// alertReach writes the debounced edge_unreachable alert: a check that finds
// the agent unreachable schedules a second one, and only when that agrees is
// the alert written, then at most once per reachAlertQuiet while it lasts.
func (s *Server) alertReach(agent *models.Agent, rows []models.AgentReachability) {
	var down []string
	for _, r := range rows {
		if r.State == models.ReachUnreachable {
			down = append(down, fmt.Sprintf("IPv%s port %d: %s", strings.TrimPrefix(r.Family, "v"), r.Port, r.Cause))
		}
	}
	rr := &s.reach
	rr.mu.Lock()
	rr.init()
	if len(down) == 0 {
		delete(rr.confirm, agent.ID)
		delete(rr.alerted, agent.ID)
		rr.mu.Unlock()
		return
	}
	if at, ok := rr.alerted[agent.ID]; ok && time.Since(at) < reachAlertQuiet {
		rr.mu.Unlock()
		return
	}
	if !rr.confirm[agent.ID] {
		rr.confirm[agent.ID] = true
		rr.mu.Unlock()
		s.requestReachCheck(agent.ID, durationOr(rr.confirmAfter, 2*time.Minute))
		return
	}
	delete(rr.confirm, agent.ID)
	rr.alerted[agent.ID] = time.Now()
	rr.mu.Unlock()
	if err := s.db.InsertAuditLog(&models.AuditLogEntry{
		EntityType: "agent", EntityID: agent.ID, Action: "edge_unreachable", Actor: "system", Source: "system",
		Details: "not reachable from the orchestrator: " + strings.Join(down, ", "),
	}); err != nil {
		log.Printf("failed to insert audit log: %v", err)
	}
}

// reachabilityResponse is the answer of GET /api/v1/agents/{id}/reachability.
type reachabilityResponse struct {
	AgentID string `json:"agent_id"`
	// Checking is set while a check runs or starts within reachSoon.
	Checking bool                       `json:"checking"`
	Results  []models.AgentReachability `json:"results"`
	// Hairpin is set when the agent's heartbeat comes from a private
	// address, so the orchestrator's view is from inside its network.
	Hairpin bool `json:"hairpin"`
}

// GET /api/v1/agents/{id}/reachability
func (s *Server) handleGetAgentReachability(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	if _, err := s.db.GetAgent(id); err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	rows, err := s.db.ListAgentReachability(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load reachability")
		return
	}
	s.reach.mu.Lock()
	hairpin := !s.reachDryRun() && s.reach.privatePeer[id]
	s.reach.mu.Unlock()
	writeJSON(w, http.StatusOK, reachabilityResponse{AgentID: id, Checking: s.reachChecking(id), Results: rows, Hairpin: hairpin})
}

// POST /api/v1/agents/{id}/reachability/check
//
// Starts a check now; the result shows up in GET .../reachability a few
// seconds later. Refused with 409 for an agent that is not adopted.
func (s *Server) handleCheckAgentReachability(w http.ResponseWriter, r *http.Request) {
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
	s.requestReachCheck(id, 0)
	s.audit(r, "agent", id, "reachability_check", "reachability check requested")
	writeJSON(w, http.StatusAccepted, map[string]string{"message": "check started"})
}
