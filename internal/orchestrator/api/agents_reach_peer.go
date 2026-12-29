package api

import (
	"context"
	"encoding/json"
	"log"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/reach"
)

// A peer agent checks another agent (REQ-769, PR 11b). The orchestrator
// prefers it over its own view: a peer sits in another network, so its
// verdict holds even where the orchestrator would be a hairpin (next to the
// agent, or behind a reverse proxy that hides the agent's address).

// reachRunWait is a peer run waiting for its report.
type reachRunWait struct {
	proberID string
	ports    []int
	ch       chan models.ReachProbeReport
	// rejected is closed when the prober's report was refused, so the
	// orchestrator checks itself at once instead of waiting out reportWait.
	rejected chan struct{}
}

// reachPeerOutside reports whether a prober whose own address of family is
// peer looks at target from another network: another public IPv4 address, or
// another IPv6 /64. In dry-run a loopback prober address counts as public.
func reachPeerOutside(family string, target, peer netip.Addr, dry bool) bool {
	target, peer = target.Unmap(), peer.Unmap()
	switch family {
	case "v4":
		if !peer.Is4() || !target.Is4() {
			return false
		}
	case "v6":
		if !peer.Is6() || !target.Is6() {
			return false
		}
	default:
		return false
	}
	public := peer.IsGlobalUnicast() && !peer.IsPrivate()
	if !public && (!dry || !peer.IsLoopback()) {
		return false
	}
	if family == "v4" {
		return peer != target
	}
	p, _ := peer.Prefix(64)
	t, _ := target.Prefix(64)
	return p != t
}

// pickReachPeer chooses an agent that may check target's address of family:
// adopted, connected, announcing models.AgentFeatureReachProber and outside
// target's network (reachPeerOutside). Nil when there is none; with several,
// one at random so no single edge carries every check.
func (s *Server) pickReachPeer(targetID, family string, target netip.Addr, dry bool) *models.Agent {
	if s.hub == nil {
		return nil
	}
	agents, err := s.db.ListAgentsBrief()
	if err != nil {
		log.Printf("reachability: %v", err)
		return nil
	}
	now := time.Now()
	var candidates []models.Agent
	for _, a := range agents {
		if a.ID == targetID || a.Status != models.AgentStatusAdopted || !s.hub.Connected(a.ID) {
			continue
		}
		if live, ok := s.live.get(a.ID, now); !ok || !slices.Contains(live.features, models.AgentFeatureReachProber) {
			continue
		}
		own := a.PublicIP
		if family == "v6" {
			own = a.PublicIP6
		}
		addr, err := netip.ParseAddr(own)
		if err != nil || !reachPeerOutside(family, target, addr, dry) {
			continue
		}
		candidates = append(candidates, a)
	}
	if len(candidates) == 0 {
		return nil
	}
	return &candidates[rand.IntN(len(candidates))] //nolint:gosec // load spreading, not security
}

// reachPeerRun builds the run that checks target's address of family, or
// returns false when a peer has nothing to add: the address is not probed at
// all (CGNAT, not public), or a dry-run orchestrator has neither a loopback
// address to dial nor a simulated outcome to hand on.
func reachPeerRun(family string, addr netip.Addr, dry bool, t reachTarget) (models.ReachProbeRun, bool) {
	addr = addr.Unmap()
	loopback := dry && addr.IsLoopback()
	if ok, _ := reach.Eligible(addr, loopback); !ok {
		return models.ReachProbeRun{}, false
	}
	run := models.ReachProbeRun{Run: randomHex(16), Target: addr.String(), Family: family, Host: t.sni}
	if dry && !loopback {
		if t.ready == nil || t.ready.Simulated[family] == "" {
			return models.ReachProbeRun{}, false
		}
		run.Simulated = t.ready.Simulated[family]
	}
	if t.nonce != "" {
		run.Nonce, run.AnswerSHA256 = t.nonce, reach.AnswerDigest(t.answer)
	}
	if len(t.fingerprints) > models.ReachRunMaxFingerprints {
		run.Fingerprints = t.fingerprints[:models.ReachRunMaxFingerprints]
	} else {
		run.Fingerprints = t.fingerprints
	}
	for _, port := range []int{80, 443} {
		rp := models.ReachRunPort{Port: port}
		if loopback {
			rp.DialPort = t.dialPort(port)
		}
		run.Ports = append(run.Ports, rp)
	}
	if !run.Valid() && run.Host != "" {
		// A host name the prober would refuse (an internationalised name in
		// Unicode, say): check by address alone.
		run.Host = ""
	}
	return run, run.Valid()
}

// peerReach has a peer check one family. It returns the rows and the peer,
// or a nil peer when no peer qualifies or the peer did not report in time;
// the orchestrator then checks itself.
func (s *Server) peerReach(ctx context.Context, agent *models.Agent, family string, addr netip.Addr,
	dry bool, t reachTarget) ([]reach.Row, *models.Agent) {
	run, ok := reachPeerRun(family, addr, dry, t)
	if !ok {
		return nil, nil
	}
	peer := s.pickReachPeer(agent.ID, family, addr, dry)
	if peer == nil {
		return nil, nil
	}
	report := s.askPeerRun(ctx, peer.ID, run)
	if report == nil {
		log.Printf("reachability: agent %s: peer %s did not report, checking from the orchestrator", agent.ID, peer.ID)
		return nil, nil
	}
	rows := make([]reach.Row, 0, len(run.Ports))
	for _, p := range run.Ports {
		rows = append(rows, reach.Row{Family: family, Port: p.Port, Vantage: peer.ID,
			Result: judgePeerResult(*report, p.Port, run, t.answer)})
	}
	return rows, peer
}

// judgePeerResult turns a peer's result for port into a verdict. A peer
// cannot make a success up when the target served a probe route: "probe
// answered" needs the answer the orchestrator handed to the target, which
// the peer only knows by its digest. Without a route (existing mode) a
// success rests on the certificate fingerprint, which is public, so there
// the peer is taken at its word, as it is for a failure. A dry-run
// simulation is taken as it is (only a dry-run orchestrator sends one).
func judgePeerResult(report models.ReachProbeReport, port int, run models.ReachProbeRun, answer string) reach.Result {
	i := slices.IndexFunc(report.Results, func(r models.ReachRunResult) bool { return r.Port == port })
	if i < 0 {
		return reach.Result{State: models.ReachUnknown, Cause: models.ReachCauseNotDialed, Detail: "the peer did not report this port"}
	}
	r := report.Results[i]
	res := reach.Result{State: r.State, Cause: r.Cause, Detail: r.Detail}
	if r.State != models.ReachReachable || run.Simulated != "" {
		return res
	}
	switch {
	case run.Nonce != "":
		if answer != "" && r.Body == answer {
			return res
		}
	case len(run.Fingerprints) > 0:
		return res
	}
	return reach.Result{State: models.ReachUnknown, Cause: models.ReachCauseIdentityUnknown,
		Detail: "the peer reported success without proof"}
}

// askPeerRun sends the run to the prober and waits for its report. Nil when
// the event could not be sent, the report was refused or none came in time.
func (s *Server) askPeerRun(ctx context.Context, proberID string, run models.ReachProbeRun) *models.ReachProbeReport {
	ports := make([]int, 0, len(run.Ports))
	for _, p := range run.Ports {
		ports = append(ports, p.Port)
	}
	ch := make(chan models.ReachProbeReport, 1)
	rejected := make(chan struct{})
	rr := &s.reach
	rr.mu.Lock()
	rr.init()
	rr.runs[run.Run] = reachRunWait{proberID: proberID, ports: ports, ch: ch, rejected: rejected}
	rr.mu.Unlock()
	defer func() {
		rr.mu.Lock()
		delete(rr.runs, run.Run)
		rr.mu.Unlock()
	}()
	data, _ := json.Marshal(run)
	if !s.hub.Publish(proberID, agenthub.Event{Type: agenthub.EventReachProbeRun, Data: data}) {
		return nil
	}
	select {
	case report := <-ch:
		return &report
	case <-rejected:
		return nil
	case <-time.After(durationOr(rr.reportWait, 30*time.Second)):
		return nil
	case <-ctx.Done():
		return nil
	}
}

// POST /api/v1/agents/{id}/reach/report
//
// A peer reports the run the orchestrator sent it. Only a run sent to this
// very agent is accepted, once, with results for the ports it named.
func (s *Server) handleAgentReachReport(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	if callerID, _ := r.Context().Value(ctxAgentID).(string); callerID != id {
		writeError(w, http.StatusForbidden, "agent token does not match")
		return
	}
	var report models.ReachProbeReport
	if err := readJSON(r, &report); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rr := &s.reach
	rr.mu.Lock()
	wait, ok := rr.runs[report.Run]
	if ok && wait.proberID == id {
		// One report per run: a second one finds nothing.
		delete(rr.runs, report.Run)
	}
	rr.mu.Unlock()
	if !ok || wait.proberID != id {
		writeError(w, http.StatusNotFound, "no such run")
		return
	}
	if msg := checkReachReport(&report, wait.ports); msg != "" {
		// The run is gone from rr.runs, so this handler alone holds it.
		if wait.rejected != nil {
			close(wait.rejected)
		}
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	select {
	case wait.ch <- report:
	default:
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// checkReachReport validates a report against the ports of its run and trims
// its texts. It returns what is wrong, or "".
func checkReachReport(report *models.ReachProbeReport, ports []int) string {
	if len(report.Results) > len(ports) {
		return "more results than ports"
	}
	seen := map[int]bool{}
	for i := range report.Results {
		res := &report.Results[i]
		if !slices.Contains(ports, res.Port) || seen[res.Port] {
			return "result for a port that was not asked for"
		}
		seen[res.Port] = true
		if !models.ValidReachState(res.State) || !models.ValidReachCause(res.Cause) {
			return "unknown state or cause"
		}
		if (res.State == models.ReachReachable) != (res.Cause == models.ReachCauseOK) {
			return "state and cause do not fit"
		}
		if len(res.Body) > models.ReachProbeMaxBody {
			return "body too long"
		}
		res.Detail = truncateRunes(res.Detail, models.ReachRunMaxDetail)
	}
	return ""
}
