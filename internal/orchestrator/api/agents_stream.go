package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/eventhub"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// streamKeepalive is how often the open stream emits a keepalive.
const streamKeepalive = 20 * time.Second

// streamLastSeenEvery is the least time between two last_seen writes from the
// keepalive. The agent's heartbeat refreshes last_seen as well; the keepalive
// only keeps a connected agent online when its heartbeats fail.
const streamLastSeenEvery = 30 * time.Second

// handleAgentStream is the agent's long-lived outbound connection (Server-Sent
// Events). The agent opens it and holds it; the orchestrator pushes config down
// it the instant anything changes. Because the agent dials out, this works
// behind NAT/firewalls with no inbound reachability — and the open connection
// itself is a strong liveness signal.
//
// GET /api/v1/agents/{id}/stream  (agent auth)
func (s *Server) handleAgentStream(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	if callerID, _ := r.Context().Value(ctxAgentID).(string); callerID != id {
		writeError(w, http.StatusForbidden, "agent can only stream for itself")
		return
	}
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "streaming not enabled")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	// Register before the headers go out: once the agent sees them it reports
	// this stream in its heartbeat, and the hub must already know it.
	streamID := newStreamID()
	ch, unsubscribe := s.hub.SubscribeStreamFrom(id, streamID, streamOrigin(r))
	defer func() {
		unsubscribe()
		// The dashboard shows the stream state; it is not stored.
		s.publish(eventhub.TopicAgent, id)
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set(models.StreamIDHeader, streamID)
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	// Connecting is proof of life: refresh last_seen and, if the agent had been
	// marked offline, bring it back.
	s.markAgentOnline(r, id)
	s.publish(eventhub.TopicAgent, id)

	// Send the current desired routes immediately so a freshly (re)connected
	// agent converges without waiting for the next reconcile tick, unless the
	// agent named the revision it runs and that is the desired one.
	if s.streamResumesInSync(id, r.Header.Get(models.LastEventIDHeader)) {
		log.Printf("stream: agent %s resumed in sync, no connect push", id)
	} else if t, ok := s.pusher.(routePushTracker); ok {
		if err := t.PushAgentRoutesNow(id); err != nil {
			log.Printf("stream: initial route push for agent %s failed: %v", id, err)
		}
	} else if s.pusher != nil {
		if err := s.pusher.PushAgentRoutes(id); err != nil {
			log.Printf("stream: initial route push for agent %s failed: %v", id, err)
		}
	}
	// Queued manual repairs go out on connect; new ones are sent when they are
	// created (handleCreateRepair).
	s.publishPendingManualRepairs(id)
	// Every new stream of a tunnel-capable agent gets its tunnel assignment
	// (an empty one when it has none), so a connector started from stored
	// state stops when its tunnel was taken away meanwhile.
	if s.tunnels != nil {
		s.tunnels.TunnelStreamConnected(id)
	}

	ctx := r.Context()
	ka := time.NewTicker(streamKeepalive)
	defer ka.Stop()
	lastSeenAt := time.Now()

	for {
		select {
		case <-ctx.Done():
			// Agent disconnected. We don't force the status offline here — the
			// agent's independent POST heartbeats (and the staleness sweeper)
			// own that, so a brief stream blip doesn't flap the agent.
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			writeSSEEvent(w, ev)
			flusher.Flush()
		case now := <-ka.C:
			// Refresh last_seen (blank IP = keep the known value) and ping.
			if now.Sub(lastSeenAt) >= streamLastSeenEvery {
				if err := s.db.UpdateAgentHeartbeat(id, ""); err != nil {
					log.Printf("stream: keepalive heartbeat for agent %s failed: %v", id, err)
				}
				lastSeenAt = now
			}
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

// streamResumesInSync reports whether the revision an agent named when it
// opened its stream is its current desired state. An agent without the
// header (older, or nothing applied cleanly) gets the connect push.
func (s *Server) streamResumesInSync(agentID, rev string) bool {
	if rev == "" {
		return false
	}
	t, ok := s.pusher.(streamRevisionTracker)
	return ok && t.NoteStreamRevision(agentID, rev)
}

// streamReportGrace is how young a stream may be and still be kept although
// the agent's heartbeat does not report it (agenthub.CheckReport). It covers a
// heartbeat that was put together before the stream was up and spent up to its
// 15 s timeout on the way.
var streamReportGrace = 20 * time.Second

// newStreamID returns a random ID for one agent stream.
func newStreamID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// checkStreamReport compares the stream an agent reports in its heartbeat
// with the hub. A stream the agent does not read is closed; the result tells
// the agent whether to drop its own stream because the hub does not hold it.
// An agent that sends no report (older version) is left alone.
func (s *Server) checkStreamReport(agentID string, report *models.AgentStreamReport) bool {
	if report == nil || s.hub == nil {
		return false
	}
	closed, stale := s.hub.CheckReport(agentID, report.Connected, report.ID, time.Now(), streamReportGrace)
	if closed > 0 {
		log.Printf("stream: closed %d stream(s) of agent %s that its heartbeat does not report (agent connected=%t)", closed, agentID, report.Connected)
	}
	if stale {
		log.Printf("stream: agent %s reports stream %s, which this orchestrator does not hold; asking it to reconnect", agentID, report.ID)
	}
	return stale
}

func (s *Server) publishPendingManualRepairs(agentID string) {
	operations, err := s.db.ListPendingUserRepairOperations(agentID, 500)
	if err != nil {
		log.Printf("stream: pending recovery requests for agent %s: %v", agentID, err)
		return
	}
	for _, operation := range operations {
		if len(operation.Steps) != 1 {
			continue
		}
		request := recoverymodel.RepairRequest{
			OperationID: operation.OperationID, DiagnosticID: operation.DiagnosticID,
			Action: operation.Action, StartedAt: operation.StartedAt, InitialStep: operation.Steps[0],
		}
		if !s.hub.PublishRepairRequest(agentID, request) {
			return
		}
	}
}

// writeSSEEvent serializes one event in the Server-Sent Events wire format.
func writeSSEEvent(w http.ResponseWriter, ev agenthub.Event) {
	data := ev.Data
	if len(data) == 0 {
		data = json.RawMessage("{}")
	}
	if id := sseLine(ev.ID); id != "" {
		_, _ = fmt.Fprintf(w, "id: %s\n", id)
	}
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
}

// sseLine drops line breaks, which would end the field early.
func sseLine(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

// markAgentOnline refreshes last_seen and flips an offline agent back to adopted.
func (s *Server) markAgentOnline(r *http.Request, id string) {
	agent, err := s.db.GetAgent(id)
	if err != nil {
		return
	}
	if err := s.db.UpdateAgentHeartbeat(id, ""); err != nil {
		log.Printf("stream: failed to refresh last_seen for agent %s: %v", id, err)
	}
	if agent.Status == models.AgentStatusOffline {
		if err := s.db.UpdateAgentStatus(id, models.AgentStatusAdopted); err != nil {
			log.Printf("stream: failed to mark agent %s online: %v", id, err)
		} else {
			s.audit(r, "agent", id, "status_change", "agent came back online (stream)")
		}
	}
}

// handleAgentRoutesAck records the agent's atomic apply-ACK after an intent push
// (§3/B1). Each report carries the artifact the agent *rendered natively* plus
// its checksum; the orchestrator round-trips that rendered content into the
// central versioned store (create-or-append) so the store is authoritative
// without modeling the host, and converges each domain's status. This is how
// state converges for NAT'd agents, where the orchestrator can't read back
// inbound.
//
// POST /api/v1/agents/{id}/routes/ack  (agent auth)
func (s *Server) handleAgentRoutesAck(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	if callerID, _ := r.Context().Value(ctxAgentID).(string); callerID != id {
		writeError(w, http.StatusForbidden, "agent can only ack for itself")
		return
	}

	var req proxymodel.ApplyAck
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	boundAckTexts(&req)

	// The agent answered either way, so a held-back change may go out. A
	// result that could not be stored is not re-pushed here: with the
	// database failing that would loop; the next reconcile tick converges it.
	if req.ApplyError != "" {
		log.Printf("ack: agent %s: apply not clean: %s", id, req.ApplyError)
	}
	err := s.applyRoutesAck(r, id, req.Reports)
	if t, ok := s.pusher.(routePushTracker); ok {
		t.NoteRoutesAck(id, req)
	}
	if err != nil {
		log.Printf("ack: agent %s: %v", id, err)
		writeError(w, http.StatusInternalServerError, "failed to store apply result")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// maxAckWarnings bounds the dropped options one report lists.
const maxAckWarnings = 64

// boundAckTexts cuts the free texts of an ACK to maxAgentText: they end up in
// the activity log, the notifications and the domain list.
func boundAckTexts(ack *proxymodel.ApplyAck) {
	ack.ApplyError = truncateRunes(ack.ApplyError, maxAgentText)
	for i := range ack.Reports {
		rep := &ack.Reports[i]
		rep.Error = truncateRunes(rep.Error, maxAgentText)
		if len(rep.Warnings) > maxAckWarnings {
			rep.Warnings = rep.Warnings[:maxAckWarnings]
		}
		for j := range rep.Warnings {
			rep.Warnings[j] = truncateRunes(rep.Warnings[j], maxAgentText)
		}
	}
}

// auditDroppedOptions records the backend's silently-dropped options (invariant
// #4 — e.g. force_https or TLS dropped because no certificate is available yet)
// to the central audit log so the operator can see what was degraded. It is
// called ONLY when the artifact is first stored or its content genuinely changes
// — never on an unchanged re-ACK — so a route that stays persistently degraded
// (a cert still pending / rate-limited) does not spam the activity feed with an
// identical option_dropped line on every heartbeat.
func (s *Server) auditDroppedOptions(r *http.Request, rep *proxymodel.ArtifactReport) {
	for _, w := range rep.Warnings {
		s.auditAs(r, models.AuditSourceAgent, "config_artifact", rep.ArtifactID, "option_dropped",
			fmt.Sprintf("%s (%s)", w, rep.Host))
	}
}

// domainIDFromArtifactID recovers the domain ID from a generated artifact's
// stable identity ("dom-<id>", or "dom-<id>-sb-<agent hash>" for a failover
// standby route, db.StandbyArtifactID), mirroring the reconciler's
// artifactIDForDomain. Returns nil for an artifact whose ID is not in that
// form (e.g. adopted files).
func domainIDFromArtifactID(artifactID string) *int64 {
	const prefix = "dom-"
	if !strings.HasPrefix(artifactID, prefix) {
		return nil
	}
	rest := artifactID[len(prefix):]
	if i := strings.Index(rest, "-sb-"); i > 0 {
		rest = rest[:i]
	}
	v, err := strconv.ParseInt(rest, 10, 64)
	if err != nil {
		return nil
	}
	return &v
}

// triggerAgentPush pushes an agent's desired routes over its live stream after a
// domain change, so connected agents converge instantly instead of waiting for
// the reconcile tick. Best-effort and a no-op when streaming isn't wired up or
// the agent isn't connected.
func (s *Server) triggerAgentPush(serverID string) {
	if s.pusher == nil {
		return
	}
	srv, err := s.db.GetServer(serverID)
	if err != nil {
		return
	}
	if err := s.pusher.PushAgentRoutes(srv.AgentID); err != nil {
		log.Printf("push: failed to push routes to agent %s: %v", srv.AgentID, err)
	}
}
