package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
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

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ch, unsubscribe := s.hub.Subscribe(id)
	defer unsubscribe()

	// Connecting is proof of life: refresh last_seen and, if the agent had been
	// marked offline, bring it back.
	s.markAgentOnline(r, id)

	// Send the current desired routes immediately so a freshly (re)connected
	// agent converges without waiting for the next reconcile tick.
	if s.pusher != nil {
		if err := s.pusher.PushAgentRoutes(id); err != nil {
			log.Printf("stream: initial route push for agent %s failed: %v", id, err)
		}
	}
	// Queued manual repairs go out on connect; new ones are sent when they are
	// created (handleCreateRepair).
	s.publishPendingManualRepairs(id)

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
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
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

	// An ack is also a sign of life.
	if err := s.db.UpdateAgentHeartbeat(id, ""); err != nil {
		log.Printf("ack: failed to refresh last_seen for agent %s: %v", id, err)
	}

	// Index reports by host so domain status converges, and round-trip each
	// rendered artifact into the central store keyed by its stable artifact ID.
	applied := make(map[string]bool, len(req.Reports))
	failed := make(map[string]string, len(req.Reports))
	for i := range req.Reports {
		rep := &req.Reports[i]
		if rep.Host != "" {
			if rep.Error != "" {
				failed[rep.Host] = rep.Error
			} else {
				applied[rep.Host] = true
			}
		}
		s.storeArtifactReport(r, id, rep)
		s.recordStandbyReport(id, rep)
	}

	domains, err := s.db.ListDomainsByAgent(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list domains")
		return
	}
	for i := range domains {
		dom := &domains[i]
		if dom.Status == models.DomainStatusDeleting {
			continue
		}
		zone, zErr := s.db.GetZone(dom.ZoneID)
		if zErr != nil {
			continue
		}
		fqdn := dom.FQDN(zone.Name)

		if msg, bad := failed[fqdn]; bad {
			if err := s.db.UpdateDomainStatus(dom.ID, models.DomainStatusError, msg); err != nil {
				log.Printf("ack: failed to set domain %d error: %v", dom.ID, err)
			}
			continue
		}
		if applied[fqdn] {
			var fallback []string
			if wildHost := caddygen.WildcardCertHost(*dom, zone.Name); wildHost != "" {
				fallback = append(fallback, wildHost)
			}
			if err := s.db.MarkDomainApplied(dom.ID, fqdn, caddygen.TLSPolicyForDomain(*dom) == proxymodel.TLSPolicyCentral, fallback...); err != nil {
				log.Printf("ack: failed to mark domain %d applied: %v", dom.ID, err)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// storeArtifactReport round-trips one agent-rendered artifact into the central
// versioned store (§3/B1). It creates the artifact on first sight (version 1) or
// appends a new version on semantic change; phantom versions from re-serialized
// content are gated out by the per-backend Equal in AppendConfigArtifactVersion.
// A failed apply records the apply_failed state with the agent's error rather
// than writing a (non-live) version. Every store write is audited with source +
// actor (invariant #5). Best-effort: store failures are logged, not fatal to the
// ACK (the agent already applied; status convergence above must still proceed).
func (s *Server) storeArtifactReport(r *http.Request, agentID string, rep *proxymodel.ArtifactReport) {
	if rep.ArtifactID == "" {
		return
	}

	existing, err := s.db.GetConfigArtifact(rep.ArtifactID)
	notFound := err != nil

	// Ownership guard: artifact IDs are a global namespace, but an agent may only
	// mutate its OWN artifacts. Refuse a cross-agent write (e.g. agent-2 ACKing
	// agent-1's artifact ID) — log it and leave the stored artifact untouched. This
	// is defense in depth alongside agent-scoped adopted IDs.
	if !notFound && existing.AgentID != agentID {
		log.Printf("ack: agent %s attempted to write artifact %s owned by agent %s; refusing", agentID, rep.ArtifactID, existing.AgentID)
		return
	}

	// Invariant #4: record the options the backend silently dropped (e.g.
	// force_https / TLS dropped because no certificate is available yet). Audit
	// them ONLY when this is a new artifact or its content changed — never on an
	// unchanged heartbeat re-ACK — so a route that stays persistently degraded (a
	// cert still pending or rate-limited) does not spam the activity feed with an
	// identical option_dropped line every few seconds. Gated on the content
	// checksum, independent of the store write below, so the drop is still recorded
	// even if persistence later fails.
	if notFound || existing.Content != rep.Content {
		s.auditDroppedOptions(r, rep)
	}

	// A per-artifact apply failure: flag the stored artifact (if any) as
	// apply_failed; nothing to version (the rendered content never went live).
	if rep.Error != "" {
		if !notFound {
			if sErr := s.db.SetConfigArtifactApplyState(rep.ArtifactID, models.ArtifactStateApplyFailed, rep.Error); sErr != nil {
				log.Printf("ack: failed to flag artifact %s apply_failed: %v", rep.ArtifactID, sErr)
			}
		}
		s.audit(r, "config_artifact", rep.ArtifactID, "apply_failed", rep.Error)
		return
	}

	domainID := domainIDFromArtifactID(rep.ArtifactID)

	if notFound {
		art := &models.ConfigArtifact{
			ID:      rep.ArtifactID,
			AgentID: agentID,
			Backend: rep.Backend,
			Target: models.Target{
				Kind: rep.TargetKind,
				Path: rep.TargetPath,
			},
			Source:   models.ArtifactSourceGenerated,
			DomainID: domainID,
			Content:  rep.Content,
			Enabled:  rep.Enabled,
		}
		var cErr error
		occupant, lookupErr := s.db.GetConfigArtifactByTarget(agentID, rep.TargetKind, rep.TargetPath)
		adoptedPrefix := "adopt-" + agentID + "-"
		switch {
		case lookupErr != nil:
			cErr = lookupErr
		case occupant != nil && strings.HasPrefix(occupant.ID, adoptedPrefix) &&
			occupant.Source == models.ArtifactSourceGenerated && domainID != nil:
			cErr = s.db.ReplaceConfigArtifactTarget(occupant.ID, art, "agent:"+agentID, "canonical apply after restart adoption")
		default:
			cErr = s.db.CreateConfigArtifact(art, "agent:"+agentID, "initial apply")
		}
		if cErr != nil {
			log.Printf("ack: failed to create artifact %s: %v", rep.ArtifactID, cErr)
			return
		}
		s.audit(r, "config_artifact", rep.ArtifactID, "apply", "initial apply ("+rep.Host+")")
		return
	}

	prevVersion := existing.LiveVersion
	// An ACK reports what the host now runs; it never changes who owns the
	// artifact. A manual (pinned) artifact stays manual.
	ver, aErr := s.db.AppendConfigArtifactVersion(rep.ArtifactID, rep.Content, existing.Source, "agent:"+agentID, "apply")
	if aErr != nil {
		log.Printf("ack: failed to append artifact %s version: %v", rep.ArtifactID, aErr)
		return
	}
	// Only audit a genuine version bump; a no-op (semantic-equal re-serialization)
	// is not a config change worth an audit line.
	if ver != nil && ver.Version != prevVersion {
		s.audit(r, "config_artifact", rep.ArtifactID, "apply", fmt.Sprintf("applied version %d (%s)", ver.Version, rep.Host))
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
