package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/apachegen"
	"github.com/NurRobin/NurProxy/internal/shared/configeq"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/nginxgen"
)

// This file implements the drift-review API (§11, Phase 3): list config
// artifacts (with their drift state), inspect version history, and resolve drift
// via Accept / Reject / Rollback — plus bulk accept-all / reject-all for the
// >3-artifacts case (e.g. after an OS package update). Every state-changing
// action is audited with source + actor (invariant #5), and after a Reject or
// Rollback the agent's routes are re-pushed so the accepted/rolled-back content
// is re-applied to the host (the agent always dials out; we only push down its
// open stream, invariant #2).

// GET /api/v1/artifacts — list config artifacts, optionally filtered by agent,
// domain, source, apply_state, or drifted.
func (s *Server) handleListArtifacts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := db.ConfigArtifactFilter{
		AgentID:    q.Get("agent_id"),
		Source:     q.Get("source"),
		ApplyState: q.Get("apply_state"),
	}
	if v := q.Get("domain_id"); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			filter.DomainID = &id
		}
	}
	if v := q.Get("drifted"); v != "" {
		b := v == "true" || v == "1"
		filter.Drifted = &b
	}

	arts, err := s.db.ListConfigArtifacts(filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list artifacts")
		return
	}
	if arts == nil {
		arts = []models.ConfigArtifact{}
	}
	writeJSON(w, http.StatusOK, arts)
}

// GET /api/v1/artifacts/{id} — a single artifact with its current live state.
func (s *Server) handleGetArtifact(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	art, err := s.db.GetConfigArtifact(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	writeJSON(w, http.StatusOK, art)
}

// GET /api/v1/artifacts/{id}/versions — the append-only version history (newest
// first), for the dashboard's diff/rollback view.
func (s *Server) handleListArtifactVersions(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	if _, err := s.db.GetConfigArtifact(id); err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	versions, err := s.db.ListConfigArtifactVersions(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list versions")
		return
	}
	if versions == nil {
		versions = []models.ConfigArtifactVersion{}
	}
	writeJSON(w, http.StatusOK, versions)
}

// POST /api/v1/artifacts/{id}/accept — resolve drift by accepting the on-disk
// content as the new live version (§11). The agent reports the drifted content in
// its checksum/heartbeat, but the heartbeat carries only the checksum; the full
// drifted content is captured on the next apply-ACK. For the built-in Caddy path
// the operator-supplied content (the reviewed on-disk text) is what we accept, so
// Accept takes the content in the request body — the exact bytes shown in the
// diff the operator approved.
func (s *Server) handleAcceptArtifact(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	art, err := s.db.GetConfigArtifact(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}

	var body struct {
		// Content is the reviewed on-disk content to accept as the new live state.
		// When empty, Accept takes the on-disk bytes the agent captured on drift
		// (DriftContent) — so the dashboard's one-click Accept persists the
		// operator's actual edit.
		Content string `json:"content"`
	}
	_ = readJSON(r, &body)

	if body.Content == "" {
		switch {
		case art.DriftContent != "":
			body.Content = art.DriftContent
		case art.Drifted:
			// Only the checksum arrived (built-in Caddy, or a heartbeat that has not
			// carried the bytes yet). Accepting the stored content here would clear
			// the flag and pretend the host's change was kept, while the host's
			// actual bytes stay unknown.
			writeError(w, http.StatusConflict, "the host has not sent its changed content yet, so there is nothing to keep; overwrite the host change or wait for the next heartbeat")
			return
		default:
			body.Content = art.Content
		}
	}

	note := versionNote(noteAcceptDrift, nil, art.Source == models.ArtifactSourceGenerated && art.DomainID != nil)
	ver, err := s.db.AppendConfigArtifactVersion(id, body.Content, models.ArtifactSourceManual,
		actorFromCtx(r), note)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to accept drift")
		return
	}
	s.audit(r, "config_artifact", id, "accept", fmt.Sprintf("accepted on-disk content as version %d", ver.Version))
	writeJSON(w, http.StatusOK, ver)
}

// POST /api/v1/artifacts/{id}/reject — resolve drift by reverting: re-apply the
// stored (accepted) content to the host (§11). Clears the drift flag and re-pushes
// the agent's routes so the accepted state is re-applied over the on-disk change.
func (s *Server) handleRejectArtifact(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	cur, err := s.db.GetConfigArtifact(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	if refuseArtifactWithoutDomain(w, cur) {
		return
	}
	art, err := s.db.RejectConfigArtifactDrift(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	s.audit(r, "config_artifact", id, "reject", "reverted on-disk drift to accepted state")
	s.reapplyArtifact(art)
	writeJSON(w, http.StatusOK, art)
}

// artifactNoDomain is the 409 reason for editing, overwriting or rolling back
// an artifact that belongs to no domain. Only a domain's artifact is ever
// pushed to the agent (the desired state is built from domains), so such a
// change would be stored and wait in "applying" forever while the host keeps
// its file. Keeping the host's change (accept) stays allowed: it only records
// what is already on disk.
const artifactNoDomain = "no_domain"

// refuseArtifactWithoutDomain answers 409 "no_domain" and reports true when art
// belongs to no domain, so the caller stops before changing anything.
func refuseArtifactWithoutDomain(w http.ResponseWriter, art *models.ConfigArtifact) bool {
	if art.DomainID != nil {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":  "this config belongs to no domain, so NurProxy cannot apply changes to it; change the file on the host and keep the host change instead",
		"reason": artifactNoDomain,
	})
	return true
}

// artifactAlreadyCurrent is the 409 reason for restoring a version whose
// content equals the config in effect.
const artifactAlreadyCurrent = "already_current"

// POST /api/v1/artifacts/{id}/rollback — promote a prior version to live (§11)
// and re-apply it to the host. Body: {"version": N}. The result is pinned as
// manual (see db.RollbackConfigArtifact): a domain's settings stop applying to
// it until "reset to model", so the next reconcile cannot silently undo it.
// A version equal to the config in effect is refused with 409 "already_current".
// The custom error page and maintenance parts of an nginx or Apache version are
// left out (restorableContent).
func (s *Server) handleRollbackArtifact(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	var body struct {
		Version int `json:"version"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Version <= 0 {
		writeError(w, http.StatusBadRequest, "version must be a positive integer")
		return
	}

	art, err := s.db.GetConfigArtifact(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	if refuseArtifactWithoutDomain(w, art) {
		return
	}
	target, err := s.db.GetConfigArtifactVersion(id, body.Version)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Restoring what is already in effect would write no version and change
	// nothing on the host, yet still pin the artifact as manual: the history
	// would say "generated" while the domain's settings silently stop applying.
	backend := s.artifactBackend(art)
	restore := func(content string) string { return restorableContent(backend, content) }
	restored := restore(target.Content)
	if configeq.Equal(art.Backend, art.Content, target.Content) || configeq.Equal(art.Backend, art.Content, restored) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  fmt.Sprintf("version %d is the same as the config in effect; nothing to restore", body.Version),
			"reason": artifactAlreadyCurrent,
		})
		return
	}
	note := versionNote(noteRollback, map[string]string{"version": strconv.Itoa(body.Version)},
		art.Source == models.ArtifactSourceGenerated && art.DomainID != nil)
	ver, err := s.db.RollbackConfigArtifact(id, body.Version, restore, actorFromCtx(r), note)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	detail := fmt.Sprintf("rolled back to version %d (new live version %d, pinned as manual)", body.Version, ver.Version)
	if restored != target.Content {
		detail += "; its error page and maintenance parts were left out, a pinned config cannot carry them"
	}
	s.audit(r, "config_artifact", id, "rollback", detail)

	if art, gErr := s.db.GetConfigArtifact(id); gErr == nil {
		s.reapplyArtifact(art)
	}
	writeJSON(w, http.StatusOK, ver)
}

// restorableContent is a version's content as a rollback pushes it. A restored
// version goes to the agent as raw config, which cannot carry the custom error
// page or maintenance: their page files only travel with a rendered route, and
// the root helper refuses the directives.
func restorableContent(backend, content string) string {
	switch backend {
	case "nginx":
		return nginxgen.StripPages(content)
	case "apache":
		return apachegen.StripPages(content)
	}
	return content
}

// POST /api/v1/artifacts/bulk — combined accept / reject over the set of
// currently-drifted artifacts, the >3-drift bulk review (§11). Body:
// {"action": "accept"|"reject", "agent_id": "...", "ids": ["..."]}. agent_id
// scopes the action to one agent and ids to the artifacts the operator selected;
// without either every drifted artifact is resolved. accept keeps each host's
// captured on-disk bytes; an artifact whose bytes have not arrived yet (checksum
// only) is skipped, not accepted blind. reject reverts each to its accepted
// state and re-pushes.
func (s *Server) handleBulkArtifacts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action  string   `json:"action"`
		AgentID string   `json:"agent_id"`
		IDs     []string `json:"ids"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Action != "accept" && body.Action != "reject" {
		writeError(w, http.StatusBadRequest, "action must be 'accept' or 'reject'")
		return
	}

	drifted := true
	arts, err := s.db.ListConfigArtifacts(db.ConfigArtifactFilter{
		AgentID: body.AgentID,
		Drifted: &drifted,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list drifted artifacts")
		return
	}
	if body.IDs != nil {
		want := make(map[string]bool, len(body.IDs))
		for _, id := range body.IDs {
			want[id] = true
		}
		kept := arts[:0]
		for _, a := range arts {
			if want[a.ID] {
				kept = append(kept, a)
			}
		}
		arts = kept
	}

	resolved, skipped, skippedNoDomain := 0, 0, 0
	pushAgents := make(map[string]bool)
	for i := range arts {
		art := &arts[i]
		switch body.Action {
		case "accept":
			if art.DriftContent == "" {
				skipped++
				continue
			}
			if _, aErr := s.db.AppendConfigArtifactVersion(art.ID, art.DriftContent, models.ArtifactSourceManual, actorFromCtx(r),
				versionNote(noteBulkAcceptDrift, nil, art.Source == models.ArtifactSourceGenerated && art.DomainID != nil)); aErr != nil {
				continue
			}
			s.audit(r, "config_artifact", art.ID, "accept", "bulk accept drift")
		case "reject":
			// Nothing would re-apply the accepted content of an artifact
			// without a domain (see artifactNoDomain): skip it.
			if art.DomainID == nil {
				skipped++
				skippedNoDomain++
				continue
			}
			if reverted, rErr := s.db.RejectConfigArtifactDrift(art.ID); rErr == nil {
				s.audit(r, "config_artifact", art.ID, "reject", "bulk reject drift")
				pushAgents[reverted.AgentID] = true
			} else {
				continue
			}
		}
		resolved++
	}

	// Re-apply once per affected agent for reject (one push converges all of
	// that agent's artifacts).
	for agentID := range pushAgents {
		s.pushAgent(agentID)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"action":   body.Action,
		"resolved": resolved,
		"skipped":  skipped,
		// The part of skipped that belongs to no domain (reject only).
		"skipped_no_domain": skippedNoDomain,
		"total":             len(arts),
	})
}

// PUT /api/v1/agents/{id}/auto-reconcile — toggle the opt-in per-agent
// "auto-reconcile config" policy (§11). Body: {"enabled": true|false}.
func (s *Server) handleSetAutoReconcile(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	if _, err := s.db.GetAgent(id); err != nil {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.db.SetAgentAutoReconcileConfig(id, body.Enabled); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update policy")
		return
	}
	s.audit(r, "agent", id, "auto_reconcile_config", fmt.Sprintf("enabled=%t", body.Enabled))
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": body.Enabled})
}

// reapplyArtifact re-pushes the owning agent's routes so the artifact's accepted
// live content is re-applied to the host. Best-effort and a no-op when streaming
// isn't wired or the agent isn't connected (it converges on the next reconcile).
func (s *Server) reapplyArtifact(art *models.ConfigArtifact) {
	if art == nil {
		return
	}
	s.pushAgent(art.AgentID)
}

// pushAgent pushes an agent's desired routes over its live stream.
func (s *Server) pushAgent(agentID string) {
	if s.pusher == nil || agentID == "" {
		return
	}
	if err := s.pusher.PushAgentRoutes(agentID); err != nil {
		// Best-effort: the periodic reconcile converges if the push fails.
		_ = err
	}
}

// actorFromCtx returns the auth actor recorded by the middleware, defaulting to
// "unknown" so a version's actor is never blank.
func actorFromCtx(r *http.Request) string {
	if a, ok := r.Context().Value(ctxActor).(string); ok && a != "" {
		return a
	}
	return "unknown"
}

// Version notes are stored as a code plus query-style parameters
// ("rollback?pinned=1&version=3") so the dashboard can show them in the
// operator's language. Notes written before this scheme, and the agent's own
// "apply" / "initial apply", stay plain text; the dashboard maps those too.
const (
	noteRawEdit         = "raw_edit"
	noteAcceptDrift     = "accept_drift"
	noteBulkAcceptDrift = "bulk_accept_drift"
	noteRollback        = "rollback"
	noteResetToModel    = "reset_to_model"
	noteAdopted         = "adopted"
)

// versionNote encodes a note code with its parameters. pinned marks a change
// that turned a domain's generated route into a pinned (manual) one.
func versionNote(code string, params map[string]string, pinned bool) string {
	v := url.Values{}
	for k, p := range params {
		v.Set(k, p)
	}
	if pinned {
		v.Set("pinned", "1")
	}
	if len(v) == 0 {
		return code
	}
	return code + "?" + v.Encode()
}
