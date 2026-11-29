package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/nginxparse"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// This file implements the §6 "mask" config UX on top of the artifact store:
//
//   - GET  /artifacts/{id}/mask        — best-effort parse the live content into
//     the structured Route view (the toggleable form). Never destroys text: the
//     response carries `ok`, the recovered `route`, plus any `unparsed` bytes and
//     `notes` so the UI can fall back to raw where the mask is uncertain.
//   - PUT  /artifacts/{id}/content     — raw-edit an artifact. The content is
//     syntax-checked first (400 with line/column on failure). Editing a
//     `generated` artifact's text flips its source to `manual` (we can no longer
//     re-render without losing the edit). Audited; re-pushed; applying until the
//     agent's ACK.
//   - POST /artifacts/{id}/reset-to-model — re-render a (formerly generated)
//     artifact from its domain intent and re-attach it as `generated`, discarding
//     the manual edit. Audited; re-pushed.
//
// The mask is a view, never a lossy owner (§6): a non-OK parse leaves the raw
// text authoritative and the UI shows the form read-only/advisory.

// maskResponse is the structured-view payload for the form⇄raw toggle.
type maskResponse struct {
	// Backend is the artifact's backend, so the UI greys options the backend
	// cannot express (capability-aware UI, §8).
	Backend string `json:"backend"`
	// OK reports whether the parse fully represents the content (a lossless
	// round-trip). When false the UI keeps raw authoritative and shows the form
	// advisory-only.
	OK bool `json:"ok"`
	// Route is the recovered structured mask (best-effort when OK is false).
	Route proxymodel.Route `json:"route"`
	// Unparsed preserves verbatim every construct the parser could not map, so the
	// operator's bytes are never lost (§6).
	Unparsed []string `json:"unparsed,omitempty"`
	// Notes explains, advisory, why the parse is not clean.
	Notes []string `json:"notes,omitempty"`
}

// GET /api/v1/artifacts/{id}/mask — parse the live content into the structured
// mask (§6). Pure read; never mutates the artifact.
func (s *Server) handleArtifactMask(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	art, err := s.db.GetConfigArtifact(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}

	resp := maskResponse{Backend: art.Backend}
	switch art.Backend {
	case "nginx":
		res := nginxparse.Parse(art.Content)
		resp.OK = res.OK
		resp.Route = res.Route
		resp.Unparsed = res.Unparsed
		resp.Notes = res.Notes
	case "caddy":
		// Built-in Caddy artifacts are route JSON; a structured caddy mask parser
		// is future work (§6 "starts primitive, grows"). Surface raw-only cleanly
		// rather than pretend a parse: OK=false, no destruction.
		resp.OK = false
		resp.Notes = []string{"structured mask not yet available for the caddy backend; edit raw"}
	default:
		resp.OK = false
		resp.Notes = []string{fmt.Sprintf("no structured mask for backend %q; edit raw", art.Backend)}
	}

	writeJSON(w, http.StatusOK, resp)
}

// PUT /api/v1/artifacts/{id}/content — raw-edit the artifact. Body:
// {"content": "..."}. Editing a `generated` artifact flips it to `manual` (§6:
// we can no longer re-render without losing the edit). Records a new version and
// re-pushes the owning agent so the edit is applied to the host.
func (s *Server) handleEditArtifactContent(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	art, err := s.db.GetConfigArtifact(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}

	var body struct {
		Content string `json:"content"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Refuse content the agent could never apply, before it becomes the live
	// version and takes the domain down (the reconciler would push it and the
	// agent would fail the whole route).
	if vErr := validateArtifactContent(art.Backend, body.Content); vErr != nil {
		writeError(w, http.StatusBadRequest, vErr.Error())
		return
	}

	// A raw edit always lands as manual: even a generated artifact, once
	// hand-edited, can no longer be re-rendered without losing the edit (§6).
	wasGenerated := art.Source == models.ArtifactSourceGenerated
	note := "raw edit"
	if wasGenerated {
		note = "raw edit (generated → manual)"
	}

	ver, changed, err := s.db.StageConfigArtifactVersion(id, body.Content, models.ArtifactSourceManual, actorFromCtx(r), note)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save edit")
		return
	}
	if !changed {
		writeJSON(w, http.StatusOK, ver)
		return
	}
	s.audit(r, "config_artifact", id, "edit", note)

	if updated, gErr := s.db.GetConfigArtifact(id); gErr == nil {
		s.reapplyArtifact(updated)
	}
	writeJSON(w, http.StatusOK, ver)
}

// validateArtifactContent checks raw config text before it is stored as a new
// version, with the same bar the agent applies first: built-in Caddy needs one
// JSON route object (caddygen refuses anything else), the file backends need
// non-empty text with balanced braces / sections. It is a cheap syntax check;
// the proxy's own config test on the host stays the final word.
func validateArtifactContent(backend, content string) error {
	if strings.TrimSpace(content) == "" {
		return errors.New("config is empty")
	}
	switch backend {
	case "caddy":
		return validateCaddyRouteJSON(content)
	case "nginx":
		return checkBalancedBraces(content)
	case "apache":
		return checkApacheSections(content)
	}
	return nil
}

// validateCaddyRouteJSON reports a JSON syntax error with its line and column,
// so the editor can point at it.
func validateCaddyRouteJSON(content string) error {
	var v any
	if err := json.Unmarshal([]byte(content), &v); err != nil {
		if strings.Contains(err.Error(), "unexpected end of JSON input") {
			return errors.New("invalid JSON: the config ends early (missing closing bracket or quote?)")
		}
		var syn *json.SyntaxError
		if errors.As(err, &syn) {
			line, col := lineCol(content, syn.Offset)
			return fmt.Errorf("invalid JSON at line %d, column %d: %s", line, col, syn.Error())
		}
		return fmt.Errorf("invalid JSON: %v", err)
	}
	if _, ok := v.(map[string]any); !ok {
		return errors.New("a Caddy route must be one JSON object ({ ... })")
	}
	return nil
}

// lineCol turns a byte offset (as json.SyntaxError reports it, pointing just
// past the bad byte) into a 1-based line and column.
func lineCol(s string, offset int64) (int, int) {
	if offset > int64(len(s)) {
		offset = int64(len(s))
	}
	if offset > 0 {
		offset--
	}
	line, col := 1, 1
	for _, c := range s[:offset] {
		if c == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

// checkBalancedBraces finds an unmatched { or } in nginx config, skipping
// comments and quoted strings.
func checkBalancedBraces(content string) error {
	depth, line, openLine := 0, 1, 0
	var quote rune
	comment := false
	escaped := false
	for _, c := range content {
		if c == '\n' {
			line++
			comment = false
		}
		switch {
		case comment:
		case quote != 0:
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == quote {
				quote = 0
			}
		case c == '#':
			comment = true
		case c == '"' || c == '\'':
			quote = c
		case c == '{':
			if depth == 0 {
				openLine = line
			}
			depth++
		case c == '}':
			depth--
			if depth < 0 {
				return fmt.Errorf("unexpected } at line %d", line)
			}
		}
	}
	if depth > 0 {
		return fmt.Errorf("block opened at line %d is never closed (missing })", openLine)
	}
	return nil
}

// checkApacheSections finds an unmatched <Section> / </Section> pair in
// Apache config.
func checkApacheSections(content string) error {
	type open struct {
		name string
		line int
	}
	var stack []open
	for i, raw := range strings.Split(content, "\n") {
		l := strings.TrimSpace(raw)
		if !strings.HasPrefix(l, "<") || !strings.HasSuffix(l, ">") {
			continue
		}
		inner := strings.TrimSuffix(strings.TrimPrefix(l, "<"), ">")
		if strings.HasPrefix(inner, "/") {
			name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(inner, "/")))
			if len(stack) == 0 || stack[len(stack)-1].name != name {
				return fmt.Errorf("unexpected </%s> at line %d", name, i+1)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		name := strings.ToLower(strings.Fields(inner + " ")[0])
		stack = append(stack, open{name: name, line: i + 1})
	}
	if len(stack) > 0 {
		top := stack[len(stack)-1]
		return fmt.Errorf("<%s> opened at line %d is never closed", top.name, top.line)
	}
	return nil
}

// POST /api/v1/artifacts/{id}/reset-to-model — re-render a (formerly generated)
// artifact from its domain intent and re-attach it as `generated`, discarding the
// manual edit (§6 "reset to model"). Only valid for artifacts linked to a domain
// (DomainID set). Records a new generated version and re-pushes.
func (s *Server) handleResetArtifactToModel(w http.ResponseWriter, r *http.Request) {
	id := pathParam(r, "id")
	art, err := s.db.GetConfigArtifact(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	if art.DomainID == nil {
		writeError(w, http.StatusBadRequest, "artifact is not model-backed (no domain); cannot reset to model")
		return
	}

	content, err := s.renderModelContent(*art.DomainID, art.Backend)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "failed to re-render from model: "+err.Error())
		return
	}

	ver, _, err := s.db.StageConfigArtifactVersion(id, content, models.ArtifactSourceGenerated, actorFromCtx(r), "reset to model")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reset to model")
		return
	}
	s.audit(r, "config_artifact", id, "reset_to_model", fmt.Sprintf("re-rendered from domain %d (version %d)", *art.DomainID, ver.Version))

	if updated, gErr := s.db.GetConfigArtifact(id); gErr == nil {
		s.reapplyArtifact(updated)
	}
	writeJSON(w, http.StatusOK, ver)
}

// renderModelContent re-renders a domain's intent into native content for the
// given backend. For caddy it produces the route JSON the built-in path uses;
// for file backends (nginx) the agent owns native rendering (B1, §3), so the
// orchestrator re-attaches the artifact as generated and re-pushes — the agent
// re-renders on apply. Returns the caddy JSON or, for the agent-rendered case, an
// empty content the next apply-ACK fills with the agent's rendered bytes.
func (s *Server) renderModelContent(domainID int64, backend string) (string, error) {
	dom, err := s.db.GetDomain(domainID)
	if err != nil {
		return "", fmt.Errorf("domain not found")
	}
	srv, err := s.db.GetServer(dom.ServerID)
	if err != nil {
		return "", fmt.Errorf("server not found")
	}
	zone, err := s.db.GetZone(dom.ZoneID)
	if err != nil {
		return "", fmt.Errorf("zone not found")
	}

	routeAddrs, err := s.db.PathRouteAddrs(*dom)
	if err != nil {
		return "", err
	}
	intent := caddygen.ConfigFromDomain(*dom, dom.FQDN(zone.Name), srv.Address, routeAddrs)

	switch backend {
	case "caddy":
		route, gErr := caddygen.GenerateRoute(intent)
		if gErr != nil {
			return "", gErr
		}
		return string(route), nil
	case "nginx":
		// The agent renders nginx natively (it owns cert/htpasswd paths, §3). The
		// orchestrator cannot produce byte-faithful nginx here; re-attaching as
		// generated + re-pushing makes the agent re-render on the next apply and
		// round-trip the artifact back. Stage the intent's host as a marker so the
		// stored version is non-empty and meaningful until the apply-ACK updates it.
		return fmt.Sprintf("# regenerated from model for %s; agent re-renders on apply\n", intent.Host), nil
	default:
		return "", fmt.Errorf("unsupported backend %q", backend)
	}
}
