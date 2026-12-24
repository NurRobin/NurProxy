package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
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

	backend := s.artifactBackend(art)
	resp := maskResponse{Backend: backend}
	switch backend {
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
		resp.Notes = []string{fmt.Sprintf("no structured mask for backend %q; edit raw", backend)}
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
	if refuseArtifactWithoutDomain(w, art) {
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
	if vErr := validateArtifactContent(s.artifactBackend(art), body.Content); vErr != nil {
		writeError(w, http.StatusBadRequest, vErr.Error())
		return
	}

	// A raw edit always lands as manual: even a generated artifact, once
	// hand-edited, can no longer be re-rendered without losing the edit (§6).
	wasGenerated := art.Source == models.ArtifactSourceGenerated
	note := versionNote(noteRawEdit, nil, wasGenerated && art.DomainID != nil)

	ver, changed, err := s.db.StageConfigArtifactVersion(id, body.Content, models.ArtifactSourceManual, actorFromCtx(r), note)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save edit")
		return
	}
	if !changed {
		writeJSON(w, http.StatusOK, ver)
		return
	}
	audit := "raw edit"
	if wasGenerated {
		audit = "raw edit (generated → manual)"
	}
	s.audit(r, "config_artifact", id, "edit", audit)

	if updated, gErr := s.db.GetConfigArtifact(id); gErr == nil {
		s.reapplyArtifact(updated)
	}
	writeJSON(w, http.StatusOK, ver)
}

// artifactBackend is the proxy that applies the artifact now. For a domain's
// artifact that is the serving agent's current backend (backendForDomain, the
// same rule handleUpdateDomainConfig and the reconciler use), not the label
// stored on the artifact, which can be stale after the agent switched proxy
// mode. Artifacts without a domain keep their stored backend.
func (s *Server) artifactBackend(art *models.ConfigArtifact) string {
	if art.DomainID == nil {
		return art.Backend
	}
	dom, err := s.db.GetDomain(*art.DomainID)
	if err != nil {
		return art.Backend
	}
	srv, err := s.db.GetServer(dom.ServerID)
	if err != nil {
		return art.Backend
	}
	return s.backendForDomain(srv)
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
	obj, ok := v.(map[string]any)
	if !ok {
		return errors.New("a Caddy route must be one JSON object ({ ... })")
	}
	return checkCaddyRoute(obj, "")
}

// checkCaddyRoute checks the parts of a route Caddy would refuse to load with
// a type error: matchers, handlers and their routes, upstream dial addresses,
// headers. It follows the shapes caddygen renders (and Caddy's own field
// types) and leaves unknown handlers alone, so it catches the usual slip
// (`"dial": 3001`) without second-guessing every Caddy module. path names the
// field in JSON notation for the error ("handle[0].upstreams[0].dial").
func checkCaddyRoute(route map[string]any, path string) error {
	if m, ok := route["match"]; ok {
		if err := checkCaddyMatchers(m, caddyPath(path, "match")); err != nil {
			return err
		}
	}
	if t, ok := route["terminal"]; ok {
		if _, isBool := t.(bool); !isBool {
			return typeErr(caddyPath(path, "terminal"), "true or false", t)
		}
	}
	if g, ok := route["group"]; ok {
		if _, isStr := g.(string); !isStr {
			return typeErr(caddyPath(path, "group"), "a string", g)
		}
	}
	h, ok := route["handle"]
	if !ok {
		return nil
	}
	handlers, ok := h.([]any)
	if !ok {
		return typeErr(caddyPath(path, "handle"), "a list of handlers ([ ... ])", h)
	}
	for i, raw := range handlers {
		hp := fmt.Sprintf("%s[%d]", caddyPath(path, "handle"), i)
		if err := checkCaddyHandler(raw, hp); err != nil {
			return err
		}
	}
	return nil
}

func checkCaddyMatchers(m any, path string) error {
	sets, ok := m.([]any)
	if !ok {
		return typeErr(path, "a list of matcher objects ([ { ... } ])", m)
	}
	for i, raw := range sets {
		mp := fmt.Sprintf("%s[%d]", path, i)
		set, ok := raw.(map[string]any)
		if !ok {
			return typeErr(mp, "a matcher object ({ ... })", raw)
		}
		for _, key := range []string{"host", "path", "method", "remote_ip"} {
			if v, ok := set[key]; ok && key != "remote_ip" {
				if err := checkStringList(v, mp+"."+key); err != nil {
					return err
				}
			}
		}
		if v, ok := set["remote_ip"]; ok {
			obj, isObj := v.(map[string]any)
			if !isObj {
				return typeErr(mp+".remote_ip", `an object like {"ranges": ["10.0.0.0/8"]}`, v)
			}
			if r, ok := obj["ranges"]; ok {
				if err := checkStringList(r, mp+".remote_ip.ranges"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// caddyDialOK reports whether dial is an upstream address Caddy accepts:
// host:port, a placeholder, or a Unix socket ("unix//run/app.sock",
// "unix+h2c//run/app.sock"), which has no port.
func caddyDialOK(dial string) bool {
	if strings.HasPrefix(dial, "{") {
		return true
	}
	if network, addr, ok := strings.Cut(dial, "/"); ok && (network == "unix" || network == "unix+h2c") {
		return addr != ""
	}
	_, _, err := net.SplitHostPort(dial)
	return err == nil
}

func checkCaddyHandler(raw any, path string) error {
	h, ok := raw.(map[string]any)
	if !ok {
		return typeErr(path, "a handler object ({ ... })", raw)
	}
	name, ok := h["handler"].(string)
	if !ok || name == "" {
		if _, present := h["handler"]; !present {
			return fmt.Errorf("%s: every handler needs a \"handler\" name, e.g. \"reverse_proxy\"", path)
		}
		return typeErr(path+".handler", "a handler name like \"reverse_proxy\"", h["handler"])
	}
	switch name {
	case "subroute":
		routes, present := h["routes"]
		if !present {
			return nil
		}
		list, ok := routes.([]any)
		if !ok {
			return typeErr(path+".routes", "a list of routes ([ ... ])", routes)
		}
		for i, r := range list {
			rp := fmt.Sprintf("%s.routes[%d]", path, i)
			obj, ok := r.(map[string]any)
			if !ok {
				return typeErr(rp, "a route object ({ ... })", r)
			}
			if err := checkCaddyRoute(obj, rp); err != nil {
				return err
			}
		}
	case "reverse_proxy":
		// Caddy takes its backends from "upstreams", from "dynamic_upstreams"
		// (SRV/A lookups) or both; only having neither is surely a mistake.
		_, dynamic := h["dynamic_upstreams"]
		ups, present := h["upstreams"]
		if !present && !dynamic {
			return fmt.Errorf("%s: reverse_proxy needs \"upstreams\", e.g. [{\"dial\": \"10.0.0.5:3000\"}]", path)
		}
		var list []any
		if present {
			var ok bool
			list, ok = ups.([]any)
			if !ok || (len(list) == 0 && !dynamic) {
				return typeErr(path+".upstreams", `a list like [{"dial": "10.0.0.5:3000"}]`, ups)
			}
		}
		for i, u := range list {
			up := fmt.Sprintf("%s.upstreams[%d]", path, i)
			obj, ok := u.(map[string]any)
			if !ok {
				return typeErr(up, `an object like {"dial": "10.0.0.5:3000"}`, u)
			}
			dial, ok := obj["dial"].(string)
			if !ok {
				return typeErr(up+".dial", `a string like "10.0.0.5:3000"`, obj["dial"])
			}
			if !caddyDialOK(dial) {
				return fmt.Errorf("%s.dial: %q needs host and port, like \"10.0.0.5:3000\"", up, dial)
			}
		}
		if hd, ok := h["headers"]; ok {
			if err := checkHeaderOps(hd, path+".headers"); err != nil {
				return err
			}
		}
	case "headers":
		for _, k := range []string{"request", "response"} {
			if v, ok := h[k]; ok {
				if err := checkHeaderMod(v, path+"."+k); err != nil {
					return err
				}
			}
		}
	case "request_body":
		if v, ok := h["max_size"]; ok {
			switch v.(type) {
			case float64, string:
			default:
				return typeErr(path+".max_size", "a size in bytes", v)
			}
		}
	case "static_response":
		if v, ok := h["headers"]; ok {
			if err := checkHeaderMap(v, path+".headers"); err != nil {
				return err
			}
		}
		if v, ok := h["body"]; ok {
			if _, isStr := v.(string); !isStr {
				return typeErr(path+".body", "a string", v)
			}
		}
	}
	return nil
}

func checkHeaderOps(v any, path string) error {
	obj, ok := v.(map[string]any)
	if !ok {
		return typeErr(path, "an object with \"request\" / \"response\"", v)
	}
	for _, k := range []string{"request", "response"} {
		if m, ok := obj[k]; ok {
			if err := checkHeaderMod(m, path+"."+k); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkHeaderMod(v any, path string) error {
	obj, ok := v.(map[string]any)
	if !ok {
		return typeErr(path, "an object like {\"set\": {\"X-Name\": [\"value\"]}}", v)
	}
	for _, k := range []string{"set", "add"} {
		if m, ok := obj[k]; ok {
			if err := checkHeaderMap(m, path+"."+k); err != nil {
				return err
			}
		}
	}
	if d, ok := obj["delete"]; ok {
		return checkStringList(d, path+".delete")
	}
	return nil
}

// checkHeaderMap checks {"Name": ["value", ...]}: Caddy wants a list of
// strings per header, a bare string is a type error.
func checkHeaderMap(v any, path string) error {
	obj, ok := v.(map[string]any)
	if !ok {
		return typeErr(path, "an object like {\"X-Name\": [\"value\"]}", v)
	}
	for name, vals := range obj {
		if err := checkStringList(vals, path+"."+name); err != nil {
			return err
		}
	}
	return nil
}

func checkStringList(v any, path string) error {
	list, ok := v.([]any)
	if !ok {
		return typeErr(path, "a list of strings ([\"...\"])", v)
	}
	for i, e := range list {
		if _, isStr := e.(string); !isStr {
			return typeErr(fmt.Sprintf("%s[%d]", path, i), "a string", e)
		}
	}
	return nil
}

func caddyPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// typeErr says which field has the wrong type, what it needs and what it got.
func typeErr(path, want string, got any) error {
	return fmt.Errorf("%s must be %s, not %s", path, want, jsonKind(got))
}

func jsonKind(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "true/false"
	case float64:
		return fmt.Sprintf("the number %v", x)
	case string:
		return fmt.Sprintf("the string %q", x)
	case []any:
		return "a list"
	case map[string]any:
		return "an object"
	}
	return fmt.Sprintf("%T", v)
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
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == quote:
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
	if dom, dErr := s.db.GetDomain(*art.DomainID); dErr == nil && refuseDeletingDomain(w, dom) {
		return
	}

	backend := s.artifactBackend(art)
	content, err := s.renderModelContent(*art.DomainID, backend)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "failed to re-render from model: "+err.Error())
		return
	}

	// ?dry=1 is the preview for the confirm dialog: the content the reset would
	// stage, nothing stored or pushed. Only the built-in Caddy route is rendered
	// here byte for byte; file backends are re-rendered by the agent, so their
	// preview says it cannot show the exact result.
	if v := r.URL.Query().Get("dry"); v == "1" || v == "true" {
		exact := backend == "caddy"
		if !exact {
			content = ""
		}
		writeJSON(w, http.StatusOK, map[string]any{"content": content, "exact": exact})
		return
	}

	ver, _, err := s.db.StageConfigArtifactVersion(id, content, models.ArtifactSourceGenerated, actorFromCtx(r), versionNote(noteResetToModel, nil, false))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reset to model")
		return
	}
	s.audit(r, "config_artifact", id, "reset_to_model", fmt.Sprintf("re-rendered from domain %d (version %d)", *art.DomainID, ver.Version))
	// A raw override still on the domain row would pin the route again on the
	// next push; the domain dialog's reset uses this endpoint too, so it clears
	// that as well.
	if dom, dErr := s.db.GetDomain(*art.DomainID); dErr == nil && (dom.ManualConfig || !dom.ProxyConfig.RawConfig.IsZero()) {
		dom.ManualConfig = false
		dom.ProxyConfig.RawConfig = models.RawConfig{}
		if uErr := s.db.UpdateDomain(dom); uErr != nil {
			writeDomainUpdateError(w, uErr, "failed to clear the domain's manual config")
			return
		}
		s.audit(r, "domain", strconv.FormatInt(dom.ID, 10), "reset_config", "manual config cleared")
	}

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
	s.applyServerClientIP(srv, &intent)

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
