package api

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

type contextKey string

const (
	ctxActor   contextKey = "actor"
	ctxAgentID contextKey = "agent_id"
	ctxSource  contextKey = "source"
	// ctxCredential is the dashCredential key of a requireAuth caller.
	ctxCredential contextKey = "credential"
)

// requireAuth wraps an operator-only (admin) handler. It accepts EXACTLY two
// credentials: 1) a valid admin session cookie (dashboard) or 2) one of the
// named admin API keys as a Bearer token (REST API).
//
// It deliberately does NOT accept agent bearer tokens. Every route guarded by
// requireAuth is operator-only (providers, zones, domains, servers, settings,
// api-key, audit, agent management). Agent self-endpoints (register, heartbeat,
// stream, routes/ack, artifact/log/admin-op reporting) use requireAgentAuth
// instead, which scopes each agent to its own resources. Honoring an agent
// token here would let any leaked agent credential drive the whole control
// plane — a privilege escalation to full admin (H1).
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cred, ok := s.authenticate(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if cred.session && !cookieMutationOriginAllowed(r) {
			writeError(w, http.StatusForbidden, "cross-site cookie-authenticated mutation rejected")
			return
		}
		if cred.apiKeyID != 0 {
			s.noteAPIKeyUse(cred.apiKeyID)
		}
		ctx := context.WithValue(r.Context(), ctxActor, cred.actor)
		ctx = context.WithValue(ctx, ctxSource, cred.source)
		ctx = context.WithValue(ctx, ctxCredential, cred.key)
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

// dashCredential is an accepted operator credential.
type dashCredential struct {
	actor, source string
	// key identifies the session or API key (sessionCredential,
	// apiKeyCredential), for the event-stream limit and logout.
	key      string
	session  bool
	apiKeyID int64
}

// authenticate checks the operator credentials requireAuth accepts: 1) a
// valid admin session cookie (dashboard), 2) a named admin API key as a
// Bearer token. An agent token is NOT a substitute (see requireAuth).
func (s *Server) authenticate(r *http.Request) (dashCredential, bool) {
	if cookie, err := r.Cookie("nurproxy_session"); err == nil {
		if token, err := s.sessions.Verify(cookie.Value); err == nil {
			return dashCredential{actor: "admin", source: models.AuditSourceUI, key: sessionCredential(token), session: true}, true
		}
	}
	if token := bearerToken(r); token != "" {
		if key, err := s.db.MatchAPIKey(token); err == nil {
			return dashCredential{actor: "api_key:" + key.Name, source: models.AuditSourceAPI, key: apiKeyCredential(key.ID), apiKeyID: key.ID}, true
		}
	}
	return dashCredential{}, false
}

func cookieMutationOriginAllowed(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		if referer := r.Header.Get("Referer"); referer != "" {
			parsed, err := url.Parse(referer)
			if err != nil {
				return false
			}
			origin = parsed.Scheme + "://" + parsed.Host
		}
	}
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	expectedScheme := "http"
	if requestIsHTTPS(r) {
		expectedScheme = "https"
	}
	return strings.EqualFold(parsed.Scheme, expectedScheme) && strings.EqualFold(parsed.Host, r.Host)
}

// apiKeyTouchInterval limits how often a key's last_used_at is written, so a
// busy CLI or CI job does not turn every request into a database write.
const apiKeyTouchInterval = time.Minute

// noteAPIKeyUse records the key's last use, at most once per interval.
func (s *Server) noteAPIKeyUse(id int64) {
	now := time.Now()
	if prev, ok := s.apiKeyTouched.Load(id); ok && now.Sub(prev.(time.Time)) < apiKeyTouchInterval {
		return
	}
	s.apiKeyTouched.Store(id, now)
	if err := s.db.TouchAPIKey(id, now); err != nil {
		log.Printf("api-key: failed to record last use: %v", err)
	}
}

// requireAgentAuth wraps a handler to require the token of an approved agent.
// Registration is open and the caller picks its own token, so a pending
// agent's token proves nothing: it gets 403 here.
func (s *Server) requireAgentAuth(next http.HandlerFunc) http.HandlerFunc {
	return s.agentAuth(next, false)
}

// requireAnyAgentAuth is requireAgentAuth that also accepts a pending agent.
// Only for what an agent needs before its approval, and never for a handler
// that stores what a pending agent sends without a tight bound.
func (s *Server) requireAnyAgentAuth(next http.HandlerFunc) http.HandlerFunc {
	return s.agentAuth(next, true)
}

func (s *Server) agentAuth(next http.HandlerFunc, allowPending bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "agent authentication required")
			return
		}

		agents, err := s.db.ListAgents()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list agents")
			return
		}

		tokenHash := auth.HashToken(token)
		for _, a := range agents {
			if a.TokenHash == tokenHash {
				if a.Status == models.AgentStatusPending && !allowPending {
					writeError(w, http.StatusForbidden, "agent is not approved yet")
					return
				}
				// Backfill the encrypted-at-rest token for rows that predate it
				// (migration 19 leaves token_enc empty): the verified plaintext is in
				// hand right now, and the reconciler's inbound fallback needs it. Once
				// per agent per process — never on the hot path after that.
				s.backfillAgentToken(a.ID, token)
				ctx := context.WithValue(r.Context(), ctxActor, "agent:"+a.ID)
				ctx = context.WithValue(ctx, ctxAgentID, a.ID)
				ctx = context.WithValue(ctx, ctxSource, models.AuditSourceAgent)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}

		writeError(w, http.StatusUnauthorized, "invalid agent token")
	}
}

// backfillAgentToken stores the encrypted-at-rest token for an agent whose row
// predates token_enc (empty after migration 19), using the plaintext bearer the
// agent just authenticated with. The sync.Map guard makes it a single DB
// round-trip per agent per process lifetime.
func (s *Server) backfillAgentToken(agentID, token string) {
	if _, done := s.tokenBackfilled.Load(agentID); done {
		return
	}
	stored, err := s.db.GetAgentToken(agentID)
	if err == nil && stored == "" {
		if err := s.db.SetAgentToken(agentID, token); err != nil {
			log.Printf("agent auth: failed to backfill encrypted token for %s: %v", agentID, err)
			return // retry on a later request
		}
	}
	s.tokenBackfilled.Store(agentID, true)
}

// corsMiddleware adds CORS headers. It allows any origin for header-based
// (Bearer API key) access but deliberately does NOT set
// Access-Control-Allow-Credentials: a wildcard origin combined with credentials
// is rejected by browsers anyway, and the dashboard is served from the same
// origin as the API, so its session cookie never needs a cross-origin grant.
// Keeping the two consistent removes the misconfiguration without losing any
// supported access path.
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// loggingMiddleware logs requests. Requests agents make on a timer are logged
// only when they fail or are slow, unless logAll is set (NP_LOG_REQUESTS=all).
func loggingMiddleware(next http.Handler, logAll bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(rw, r)
		d := time.Since(start)
		if logAll || !routineAgentRequest(r.Method, r.URL.Path) || rw.statusCode >= 400 || d > slowRequest {
			log.Printf("%s %s %d %s", r.Method, r.URL.Path, rw.statusCode, d)
		}
	})
}

// slowRequest is the duration above which a routine agent request is logged.
const slowRequest = time.Second

// routineAgentRequest reports whether the request is one an agent repeats on a
// timer or after every route push: heartbeat, adoption status, recovery plan
// poll, recovery report, route ACK, stream, and the managed apply plan and
// receipt the helper sends for every privileged apply.
func routineAgentRequest(method, path string) bool {
	rest, ok := strings.CutPrefix(path, "/api/v1/agents/")
	if !ok {
		return false
	}
	_, tail, ok := strings.Cut(rest, "/")
	if !ok {
		return false
	}
	switch method + " " + tail {
	case "POST heartbeat", "GET status", "GET recovery/plans", "POST recovery/report", "POST routes/ack", "GET stream":
		return true
	}
	if op, ok := strings.CutPrefix(tail, "recovery/applies/"); ok && method == http.MethodPost {
		id, step, ok := strings.Cut(op, "/")
		return ok && id != "" && (step == "plan" || step == "receipt")
	}
	return false
}

// bearerToken extracts the token from the Authorization header.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

// responseWriter wraps http.ResponseWriter to capture status code.
type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

// Flush delegates to the underlying writer so streaming responses (the agent
// SSE stream) keep working through the logging middleware wrapper.
func (rw *responseWriter) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
