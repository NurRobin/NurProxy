package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/failover"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// sessionVersionSetting holds a monotonically increasing server-side session
// version. Bumping it ("sign out everywhere" / password change) invalidates every outstanding
// session cookie, because each signed token carries the version it was minted
// under and Verify rejects anything older. Stored in the settings table.
const sessionVersionSetting = "session_version"

// secureCookiesSetting gates the Secure attribute on the session cookie. When
// set to "true"/"1" Secure is forced on; "false"/"0" forces it off. When unset
// the cookie is Secure exactly when the request arrived over HTTPS (directly or
// through a TLS-terminating proxy), so HTTPS deployments get Secure automatically
// while a plain-http deployment reached over its IP keeps working instead of
// locking the operator out.
const secureCookiesSetting = "secure_cookies"

// currentSessionVersion reads the server-side session version (0 when unset).
func (s *Server) currentSessionVersion() int {
	v, err := s.db.GetSetting(sessionVersionSetting)
	if err != nil || v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// bumpSessionVersion increments the server-side session version, immediately
// invalidating every outstanding cookie. Used by logout and change-password so
// those actions take effect for live tokens rather than only nudging the
// client-side cookie.
func (s *Server) bumpSessionVersion() {
	next := s.currentSessionVersion() + 1
	if err := s.db.SetSetting(sessionVersionSetting, strconv.Itoa(next)); err != nil {
		log.Printf("failed to bump session version: %v", err)
	}
	s.closeSessionStreams()
}

// GET /api/v1/auth/status — returns authentication state.
func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	// Check if setup is needed
	hash, err := s.db.GetSetting("admin_password_hash")
	if err != nil || hash == "" {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"setup_required":       true,
			"setup_token_required": true,
			"authenticated":        false,
		})
		return
	}

	// Check if current request has a valid session
	authenticated := false
	if cookie, err := r.Cookie("nurproxy_session"); err == nil {
		if _, err := s.sessions.Verify(cookie.Value); err == nil {
			authenticated = true
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"setup_required": false,
		"authenticated":  authenticated,
	})
}

// POST /api/v1/auth/setup — first-time admin password setup.
// Only works when no admin_password_hash exists in settings.
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	// Check if already set up
	existing, err := s.db.GetSetting("admin_password_hash")
	if err == nil && existing != "" {
		writeError(w, http.StatusConflict, "admin password already configured")
		return
	}

	var req struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Setup always needs the token, and without an active one it is refused,
	// never opened up: the token keeps a stranger who reaches the port first
	// from choosing the admin password. There is deliberately no exception for
	// loopback peers: a reverse proxy, tunnel or port forward on the same host
	// connects from 127.0.0.1 too, and one that sets no forwarding header is
	// indistinguishable from a local browser. The host keeps its convenience by
	// reading the token file instead (nurproxy auth setup does that itself).
	if !s.setupToken.active() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "first-run setup is unavailable: this orchestrator holds no setup token. Restart it to create one in " +
				s.setupToken.displayPath() + ", then run nurproxy auth setup on the orchestrator host",
			"code": "setup_token_unavailable",
		})
		return
	}
	if req.SetupToken == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "setup token required: copy it from the orchestrator log or " + s.setupToken.displayPath(),
			"code":  "setup_token_required",
		})
		return
	}
	if !s.setupToken.matches(req.SetupToken) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "wrong setup token: copy it from the orchestrator log or " + s.setupToken.displayPath(),
			"code":  "setup_token_invalid",
		})
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "password is required")
		return
	}
	if len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	won, err := s.db.InitializeAdminPassword(hash)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save password")
		return
	}
	if !won {
		writeError(w, http.StatusConflict, "admin password already configured")
		return
	}

	s.setupToken.consume()

	// Create session
	s.setSessionCookie(w, r)
	s.rememberDashboardURL(r)

	// Audit log — bootstrap happens through the dashboard, so source is ui.
	if err := s.db.InsertAuditLog(&models.AuditLogEntry{
		EntityType: "system",
		EntityID:   "setup",
		Action:     "setup",
		Actor:      "admin",
		Source:     models.AuditSourceUI,
		Details:    "initial admin password configured",
	}); err != nil {
		log.Printf("failed to insert audit log: %v", err)
	}

	writeJSON(w, http.StatusOK, map[string]string{"message": "setup complete"})
}

// POST /api/v1/auth/login — admin login. Failed attempts are rate-limited per
// client (limiterKey) to blunt online password guessing (bcrypt slows each attempt, but
// the lockout caps the total).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := limiterKey(r)
	if ok, retryAfter := s.loginLimiter.Allow(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many failed login attempts; try again later")
		return
	}

	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "password is required")
		return
	}

	hash, err := s.db.GetSetting("admin_password_hash")
	if err != nil {
		s.loginLimiter.Fail(ip)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if err := auth.CheckPassword(hash, req.Password); err != nil {
		s.loginLimiter.Fail(ip)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	s.loginLimiter.Reset(ip)
	s.setSessionCookie(w, r)
	s.rememberDashboardURL(r)

	writeJSON(w, http.StatusOK, map[string]string{"message": "logged in"})
}

// POST /api/v1/auth/change-password — changes the admin password.
// Requires the current password and a new password of at least 8 characters.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NewPassword == "" || req.CurrentPassword == "" {
		writeError(w, http.StatusBadRequest, "current_password and new_password are required")
		return
	}
	if len(req.NewPassword) < 8 {
		writeError(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}

	hash, err := s.db.GetSetting("admin_password_hash")
	if err != nil || hash == "" {
		writeError(w, http.StatusBadRequest, "admin password not configured")
		return
	}
	if err := auth.CheckPassword(hash, req.CurrentPassword); err != nil {
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}

	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	if err := s.db.SetSetting("admin_password_hash", newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save password")
		return
	}

	// End every other session (e.g. after a suspected credential compromise),
	// then hand the caller a fresh cookie minted under the new version so the
	// browser that changed the password stays signed in. An API-key caller has
	// no cookie to replace and gets none.
	s.bumpSessionVersion()
	if _, err := r.Cookie("nurproxy_session"); err == nil {
		s.setSessionCookie(w, r)
	}

	s.audit(r, "system", "admin", "change_password", "admin password changed; other sessions signed out")
	writeJSON(w, http.StatusOK, map[string]any{"message": "password changed", "other_sessions_ended": true})
}

// POST /api/v1/auth/logout — ends the calling browser's session only: the
// cookie is cleared and its token revoked server-side, so a copy of it stops
// working too. Other devices (a wallboard, a phone) stay signed in; use
// /auth/logout-all to end those.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("nurproxy_session"); err == nil {
		if token, err := s.sessions.Verify(cookie.Value); err == nil {
			s.revocations.revoke(token, cookie.Value)
			s.events.CloseKey(sessionCredential(token))
		}
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"message": "logged out"})
}

// POST /api/v1/auth/logout-all — ends every session on every device by bumping
// the session version, including the caller's.
func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request) {
	s.bumpSessionVersion()
	s.audit(r, "system", "admin", "logout_all", "all sessions signed out")
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"message": "all sessions signed out"})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "nurproxy_session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.useSecureCookies(r),
		SameSite: http.SameSiteLaxMode,
	})
}

// revokedSessionsKey stores individually revoked session tokens (single-device
// logout) as a JSON object of token hash → expiry (unix seconds), so a revoked
// cookie stays dead across an orchestrator restart. Entries are dropped once
// the token would have expired anyway.
const revokedSessionsKey = "revoked_sessions"

// sessionRevocations caches revokedSessionsKey in memory; Verify consults it
// on every authenticated request.
type sessionRevocations struct {
	load  func() string
	store func(string) error
	now   func() time.Time

	mu     sync.Mutex
	loaded bool
	m      map[string]int64
}

func newSessionRevocations(load func() string, store func(string) error) *sessionRevocations {
	return &sessionRevocations{load: load, store: store, now: time.Now, m: map[string]int64{}}
}

// ensureLoaded reads the persisted list once. Callers hold mu.
func (sr *sessionRevocations) ensureLoaded() {
	if sr.loaded {
		return
	}
	sr.loaded = true
	if raw := sr.load(); raw != "" {
		if err := json.Unmarshal([]byte(raw), &sr.m); err != nil {
			log.Printf("revoked sessions: ignoring unreadable list: %v", err)
			sr.m = map[string]int64{}
		}
	}
}

func (sr *sessionRevocations) isRevoked(token string) bool {
	sr.mu.Lock()
	defer sr.mu.Unlock()
	sr.ensureLoaded()
	exp, ok := sr.m[auth.HashToken(token)]
	return ok && sr.now().Unix() < exp
}

// revoke records token (the unsigned part of signed) until signed expires.
func (sr *sessionRevocations) revoke(token, signed string) {
	exp, err := auth.Expiry(signed)
	if err != nil {
		return
	}
	sr.mu.Lock()
	defer sr.mu.Unlock()
	sr.ensureLoaded()
	now := sr.now().Unix()
	for k, e := range sr.m {
		if e <= now {
			delete(sr.m, k)
		}
	}
	sr.m[auth.HashToken(token)] = exp.Unix()
	raw, err := json.Marshal(sr.m)
	if err != nil {
		return
	}
	if err := sr.store(string(raw)); err != nil {
		log.Printf("revoked sessions: failed to persist: %v", err)
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request) {
	token, _ := auth.GenerateSessionToken()
	signed := s.sessions.Sign(token)
	d := s.sessionDuration()
	http.SetCookie(w, &http.Cookie{
		Name:     "nurproxy_session",
		Value:    signed,
		Path:     "/",
		MaxAge:   int(d.Seconds()),
		HttpOnly: true,
		Secure:   s.useSecureCookies(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(d),
	})
}

// useSecureCookies decides whether the session cookie carries the Secure
// attribute. An explicit secure_cookies setting wins; otherwise Secure tracks
// whether the request itself arrived over HTTPS. Tying it to the actual scheme
// (rather than to "non-localhost") means a plain-http deployment reached over
// its LAN IP still receives a usable cookie, while any HTTPS request, direct or
// proxied, gets Secure. Trusting X-Forwarded-Proto here is safe: a forged
// "https" over plain http only marks the cookie Secure, which the same plain-http
// client then declines to send back, so it can never weaken a real session.
func (s *Server) useSecureCookies(r *http.Request) bool {
	if v, err := s.db.GetSetting(secureCookiesSetting); err == nil && v != "" {
		switch v {
		case "true", "1":
			return true
		case "false", "0":
			return false
		}
	}
	return requestIsHTTPS(r)
}

// requestIsHTTPS reports whether the request reached the server over TLS, either
// on a direct connection or via a TLS-terminating proxy that sets
// X-Forwarded-Proto.
func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// defaultSessionDuration is the session lifetime while session_expiry_hours
// is not set.
const defaultSessionDuration = 7 * 24 * time.Hour

// sessionDuration returns the configured session lifetime, read from the
// session_expiry_hours setting (default 168h = 7 days).
func (s *Server) sessionDuration() time.Duration {
	const def = defaultSessionDuration
	v, err := s.db.GetSetting("session_expiry_hours")
	if err != nil || v == "" {
		return def
	}
	hours, err := strconv.Atoi(v)
	if err != nil || hours <= 0 {
		return def
	}
	return time.Duration(hours) * time.Hour
}

// setupTokenFile is the name of the one-time setup token inside the data dir.
const setupTokenFile = "setup-token"

// setupTokenState holds the one-time token that guards first-run setup from
// anywhere but direct loopback. Without it, whoever reached a fresh instance
// first would set the admin password. Nil when there is nothing to guard
// (setup done at start) or no data directory to keep the file in.
type setupTokenState struct {
	mu    sync.Mutex
	token string // normalized; empty once setup completed
	path  string // <data-dir>/setup-token; empty when it could not be written
}

// normalizeSetupToken makes pasted tokens compare equal regardless of case,
// dashes and surrounding whitespace.
func normalizeSetupToken(v string) string {
	v = strings.ToUpper(strings.TrimSpace(v))
	return strings.NewReplacer("-", "", " ", "").Replace(v)
}

// formatSetupToken groups a normalized token as XXXX-XXXX-XXXX-XXXX.
func formatSetupToken(v string) string {
	var b strings.Builder
	for i, c := range v {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// newSetupToken returns 80 random bits as 16 base32 characters.
func newSetupToken() (string, error) {
	buf := make([]byte, 10)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.EncodeToString(buf), nil
}

// initSetupToken runs once at construction. While setup is still required it
// reuses the token file from an earlier start (so the logged token stays
// valid across restarts) or creates one, and logs the token once. A database
// without a data directory (in-memory) gets a token that only lives in the
// log. When setup is already done it removes a leftover file. Nil means setup
// over the API is refused (see handleSetup).
func (s *Server) initSetupToken() *setupTokenState {
	path := ""
	if dir := s.db.DataDir(); dir != "" {
		path = filepath.Join(dir, setupTokenFile)
	}
	if hash, err := s.db.GetSetting("admin_password_hash"); err == nil && hash != "" {
		if path != "" {
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				log.Printf("setup token: failed to remove leftover %s: %v", path, err)
			}
		}
		return nil
	}
	st := &setupTokenState{path: path}
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			if tok := normalizeSetupToken(string(raw)); len(tok) == 16 {
				st.token = tok
			}
		}
	}
	if st.token == "" {
		tok, err := newSetupToken()
		if err != nil {
			log.Printf("setup token: %v; first-run setup over the API stays refused until a restart", err)
			return nil
		}
		st.token = tok
		if path != "" {
			if err := os.WriteFile(path, []byte(formatSetupToken(tok)+"\n"), 0o600); err != nil {
				log.Printf("setup token: failed to write %s: %v", path, err)
				st.path = ""
			}
		}
	}
	where := ""
	if st.path != "" {
		where = " (also in " + st.path + ")"
	}
	log.Printf("first-run setup: setting the admin password needs setup token %s%s; on this host, nurproxy auth setup reads that file itself", formatSetupToken(st.token), where)
	return st
}

// matches reports whether v is the active setup token (constant time).
func (st *setupTokenState) matches(v string) bool {
	if st == nil {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(st.token), []byte(normalizeSetupToken(v))) == 1
}

// active reports whether a token still guards setup.
func (st *setupTokenState) active() bool {
	if st == nil {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.token != ""
}

// consume ends the token after setup and deletes its file.
func (st *setupTokenState) consume() {
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.token = ""
	if st.path != "" {
		if err := os.Remove(st.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("setup token: failed to remove %s: %v", st.path, err)
		}
	}
}

// displayPath names where an operator finds the token.
func (st *setupTokenState) displayPath() string {
	if st == nil || st.path == "" {
		return "<data-dir>/" + setupTokenFile
	}
	return st.path
}

// settingDefaults is what the orchestrator uses for each setting that has a
// built-in default while nothing is stored for it, in the form PUT
// /settings/{key} takes. The values are the constants the code itself falls
// back to, so the dashboard's placeholders cannot drift from the behavior.
func settingDefaults() map[string]string {
	secs := func(d time.Duration) string { return strconv.Itoa(int(d / time.Second)) }
	return map[string]string{
		"agent_offline_timeout":   secs(failover.DefaultOfflineTimeout),
		"session_expiry_hours":    strconv.Itoa(int(defaultSessionDuration / time.Hour)),
		db.AuditRetentionSetting:  strconv.Itoa(db.DefaultAuditRetentionDays),
		"failover_grace":          secs(failover.DefaultGrace),
		"failover_failback":       strconv.FormatBool(failover.DefaultFailback),
		"failover_failback_delay": secs(failover.DefaultFailbackDelay),
		"failover_settle":         secs(failover.DefaultSettle),
	}
}

// GET /api/v1/system — facts about this orchestrator an operator needs for
// commands run on its host (the backup command's data dir), and the built-in
// defaults of the settings (setting_defaults).
func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	dir := s.db.DataDir()
	if dir != "" {
		if abs, err := filepath.Abs(dir); err == nil {
			dir = abs
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":          s.version,
		"data_dir":         dir,
		"setting_defaults": settingDefaults(),
	})
}
