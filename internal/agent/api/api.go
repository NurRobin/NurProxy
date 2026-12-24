package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/proxyenv"
)

// version is set at build time via ldflags.
var version = "dev"

// SetVersion allows the main package to inject the build version.
func SetVersion(v string) {
	version = v
}

// caddyBackend is the subset of the bundled-Caddy proxy backend the agent API
// drives. It is satisfied by *proxy/caddy.Backend (the admin-API Proxy
// implementation), so the local API reconciles routes through the proxy backend
// rather than the raw admin client.
type caddyBackend interface {
	EnsureServer(ctx context.Context) error
	ClearRoutes(ctx context.Context) error
	AddRoute(ctx context.Context, route json.RawMessage) error
	InsertRouteFirst(ctx context.Context, route json.RawMessage) error
	RemoveRoute(ctx context.Context, routeID string) error
	GetConfig(ctx context.Context) (json.RawMessage, error)
}

// reconfigurer is the backend Holder the admin reconfigure endpoint drives (§19
// hot-switch). It is satisfied by *proxy.Holder. Defining it as an interface keeps
// the API server free of a hard dependency on the concrete Holder for tests.
type reconfigurer interface {
	Reconfigure(ctx context.Context, req proxy.ReconfigureRequest, deps proxy.ReconfigureDeps) proxy.ReconfigureResult
}

// Server is the agent HTTP API server.
type Server struct {
	port        int
	bind        string
	caddyClient caddyBackend
	token       string
	health      *health.State
	routes      map[string]json.RawMessage // domain -> route config
	mu          sync.RWMutex
	server      *http.Server

	// reconfigurer + reconfigureDeps power POST /admin/reconfigure (§19). Nil until
	// SetReconfigurer is called; the endpoint reports "not available" when unset so
	// the agent stays back-compatible when the holder is not wired.
	reconfigurer    reconfigurer
	reconfigureDeps proxy.ReconfigureDeps
}

// SetHealth attaches the shared health state so the server can report problems
// (e.g. failing to bind its own port) to the orchestrator via heartbeat.
func (s *Server) SetHealth(h *health.State) {
	s.health = h
}

// SetReconfigurer wires the backend Holder and its hot-switch dependencies behind
// the POST /admin/reconfigure endpoint (§19). Until this is called the endpoint
// responds 503, so the agent is back-compatible when no holder is provided.
func (s *Server) SetReconfigurer(r reconfigurer, deps proxy.ReconfigureDeps) {
	s.reconfigurer = r
	s.reconfigureDeps = deps
}

// New creates a new agent API server. backend is the bundled-Caddy proxy
// backend the agent reconciles routes through. The server binds to loopback
// unless WithBind widens it: the API carries the local control surface
// (reconfigure, route sync, config dump), and the production control plane is
// the agent-dialed stream — only the orchestrator's inbound fallback ever
// needs to reach this API from another host.
func New(port int, backend caddyBackend, token string) *Server {
	return &Server{
		port:        port,
		bind:        "127.0.0.1",
		caddyClient: backend,
		token:       token,
		routes:      make(map[string]json.RawMessage),
	}
}

// WithBind sets the listen address (e.g. "0.0.0.0" to accept the orchestrator's
// inbound fallback from another host). Returns the receiver for chaining.
func (s *Server) WithBind(addr string) *Server {
	if addr != "" {
		s.bind = addr
	}
	return s
}

// Start begins serving the agent API.
func (s *Server) Start(ctx context.Context) error {
	mux := http.NewServeMux()

	// Public endpoints (no auth).
	mux.HandleFunc("/health", s.handleHealth)

	// Protected endpoints.
	mux.HandleFunc("/ip", s.authMiddleware(s.handleIP))
	mux.HandleFunc("/routes", s.authMiddleware(s.handleRoutes))
	mux.HandleFunc("/caddy/config", s.authMiddleware(s.handleCaddyConfig))
	mux.HandleFunc("/admin/reconfigure", s.authMiddleware(s.handleReconfigure))

	// NP_API_BIND may name an IPv6 address with or without brackets ("[::]"
	// was the only form that worked before JoinHostPort).
	host := strings.TrimSuffix(strings.TrimPrefix(s.bind, "["), "]")
	addr := net.JoinHostPort(host, fmt.Sprint(s.port))
	// Bind before returning so a taken port (a second agent on the same host
	// still on the default 8780) is reported to the caller at once instead of
	// only in a goroutine's log line.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("agent API cannot listen on %s: %w", addr, err)
	}
	s.server = &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("Agent API listening on %s", addr)
		if err := s.server.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("Agent API error: %v", err)
			if s.health != nil {
				s.health.SetStartupError(fmt.Sprintf("agent API stopped serving on %s: %v", addr, err))
			}
		}
	}()

	return nil
}

// Stop gracefully shuts down the server.
func (s *Server) Stop(ctx context.Context) error {
	if s.server != nil {
		return s.server.Shutdown(ctx)
	}
	return nil
}

// authMiddleware checks the Authorization header for a valid Bearer token.
func (s *Server) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing authorization header"})
			return
		}

		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid authorization format"})
			return
		}

		// Only the plaintext token is a credential. The stored hash used to be
		// accepted too (the orchestrator persisted nothing else), but that made
		// the hash pass-equivalent: a leaked orchestrator DB yielded working
		// credentials for every agent's API. The orchestrator now keeps the
		// token encrypted at rest and presents the plaintext on inbound calls.
		token := strings.TrimPrefix(authHeader, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid token"})
			return
		}

		next(w, r)
	}
}

// handleHealth responds with the agent status.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	// Enrich the bare liveness answer with the agent's own health state (#76) —
	// the local pendant to the orchestrator's DB check: whether the proxy path
	// is up and the last reported problem. Status turns "degraded" (still 200 —
	// the agent process itself is alive and reachable) when an error is pending.
	resp := map[string]any{
		"status":  "ok",
		"version": version,
	}
	if s.health != nil {
		caddyRunning, lastErr := s.health.Snapshot()
		resp["proxy_running"] = caddyRunning
		if lastErr != "" {
			resp["status"] = "degraded"
			resp["error"] = lastErr
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleIP responds with the agent's detected public IP.
func (s *Server) handleIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ip, err := detectIP(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not detect IP"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ip": ip})
}

// handleRoutes dispatches based on HTTP method.
func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	// Check for /routes/{domain} pattern.
	path := strings.TrimPrefix(r.URL.Path, "/routes")
	if path != "" && path != "/" {
		domain := strings.TrimPrefix(path, "/")
		if r.Method == http.MethodDelete {
			s.handleDeleteRoute(w, r, domain)
			return
		}
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.handleListRoutes(w, r)
	case http.MethodPut:
		s.handleSyncRoutes(w, r)
	case http.MethodPost:
		s.handleAddRoute(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

// handleListRoutes returns all routes.
func (s *Server) handleListRoutes(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	writeJSON(w, http.StatusOK, s.routes)
}

// routePayload is the expected shape for adding a single route.
type routePayload struct {
	Domain string          `json:"domain"`
	Route  json.RawMessage `json:"route"`
}

// handleSyncRoutes replaces all routes with the provided set.
func (s *Server) handleSyncRoutes(w http.ResponseWriter, r *http.Request) {
	var newRoutes map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&newRoutes); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}

	ctx := r.Context()

	// Clear existing routes in Caddy.
	if err := s.caddyClient.ClearRoutes(ctx); err != nil {
		log.Printf("Warning: failed to clear Caddy routes: %v", err)
	}

	// Ensure server exists.
	if err := s.caddyClient.EnsureServer(ctx); err != nil {
		log.Printf("Warning: failed to ensure Caddy server: %v", err)
	}

	// Add all new routes.
	for domain, route := range newRoutes {
		if err := s.addRoute(ctx, domain, route); err != nil {
			log.Printf("Warning: failed to add route for %s: %v", domain, err)
		}
	}

	s.mu.Lock()
	s.routes = newRoutes
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"status": "synced"})
}

// addRoute puts a route live. Caddy serves a request with the first matching
// route, so a single host goes in front of the catch-all routes that would
// also match it.
func (s *Server) addRoute(ctx context.Context, domain string, route json.RawMessage) error {
	if caddygen.IsWildcardHost(domain) {
		return s.caddyClient.AddRoute(ctx, route)
	}
	err := s.caddyClient.InsertRouteFirst(ctx, route)
	if errors.Is(err, proxy.ErrNoAdminAPI) {
		return s.caddyClient.AddRoute(ctx, route)
	}
	return err
}

// storedRouteID is the admin-API @id of a domain's live route. The route names
// it itself; the domain's slug is only the fallback for one that does not.
func storedRouteID(domain string, route json.RawMessage) string {
	var named struct {
		ID string `json:"@id"`
	}
	if err := json.Unmarshal(route, &named); err == nil && named.ID != "" {
		return named.ID
	}
	return "domain-" + slugify(domain)
}

// handleAddRoute adds or updates a single route.
func (s *Server) handleAddRoute(w http.ResponseWriter, r *http.Request) {
	var payload routePayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}

	if payload.Domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain is required"})
		return
	}
	if payload.Route == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "route is required"})
		return
	}

	ctx := r.Context()

	// Ensure server exists.
	if err := s.caddyClient.EnsureServer(ctx); err != nil {
		log.Printf("Warning: failed to ensure Caddy server: %v", err)
	}

	// Remove old route if it exists.
	s.mu.RLock()
	old, exists := s.routes[payload.Domain]
	s.mu.RUnlock()

	if exists {
		routeID := storedRouteID(payload.Domain, old)
		if err := s.caddyClient.RemoveRoute(ctx, routeID); err != nil {
			log.Printf("Warning: failed to remove old route for %s: %v", payload.Domain, err)
		}
	}

	// Add new route.
	if err := s.addRoute(ctx, payload.Domain, payload.Route); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to add route: " + err.Error()})
		return
	}

	s.mu.Lock()
	s.routes[payload.Domain] = payload.Route
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"status": "added"})
}

// handleDeleteRoute removes a route by domain.
func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request, domain string) {
	s.mu.RLock()
	stored, exists := s.routes[domain]
	s.mu.RUnlock()

	if !exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "route not found"})
		return
	}

	routeID := storedRouteID(domain, stored)
	if err := s.caddyClient.RemoveRoute(r.Context(), routeID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to remove route: " + err.Error()})
		return
	}

	s.mu.Lock()
	delete(s.routes, domain)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleCaddyConfig returns the raw Caddy config dump.
func (s *Server) handleCaddyConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	config, err := s.caddyClient.GetConfig(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to get config: " + err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(config)
}

// reconfigureRequest is the JSON body of POST /admin/reconfigure (§19). Its
// snake_case keys mirror the agent's persisted proxy config (agent.yaml /
// NP_PROXY_*), so the CLI can forward a confirmed admin-op payload verbatim.
type reconfigureRequest struct {
	ProxyMode      string   `json:"proxy_mode"`
	ProxyType      string   `json:"proxy_type"`
	ProxyConfigDir string   `json:"proxy_config_dir"`
	ProxyBinary    string   `json:"proxy_binary"`
	ProxyReloadCmd string   `json:"proxy_reload_cmd"`
	ProxyTestCmd   string   `json:"proxy_test_cmd"`
	ProxyService   string   `json:"proxy_service"`
	ProxyLogPaths  []string `json:"proxy_log_paths"`
}

// reconfigureResponse is the JSON body returned by POST /admin/reconfigure. It
// carries the structured hot-switch outcome (§19): ok + a human message, plus the
// least-privilege remediation when an Existing-mode probe found missing grants
// (omitted when nil).
type reconfigureResponse struct {
	OK          bool                 `json:"ok"`
	Message     string               `json:"message"`
	Remediation *remediationResponse `json:"remediation,omitempty"`
}

type remediationResponse struct {
	Steps       []remediationStep `json:"steps"`
	SudoersLine string            `json:"sudoers_line,omitempty"`
	SudoersFile string            `json:"sudoers_file,omitempty"`
}

type remediationStep struct {
	Title    string   `json:"title"`
	Commands []string `json:"commands"`
}

// handleReconfigure hot-switches the agent's proxy backend (§19). It is gated by
// the same Bearer-token authMiddleware as the rest of the admin surface — the CLI
// presents the agent's local token after a confirmation-code claim. A failing
// permission probe is non-fatal: the switch is reported with ok=false plus the
// remediation, and the agent stays connected (mirrors §12). The endpoint returns
// 503 when no holder is wired (back-compat).
func (s *Server) handleReconfigure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.reconfigurer == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "reconfigure not available on this agent"})
		return
	}

	var req reconfigureRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}

	result := s.reconfigurer.Reconfigure(r.Context(), proxy.ReconfigureRequest{
		Mode:      req.ProxyMode,
		Type:      req.ProxyType,
		ConfigDir: req.ProxyConfigDir,
		Binary:    req.ProxyBinary,
		ReloadCmd: req.ProxyReloadCmd,
		TestCmd:   req.ProxyTestCmd,
		Service:   req.ProxyService,
		LogPaths:  req.ProxyLogPaths,
	}, s.reconfigureDeps)

	resp := reconfigureResponse{OK: result.OK, Message: result.Message}
	if result.Remediation != nil {
		rr := &remediationResponse{SudoersLine: result.Remediation.SudoersLine, SudoersFile: result.Remediation.SudoersFile}
		for _, st := range result.Remediation.Steps {
			rr.Steps = append(rr.Steps, remediationStep{Title: st.Title, Commands: st.Commands})
		}
		resp.Remediation = rr
	}

	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// slugify converts an FQDN into a safe ID string.
func slugify(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteRune(c)
		} else {
			b.WriteRune('-')
		}
	}
	result := b.String()
	// Collapse consecutive dashes.
	for strings.Contains(result, "--") {
		result = strings.ReplaceAll(result, "--", "-")
	}
	return strings.Trim(result, "-")
}

// ipDetectClient queries the public IP services, never through a proxy: via
// --proxy the services would answer with the proxy's egress address.
var ipDetectClient = proxyenv.DirectClient(5 * time.Second)

// detectIP detects the agent's public IP using external services.
func detectIP(ctx context.Context) (string, error) {
	client := ipDetectClient
	services := []string{
		"https://api.ipify.org",
		"https://ifconfig.me/ip",
		"https://icanhazip.com",
	}

	for _, svc := range services {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		var buf [64]byte
		n, _ := resp.Body.Read(buf[:])
		if n > 0 {
			return strings.TrimSpace(string(buf[:n])), nil
		}
	}

	return "", fmt.Errorf("could not detect public IP")
}
