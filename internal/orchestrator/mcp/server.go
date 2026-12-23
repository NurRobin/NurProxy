// Package mcp implements an opt-in Model Context Protocol server so AI tools can
// drive NurProxy (manage domains, inspect agents/servers) over a single
// JSON-RPC 2.0 HTTP endpoint.
//
// It is disabled by default: the handler 404s unless the `mcp_enabled` setting
// is "true". When enabled it authenticates every request with the admin API key
// (Bearer token) — the same key managed via the settings API — so it never
// relies on a browser session.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/dnsname"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/ratelimit"
)

// protocolVersion is the MCP revision this server speaks.
const protocolVersion = "2024-11-05"

// Handler serves MCP over HTTP. Mount it at /mcp (and /mcp/).
type Handler struct {
	db      *db.DB
	version string
	// limiter blunts brute-forcing the admin API key against this endpoint.
	limiter *ratelimit.Limiter
	// checker runs the REST API's tunnel check on created and updated
	// domains; without one, domains on tunnel edges are refused.
	checker DomainChecker
}

// DomainChecker checks a domain against the tunnel of its agent like the REST
// API does (api.Server implements it). It returns an error when the domain's
// agent is a tunnel edge that cannot route it; with zoneCheck the zone is
// checked at the tunnel provider too. The warnings do not block.
type DomainChecker interface {
	CheckDomain(ctx context.Context, dom *models.Domain, zoneCheck bool) (warnings []string, err error)
}

// SetDomainChecker wires the tunnel check of the REST API into the domain
// tools.
func (h *Handler) SetDomainChecker(c DomainChecker) {
	h.checker = c
}

// checkDomain runs the tunnel check on dom. Without a checker it fails
// closed: a routed domain on a tunnel edge is refused, since nothing can tell
// whether the tunnel can route it.
func (h *Handler) checkDomain(ctx context.Context, dom *models.Domain, zoneCheck bool) ([]string, error) {
	if h.checker != nil {
		return h.checker.CheckDomain(ctx, dom, zoneCheck)
	}
	if !dom.CertOnly && tunnelAgentOfServer(h.db, dom.ServerID) != "" {
		return nil, fmt.Errorf("the domain's agent is a tunnel edge and this server cannot check tunnel domains; use the REST API")
	}
	return nil, nil
}

// tunnelAgentOfServer returns the agent ID of the server's agent when that
// agent is a tunnel edge, "" otherwise.
func tunnelAgentOfServer(d *db.DB, serverID string) string {
	srv, err := d.GetServer(serverID)
	if err != nil {
		return ""
	}
	agent, err := d.GetAgent(srv.AgentID)
	if err != nil || agent.DNSMode != models.DNSModeTunnel {
		return ""
	}
	return agent.ID
}

// New creates an MCP handler backed by the given database.
func New(database *db.DB, version string) *Handler {
	return &Handler{
		db:      database,
		version: version,
		// 10 failed auth attempts per IP within 15 min → locked out for 15 min.
		limiter: ratelimit.New(10, 15*time.Minute, 15*time.Minute),
	}
}

// enabled reports whether the operator turned MCP on.
func (h *Handler) enabled() bool {
	v, err := h.db.GetSetting("mcp_enabled")
	return err == nil && v == "true"
}

// authorized checks the request's Bearer token against the named admin API
// keys. MCP is unusable until an admin API key has been generated.
func (h *Handler) authorized(r *http.Request) bool {
	authz := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(authz, prefix) {
		return false
	}
	_, err := h.db.MatchAPIKey(strings.TrimSpace(authz[len(prefix):]))
	return err == nil
}

// mcpClientIP returns the peer IP for rate-limiting. Like the REST side it keys
// on RemoteAddr, not the spoofable X-Forwarded-For header.
func mcpClientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Disabled → behave as if the endpoint doesn't exist.
	if !h.enabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := mcpClientIP(r)
	if ok, retryAfter := h.limiter.Allow(ip); !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())+1))
		http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
		return
	}
	if !h.authorized(r) {
		h.limiter.Fail(ip)
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	h.limiter.Reset(ip)

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeError(w, nil, parseError, "failed to read request body")
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, nil, parseError, "invalid JSON")
		return
	}
	h.dispatch(r.Context(), w, &req)
}

// dispatch routes a single JSON-RPC request to its handler.
func (h *Handler) dispatch(ctx context.Context, w http.ResponseWriter, req *rpcRequest) {
	// Notifications (e.g. notifications/initialized) carry no id and expect no
	// response — just acknowledge at the HTTP layer.
	if strings.HasPrefix(req.Method, "notifications/") {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		writeResult(w, req.ID, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "nurproxy", "version": h.version},
		})
	case "ping":
		writeResult(w, req.ID, map[string]any{})
	case "tools/list":
		writeResult(w, req.ID, map[string]any{"tools": toolList()})
	case "tools/call":
		h.handleToolCall(ctx, w, req)
	default:
		writeError(w, req.ID, methodNotFound, "unknown method: "+req.Method)
	}
}

// handleToolCall validates the requested tool and arguments, runs it, and wraps
// the result (or error) in MCP tool-result content.
func (h *Handler) handleToolCall(ctx context.Context, w http.ResponseWriter, req *rpcRequest) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		writeError(w, req.ID, invalidParams, "invalid params")
		return
	}

	tool, ok := tools[params.Name]
	if !ok {
		writeError(w, req.ID, invalidParams, "unknown tool: "+params.Name)
		return
	}

	result, err := tool.run(ctx, h, params.Arguments)
	if err != nil {
		// Tool-level failures are reported as a tool result with isError=true
		// (per MCP), not a JSON-RPC protocol error.
		writeResult(w, req.ID, toolError(err.Error()))
		return
	}
	writeResult(w, req.ID, toolText(result))
}

// ---------------------------------------------------------------------------
// Tool registry
// ---------------------------------------------------------------------------

type tool struct {
	name        string
	description string
	inputSchema string // JSON Schema literal
	run         func(ctx context.Context, h *Handler, args json.RawMessage) (any, error)
}

// dbTool adapts a tool that needs only the database.
func dbTool(f func(d *db.DB, args json.RawMessage) (any, error)) func(context.Context, *Handler, json.RawMessage) (any, error) {
	return func(_ context.Context, h *Handler, args json.RawMessage) (any, error) {
		return f(h.db, args)
	}
}

var tools = func() map[string]tool {
	m := make(map[string]tool)
	for _, t := range []tool{
		{
			name:        "list_agents",
			description: "List all registered agents with their status and health.",
			inputSchema: `{"type":"object","properties":{},"additionalProperties":false}`,
			run:         dbTool(toolListAgents),
		},
		{
			name:        "get_agent_status",
			description: "Get the status and health of a single agent by id.",
			inputSchema: `{"type":"object","properties":{"agent_id":{"type":"string"}},"required":["agent_id"],"additionalProperties":false}`,
			run:         dbTool(toolGetAgentStatus),
		},
		{
			name:        "list_servers",
			description: "List backend servers, optionally filtered to one agent.",
			inputSchema: `{"type":"object","properties":{"agent_id":{"type":"string"}},"additionalProperties":false}`,
			run:         dbTool(toolListServers),
		},
		{
			name:        "list_domains",
			description: "List proxied domains, optionally filtered by agent_id or status.",
			inputSchema: `{"type":"object","properties":{"agent_id":{"type":"string"},"status":{"type":"string"}},"additionalProperties":false}`,
			run:         dbTool(toolListDomains),
		},
		{
			name:        "create_domain",
			description: "Create a proxied domain (subdomain in a zone, pointing at a server+port).",
			inputSchema: `{"type":"object","properties":{"subdomain":{"type":"string"},"zone_id":{"type":"string"},"server_id":{"type":"string"},"port":{"type":"integer"},"websocket":{"type":"boolean"},"force_https":{"type":"boolean"},"ssl_mode":{"type":"string","enum":["auto","manual","off"]},"proxied":{"type":["boolean","null"],"description":"Cloudflare proxy (orange cloud). Omit or null to keep whatever the existing record has; true/false is enforced. true only for Cloudflare zones."},` + loggingSchemaProps + `,` + routesSchemaProp + `},"required":["subdomain","zone_id","server_id","port"],"additionalProperties":false}`,
			run: func(ctx context.Context, h *Handler, args json.RawMessage) (any, error) {
				return h.toolCreateDomain(ctx, args)
			},
		},
		{
			name:        "update_domain",
			description: "Update fields of an existing domain by id. Re-queues it for reconciliation.",
			inputSchema: `{"type":"object","properties":{"id":{"type":"integer"},"subdomain":{"type":"string"},"zone_id":{"type":"string"},"server_id":{"type":"string"},"port":{"type":"integer"},"websocket":{"type":"boolean"},"force_https":{"type":"boolean"},"ssl_mode":{"type":"string","enum":["auto","manual","off"]},"proxied":{"type":["boolean","null"],"description":"Cloudflare proxy (orange cloud). Omit to leave unchanged, null to go back to keeping the existing record state; true/false is enforced. true only for Cloudflare zones."},` + loggingSchemaProps + `,` + routesSchemaProp + `},"required":["id"],"additionalProperties":false}`,
			run: func(ctx context.Context, h *Handler, args json.RawMessage) (any, error) {
				return h.toolUpdateDomain(ctx, args)
			},
		},
		{
			name:        "get_domain_failover",
			description: "Show which servers may serve a domain (primary and failover backups on other agents), their agents' health, and which agent the domain's DNS record currently points at.",
			inputSchema: `{"type":"object","properties":{"id":{"type":"integer"}},"required":["id"],"additionalProperties":false}`,
			run:         dbTool(toolGetDomainFailover),
		},
		{
			name:        "set_domain_backups",
			description: "Set a domain's failover backup servers, most preferred first; an empty list removes failover. Each backup must be a server on its own agent, other than the primary's, that serves the domain's zone. Backup agents get the route and certificate in advance; the DNS record moves to the first healthy agent when the active one goes offline. At most 3.",
			inputSchema: `{"type":"object","properties":{"id":{"type":"integer"},"server_ids":{"type":"array","items":{"type":"string"},"maxItems":3}},"required":["id","server_ids"],"additionalProperties":false}`,
			run: func(ctx context.Context, h *Handler, args json.RawMessage) (any, error) {
				return h.toolSetDomainBackups(ctx, args)
			},
		},
		{
			name:        "set_domain_maintenance",
			description: "Switch a domain's maintenance mode on or off. While on, agents that support it answer every request with 503 and the maintenance page (Retry-After names the end time, if any); clients in allow still reach the backend. At the end time the reconciler switches it off. Fields left out keep their value. Returns the stored mode.",
			inputSchema: `{"type":"object","properties":{"id":{"type":"integer"},"enabled":{"type":"boolean"},"until":{"type":["string","null"],"description":"End time, RFC 3339 (e.g. 2026-12-24T18:00:00Z), in the future; null removes it."},"allow":{"type":"array","items":{"type":"string"},"maxItems":512,"description":"IP addresses or CIDR ranges that still reach the backend; replaces the list."},"html":{"type":["string","null"],"description":"The domain's own maintenance page (static HTML, at most 64 KiB); null goes back to the standard page."}},"required":["id"],"additionalProperties":false}`,
			run:         dbTool(toolSetDomainMaintenance),
		},
		{
			name:        "delete_domain",
			description: "Delete a domain by id (marks it for teardown of its DNS record and route).",
			inputSchema: `{"type":"object","properties":{"id":{"type":"integer"}},"required":["id"],"additionalProperties":false}`,
			run:         dbTool(toolDeleteDomain),
		},
	} {
		m[t.name] = t
	}
	return m
}()

// toolList renders the registry as MCP tool descriptors (sorted for stability).
func toolList() []map[string]any {
	names := make([]string, 0, len(tools))
	for n := range tools {
		names = append(names, n)
	}
	sortStrings(names)
	out := make([]map[string]any, 0, len(tools))
	for _, n := range names {
		t := tools[n]
		out = append(out, map[string]any{
			"name":        t.name,
			"description": t.description,
			"inputSchema": json.RawMessage(t.inputSchema),
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// Tool implementations
// ---------------------------------------------------------------------------

func toolListAgents(d *db.DB, _ json.RawMessage) (any, error) {
	agents, err := d.ListAgents()
	if err != nil {
		return nil, err
	}
	if agents == nil {
		agents = []models.Agent{}
	}
	return agents, nil
}

func toolGetAgentStatus(d *db.DB, args json.RawMessage) (any, error) {
	var in struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if in.AgentID == "" {
		return nil, fmt.Errorf("agent_id is required")
	}
	a, err := d.GetAgent(in.AgentID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"id":            a.ID,
		"name":          a.Name,
		"fqdn":          a.FQDN,
		"status":        a.Status,
		"public_ip":     a.PublicIP,
		"version":       a.Version,
		"caddy_running": a.CaddyRunning,
		"last_error":    a.LastError,
		"dns_error":     a.DNSError,
		"last_seen":     a.LastSeen,
	}, nil
}

func toolListServers(d *db.DB, args json.RawMessage) (any, error) {
	var in struct {
		AgentID string `json:"agent_id"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}
	if in.AgentID != "" {
		return nonNilServers(d.ListServersByAgent(in.AgentID))
	}
	// Aggregate across all agents.
	agents, err := d.ListAgents()
	if err != nil {
		return nil, err
	}
	all := []models.Server{}
	for i := range agents {
		servers, err := d.ListServersByAgent(agents[i].ID)
		if err != nil {
			return nil, err
		}
		all = append(all, servers...)
	}
	return all, nil
}

func toolListDomains(d *db.DB, args json.RawMessage) (any, error) {
	var in struct {
		AgentID string `json:"agent_id"`
		Status  string `json:"status"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}
	domains, err := d.ListDomains(db.DomainFilter{AgentID: in.AgentID, Status: in.Status})
	if err != nil {
		return nil, err
	}
	if domains == nil {
		domains = []models.Domain{}
	}
	if err := d.FillDomainFailover(domains); err != nil {
		return nil, err
	}
	if err := d.FillDomainApexRecords(domains); err != nil {
		return nil, err
	}
	// Same redaction as REST: the basic-auth hash never leaves the orchestrator.
	for i := range domains {
		domains[i] = domains[i].Redacted()
	}
	return domains, nil
}

// loggingSchemaProps are the per-domain logging properties shared by the
// create_domain and update_domain input schemas.
const loggingSchemaProps = `"access_log":{"type":"string","enum":["default","off"],"description":"off writes no access log for this domain; default keeps the proxy's host-wide log"},` +
	`"error_log_level":{"type":"string","enum":["default","info","notice","warn","error","crit","alert","emerg"],"description":"minimum error log level for this domain; default keeps the host-wide level"}`

// routesSchemaProp is the path routes property of the create_domain and
// update_domain input schemas.
const routesSchemaProp = `"routes":{"type":"array","maxItems":32,"description":"Extra path-routed upstreams. Exact beats prefix, the longest prefix wins; everything else goes to server_id/port. A prefix /api matches /api and /api/..., not /apix. Each server must be on the same agent as the domain's server. On update the list replaces the stored one; [] removes all.","items":{"type":"object","properties":{"match":{"type":"string","enum":["prefix","exact"]},"path":{"type":"string","description":"request path starting with /; letters, digits, - . _ / only; a prefix has no trailing slash"},"server_id":{"type":"string"},"port":{"type":"integer"},"upstream_scheme":{"type":"string","enum":["http","https"]},"websocket":{"type":"boolean"},"strip_prefix":{"type":"boolean","description":"remove the path before forwarding (prefix only)"}},"required":["match","path","server_id","port"],"additionalProperties":false}}`

func (h *Handler) toolCreateDomain(ctx context.Context, args json.RawMessage) (any, error) {
	d := h.db
	var in struct {
		Subdomain     string             `json:"subdomain"`
		ZoneID        string             `json:"zone_id"`
		ServerID      string             `json:"server_id"`
		Port          int                `json:"port"`
		WebSocket     bool               `json:"websocket"`
		ForceHTTPS    bool               `json:"force_https"`
		SSLMode       string             `json:"ssl_mode"`
		Proxied       *bool              `json:"proxied"`
		AccessLog     *string            `json:"access_log"`
		ErrorLogLevel *string            `json:"error_log_level"`
		Routes        []models.PathRoute `json:"routes"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if in.Subdomain == "" || in.ZoneID == "" || in.ServerID == "" {
		return nil, fmt.Errorf("subdomain, zone_id, and server_id are required")
	}
	if err := dnsname.ValidateSubdomainOrApex(in.Subdomain); err != nil {
		return nil, err
	}
	if in.Port <= 0 || in.Port > 65535 {
		return nil, fmt.Errorf("port must be between 1 and 65535")
	}
	if _, err := d.GetZone(in.ZoneID); err != nil {
		return nil, fmt.Errorf("zone not found")
	}
	if _, err := d.GetServer(in.ServerID); err != nil {
		return nil, fmt.Errorf("server not found")
	}
	if err := d.ValidateDomainProxied(in.ZoneID, false, in.Proxied); err != nil {
		return nil, err
	}
	if err := d.ValidateDomainApex(in.ZoneID, in.Subdomain, in.ServerID, false); err != nil {
		return nil, err
	}
	existing, _ := d.ListDomains(db.DomainFilter{})
	for i := range existing {
		if existing[i].Subdomain == in.Subdomain && existing[i].ZoneID == in.ZoneID {
			return nil, fmt.Errorf("subdomain already exists for this zone")
		}
	}
	sslMode := models.SSLMode(in.SSLMode)
	if sslMode == "" {
		sslMode = models.SSLModeAuto
	}
	dom := &models.Domain{
		Subdomain:  in.Subdomain,
		ZoneID:     in.ZoneID,
		ServerID:   in.ServerID,
		Port:       in.Port,
		WebSocket:  in.WebSocket,
		ForceHTTPS: in.ForceHTTPS,
		SSLMode:    sslMode,
		Proxied:    in.Proxied,
		Status:     models.DomainStatusPending,
	}
	applyLoggingArgs(&dom.ProxyConfig, in.AccessLog, in.ErrorLogLevel)
	if err := d.CheckDomainBackendOptions(dom); err != nil {
		return nil, err
	}
	dom.ProxyConfig.Routes = in.Routes
	if err := d.CheckDomainRoutes(dom); err != nil {
		return nil, err
	}
	// A domain on a tunnel edge must be in a zone the tunnel can route.
	warnings, err := h.checkDomain(ctx, dom, true)
	if err != nil {
		return nil, err
	}
	if err := d.CreateDomain(dom); err != nil {
		return nil, err
	}
	auditMCP(d, "domain", fmt.Sprintf("%d", dom.ID), "create", dom.Subdomain)
	if err := d.ClaimDomainRoute(dom); err != nil {
		warnings = append(warnings, "colliding route tombstones could not be dropped: "+err.Error())
	}
	return domainWithWarnings(dom, warnings), nil
}

func (h *Handler) toolUpdateDomain(ctx context.Context, args json.RawMessage) (any, error) {
	d := h.db
	var in struct {
		ID            int64               `json:"id"`
		Subdomain     *string             `json:"subdomain"`
		ZoneID        *string             `json:"zone_id"`
		ServerID      *string             `json:"server_id"`
		Port          *int                `json:"port"`
		WebSocket     *bool               `json:"websocket"`
		ForceHTTPS    *bool               `json:"force_https"`
		SSLMode       *string             `json:"ssl_mode"`
		Proxied       models.OptionalBool `json:"proxied"`
		AccessLog     *string             `json:"access_log"`
		ErrorLogLevel *string             `json:"error_log_level"`
		Routes        *[]models.PathRoute `json:"routes"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if in.ID == 0 {
		return nil, fmt.Errorf("id is required")
	}
	dom, err := d.GetDomain(in.ID)
	if err != nil {
		return nil, fmt.Errorf("domain not found")
	}
	before := *dom
	if in.Subdomain != nil {
		if err := dnsname.ValidateSubdomainOrApex(*in.Subdomain); err != nil {
			return nil, err
		}
		dom.Subdomain = *in.Subdomain
	}
	if in.ZoneID != nil {
		if _, err := d.GetZone(*in.ZoneID); err != nil {
			return nil, fmt.Errorf("zone not found")
		}
		dom.ZoneID = *in.ZoneID
	}
	if in.ServerID != nil {
		if _, err := d.GetServer(*in.ServerID); err != nil {
			return nil, fmt.Errorf("server not found")
		}
		if err := d.CheckPrimaryServer(dom.ID, *in.ServerID); err != nil {
			return nil, err
		}
		dom.ServerID = *in.ServerID
	}
	if in.Port != nil {
		if *in.Port <= 0 || *in.Port > 65535 {
			return nil, fmt.Errorf("port must be between 1 and 65535")
		}
		dom.Port = *in.Port
	}
	if in.WebSocket != nil {
		dom.WebSocket = *in.WebSocket
	}
	if in.ForceHTTPS != nil {
		dom.ForceHTTPS = *in.ForceHTTPS
	}
	if in.SSLMode != nil {
		dom.SSLMode = models.SSLMode(*in.SSLMode)
	}
	if in.Proxied.Set {
		dom.Proxied = in.Proxied.Value
	}
	if err := d.ValidateDomainProxied(dom.ZoneID, dom.CertOnly, dom.Proxied); err != nil {
		return nil, err
	}
	if err := d.ValidateDomainApex(dom.ZoneID, dom.Subdomain, dom.ServerID, dom.CertOnly); err != nil {
		return nil, err
	}
	applyLoggingArgs(&dom.ProxyConfig, in.AccessLog, in.ErrorLogLevel)
	if err := d.CheckDomainBackendOptions(dom); err != nil {
		return nil, err
	}
	// A rename or ssl_mode change must not leave a zone wildcard opt-in the
	// shared cert can no longer cover.
	if err := caddygen.ValidateTLSWildcard(*dom); err != nil {
		return nil, err
	}
	if in.Routes != nil {
		dom.ProxyConfig.Routes = *in.Routes
	}
	// Checked on every update: a server or zone change must keep the route
	// servers on the domain's agent.
	if err := d.CheckDomainRoutes(dom); err != nil {
		return nil, err
	}
	// On a tunnel edge the settings must work through the tunnel; a new
	// name, zone or agent also needs a zone the tunnel can route.
	warnings, err := h.checkDomain(ctx, dom,
		dom.Subdomain != before.Subdomain || dom.ZoneID != before.ZoneID || dom.ServerID != before.ServerID)
	if err != nil {
		return nil, err
	}
	dom.Status = models.DomainStatusPending // re-queue for reconciliation
	// Same move handling as the REST API: tombstone the old host on the old
	// agent before the row changes, drop the stale artifact afterwards (#148).
	// The reconciler's next tick pushes both agents.
	// A rename gets the same treatment (#151): a tombstone for the old vhost on
	// the same agent, the old DNS record released by UpdateDomain, and the old
	// certificate dropped afterwards. The renewal scan issues the new host's.
	now := time.Now().UTC()
	var move *db.DomainMove
	if before.ServerID != dom.ServerID {
		move, err = d.BeginDomainMove(&before, dom.ServerID, now)
		if err != nil {
			return nil, fmt.Errorf("failed to persist managed deletion identity for the old agent: %w", err)
		}
	}
	rename, err := d.BeginDomainRename(&before, dom, now)
	if err != nil {
		d.AbortDomainMove(move)
		return nil, fmt.Errorf("failed to persist managed deletion identity for the renamed host: %w", err)
	}
	if err := d.UpdateDomain(dom); err != nil {
		d.AbortDomainMove(move)
		d.AbortDomainRename(rename)
		return nil, err
	}
	auditMCP(d, "domain", fmt.Sprintf("%d", dom.ID), "update", dom.Subdomain)
	if models.ProxiedLabel(before.Proxied) != models.ProxiedLabel(dom.Proxied) {
		auditMCP(d, "domain", fmt.Sprintf("%d", dom.ID), "proxied_set",
			fmt.Sprintf("%s: %s -> %s", dom.Subdomain, models.ProxiedLabel(before.Proxied), models.ProxiedLabel(dom.Proxied)))
	}
	// The update is committed from here on, so cleanup failures are reported
	// as warnings next to the domain rather than as a tool error.
	if removed, err := d.CompleteDomainMove(move); err != nil {
		warnings = append(warnings, "stale config artifact could not be removed: "+err.Error())
	} else if removed {
		auditMCP(d, "config_artifact", move.ArtifactID, "remove", "domain moved to another agent")
	}
	if err := d.ClaimDomainRoute(dom); err != nil {
		warnings = append(warnings, "colliding route tombstones could not be dropped: "+err.Error())
	}
	if dropped, err := d.FinishDomainRename(rename); err != nil {
		warnings = append(warnings, "old certificate could not be removed: "+err.Error())
	} else if dropped {
		auditMCP(d, "certificate", rename.OldHost, "deleted", "domain renamed to "+rename.NewHost+"; no remaining domain serves this host")
	}
	return domainWithWarnings(dom, warnings), nil
}

// applyLoggingArgs copies the optional logging arguments onto the proxy
// config; nil leaves a field unchanged.
func applyLoggingArgs(pc *models.ProxyConfig, accessLog, errorLogLevel *string) {
	if accessLog != nil {
		pc.AccessLog = *accessLog
	}
	if errorLogLevel != nil {
		pc.ErrorLogLevel = *errorLogLevel
	}
}

// domainResult is a domain plus post-commit cleanup warnings; it marshals as
// the plain domain object when there are none.
type domainResult struct {
	*models.Domain
	Warnings []string `json:"warnings,omitempty"`
}

func domainWithWarnings(dom *models.Domain, warnings []string) any {
	shown := dom.Redacted()
	if len(warnings) == 0 {
		return &shown
	}
	return domainResult{Domain: &shown, Warnings: warnings}
}

func toolDeleteDomain(d *db.DB, args json.RawMessage) (any, error) {
	var in struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if in.ID == 0 {
		return nil, fmt.Errorf("id is required")
	}
	dom, err := d.GetDomain(in.ID)
	if err != nil {
		return nil, fmt.Errorf("domain not found")
	}
	// Standby routes on failover backup agents (#74) get their tombstones
	// before any push can stop retaining them; the reconciler teardown
	// repeats this if it fails here.
	_, standbyErr := d.TombstoneStandbyRoutes(dom, time.Now().UTC())
	if err := d.UpdateDomainStatus(in.ID, models.DomainStatusDeleting, ""); err != nil {
		return nil, fmt.Errorf("domain not found")
	}
	auditMCP(d, "domain", fmt.Sprintf("%d", in.ID), "delete", "")
	if standbyErr != nil {
		return map[string]any{"id": in.ID, "status": "deleting", "warnings": []string{"standby route deletions could not be stored yet: " + standbyErr.Error()}}, nil
	}
	return map[string]any{"id": in.ID, "status": "deleting"}, nil
}

// toolSetDomainMaintenance stores a domain's maintenance mode through the
// same checks as the REST API. The agents get it on the next reconcile cycle.
func toolSetDomainMaintenance(d *db.DB, args json.RawMessage) (any, error) {
	var in struct {
		ID int64 `json:"id"`
		models.MaintenanceUpdate
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if in.ID == 0 {
		return nil, fmt.Errorf("id is required")
	}
	change, err := d.UpdateDomainMaintenance(in.ID, in.MaintenanceUpdate, time.Now())
	var fe *models.MaintenanceFieldError
	switch {
	case err == nil:
	case errors.As(err, &fe):
		return nil, fmt.Errorf("%s: %s", fe.Field, fe.Message)
	case errors.Is(err, db.ErrDomainNotFound):
		return nil, fmt.Errorf("domain not found")
	default:
		return nil, err
	}
	dom, err := d.GetDomain(in.ID)
	if err != nil {
		return nil, fmt.Errorf("domain not found")
	}
	if change.Changed() {
		auditMCP(d, "domain", fmt.Sprintf("%d", in.ID), "maintenance_set",
			dom.Subdomain+": "+db.DescribeMaintenance(change.Before, change.PageBefore)+" → "+db.DescribeMaintenance(change.After, change.PageAfter))
	}
	return map[string]any{"id": in.ID, "maintenance": dom.Maintenance, "active": dom.Maintenance.Active(time.Now()), "own_page": change.PageAfter != nil}, nil
}

// auditMCP records a mutation made through the MCP channel.
func auditMCP(d *db.DB, entityType, entityID, action, details string) {
	_ = d.InsertAuditLog(&models.AuditLogEntry{
		EntityType: entityType,
		EntityID:   entityID,
		Action:     action,
		Actor:      "mcp",
		Source:     models.AuditSourceMCP,
		Details:    details,
	})
}

func nonNilServers(s []models.Server, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	if s == nil {
		return []models.Server{}, nil
	}
	return s, nil
}

func toolGetDomainFailover(d *db.DB, args json.RawMessage) (any, error) {
	var in struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	dom, err := d.GetDomain(in.ID)
	if err != nil {
		return nil, fmt.Errorf("domain not found")
	}
	return d.DomainFailoverStatus(dom, time.Now().UTC())
}

// toolSetDomainBackups stores the backup list like the REST API. The agents
// that gain or lose a standby route, and the DNS target, follow on the next
// reconcile cycle.
func (h *Handler) toolSetDomainBackups(_ context.Context, args json.RawMessage) (any, error) {
	d := h.db
	var in struct {
		ID        int64    `json:"id"`
		ServerIDs []string `json:"server_ids"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if in.ServerIDs == nil {
		return nil, fmt.Errorf("server_ids is required (an empty list removes all backups)")
	}
	// Failover between tunnel edges and anchored edges is not supported,
	// like the REST API; removing all backups stays possible.
	if len(in.ServerIDs) > 0 {
		if dom, err := d.GetDomain(in.ID); err == nil {
			for _, id := range append([]string{dom.ServerID}, in.ServerIDs...) {
				if agentID := tunnelAgentOfServer(d, id); agentID != "" {
					return nil, fmt.Errorf("failover with tunnel edges is not supported: agent %s is a tunnel edge (tunnel_failover_unsupported)", agentID)
				}
			}
		}
	}
	if _, err := d.SetDomainBackups(in.ID, in.ServerIDs, time.Now().UTC()); err != nil {
		if errors.Is(err, db.ErrDomainNotFound) {
			return nil, fmt.Errorf("domain not found")
		}
		return nil, err
	}
	auditMCP(d, "domain", fmt.Sprintf("%d", in.ID), "backups_set", "backup servers: ["+strings.Join(in.ServerIDs, ", ")+"]")
	dom, err := d.GetDomain(in.ID)
	if err != nil {
		return nil, fmt.Errorf("domain not found")
	}
	return d.DomainFailoverStatus(dom, time.Now().UTC())
}
