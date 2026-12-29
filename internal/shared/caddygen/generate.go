package caddygen

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// backendCaddy is the backend tag the Caddy renderer recognizes on a raw
// escape-hatch payload (proxymodel.RawConfig.Backend).
const backendCaddy = "caddy"

var slugRe = regexp.MustCompile(`[^a-zA-Z0-9-]`)

// splitAddrPort splits a trailing ":port" off an upstream address, returning
// the bare host and the parsed port (0 when the address carries none). A bare
// IPv6 address ("::1", "fe80::1") is NOT treated as host:port — SplitHostPort
// rejects it and the address passes through unchanged; a bracketed
// "[::1]:8080" splits normally.
func splitAddrPort(addr string) (string, int) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return addr, 0
	}
	return host, port
}

// ConfigFromDomain builds a backend-neutral proxymodel.Route from a stored
// domain, its resolved FQDN, and the upstream server address. routeAddrs maps
// the server IDs of the domain's path routes to their addresses; a route
// whose server is missing gets an empty address, which Route.Validate
// refuses. It is the single source of truth for translating a domain's proxy
// settings into proxy intent, shared by the reconciler and the API's config
// preview so they never diverge.
func ConfigFromDomain(d models.Domain, fqdn, upstreamAddr string, routeAddrs map[string]string) proxymodel.Route {
	// Upstream.Addr is host-only by contract, but a Server.Address entered as
	// "host:port" reaches here unvalidated — and every renderer then emits
	// "host:port:port" (proxy_pass http://10.0.0.5:8080:8080), which real
	// backends reject at config test. Normalize once, at this single choke
	// point: split a trailing port off, let the domain's explicit port win,
	// and fall back to the address's port when the domain has none.
	addr, addrPort := splitAddrPort(upstreamAddr)
	port := d.Port
	if port == 0 {
		port = addrPort
	}
	route := proxymodel.Route{
		Host: fqdn,
		Upstream: proxymodel.Upstream{
			Addr:   addr,
			Port:   port,
			Scheme: proxymodel.Scheme(d.ProxyConfig.UpstreamScheme),
		},
		WebSocket:       d.WebSocket || d.ProxyConfig.WebSocket,
		ForceHTTPS:      d.ForceHTTPS || d.ProxyConfig.ForceHTTPS,
		MaxBodySize:     d.ProxyConfig.MaxBodySize,
		RequestHeaders:  d.ProxyConfig.CustomRequestHeaders,
		ResponseHeaders: d.ProxyConfig.CustomResponseHeaders,
		Path: proxymodel.PathRules{
			StripPrefix: d.ProxyConfig.PathStrip,
			Rewrite:     d.ProxyConfig.PathRewrite,
		},
		Timeouts: proxymodel.Timeouts{
			Read:  d.ProxyConfig.TimeoutRead,
			Write: d.ProxyConfig.TimeoutWrite,
			Idle:  d.ProxyConfig.TimeoutIdle,
		},
		IPAllowlist: d.ProxyConfig.IPAllowlist,
		IPBlocklist: d.ProxyConfig.IPBlocklist,
		RateLimit:   proxymodel.RateLimit{RequestsPerSecond: d.ProxyConfig.RateLimit},
		TLS:         proxymodel.TLSConfig{Policy: tlsPolicyFromDomain(d)},
	}
	// Stored values are normalized on save; "default" is mapped here too so a
	// row written by hand still renders the host default. Anything else is
	// passed through so Route.ValidateOptions refuses it.
	if d.ProxyConfig.AccessLog != "default" {
		route.AccessLog = proxymodel.AccessLogMode(d.ProxyConfig.AccessLog)
	}
	if d.ProxyConfig.ErrorLogLevel != "default" {
		route.ErrorLogLevel = d.ProxyConfig.ErrorLogLevel
	}
	for _, p := range d.ProxyConfig.Routes {
		// The same "host:port" normalization as the default upstream: the
		// route's port wins, the address's port fills a missing one.
		addr, addrPort := splitAddrPort(routeAddrs[p.ServerID])
		pr := p.Intent(addr)
		if pr.Upstream.Port == 0 {
			pr.Upstream.Port = addrPort
		}
		route.PathRoutes = append(route.PathRoutes, pr)
	}
	if d.ProxyConfig.BasicAuth != nil {
		route.BasicAuth = &proxymodel.BasicAuth{
			Username:     d.ProxyConfig.BasicAuth.Username,
			PasswordHash: d.ProxyConfig.BasicAuth.Password,
		}
	}
	if !d.ProxyConfig.RawConfig.IsZero() {
		backend := d.ProxyConfig.RawConfig.Backend
		if backend == "" {
			backend = backendCaddy
		}
		route.Raw = proxymodel.RawConfig{Backend: backend, Content: d.ProxyConfig.RawConfig.Content}
	}
	if !route.IsRaw() || route.Raw.Backend == backendCaddy {
		route.ClientIP = ClientIPForDomain(d)
	}
	return route
}

// ManualRoute is the intent for a domain whose stored config the operator
// edited: content is applied as it is. A raw Caddy route cannot carry its
// certificate or the trusted proxies its client_ip matchers rely on, because
// Caddy keeps both on the server, so the intent still names the domain's TLS
// policy and client address source. The config files of the other backends
// hold everything themselves.
func ManualRoute(d models.Domain, fqdn, backend, content string) proxymodel.Route {
	route := proxymodel.Route{
		Host: fqdn,
		Raw:  proxymodel.RawConfig{Backend: backend, Content: content},
	}
	if backend == backendCaddy {
		route.TLS.Policy = tlsPolicyFromDomain(d)
		route.ClientIP = ClientIPForDomain(d)
	}
	return route
}

// ClientIPForDomain is where the visitor's address of a domain comes from, or
// nil for the TCP peer. An explicitly proxied record sends every request
// through a Cloudflare edge, so the visitor is in CF-Connecting-IP. "Not set"
// may be either and keeps the TCP peer. The reconciler drops ClientIP again
// for an agent without the client_ip_header capability.
func ClientIPForDomain(d models.Domain) *proxymodel.ClientIP {
	if d.Proxied == nil || !*d.Proxied {
		return nil
	}
	return &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceCloudflare}
}

// TLSPolicyForDomain resolves a domain's public-listener TLS provisioning policy
// (§7) into the backend-neutral proxymodel.TLSPolicy, exported so the central
// issuer can decide which domains need a provided cert with exactly the same
// logic the renderers use (no divergence between "needs a cert" and "renders a
// TLS listener"). See tlsPolicyFromDomain for the resolution rules.
func TLSPolicyForDomain(d models.Domain) proxymodel.TLSPolicy {
	return tlsPolicyFromDomain(d)
}

// tlsPolicyFromDomain resolves a domain's public-listener TLS provisioning
// policy (§7) into the backend-neutral proxymodel.TLSPolicy. The explicit
// per-domain ProxyConfig.TLSPolicy wins; an empty policy defaults to central
// provisioning (DNS-01, built-in Caddy on provided certs) EXCEPT when the
// domain's SSLMode is "off", which disables TLS. "self-acme" selects the Caddy
// self-ACME fallback (zones not in a configured DNS provider, orchestrator-down
// resilience). An unrecognized value falls back to central rather than failing.
func tlsPolicyFromDomain(d models.Domain) proxymodel.TLSPolicy {
	switch proxymodel.TLSPolicy(d.ProxyConfig.TLSPolicy) {
	case proxymodel.TLSPolicySelfACME:
		return proxymodel.TLSPolicySelfACME
	case proxymodel.TLSPolicyOff:
		return proxymodel.TLSPolicyOff
	case proxymodel.TLSPolicyCentral:
		return proxymodel.TLSPolicyCentral
	}
	// No explicit policy: honor SSLMode off, otherwise central by default.
	if d.SSLMode == models.SSLModeOff {
		return proxymodel.TLSPolicyOff
	}
	return proxymodel.TLSPolicyCentral
}

// forbiddenResponse returns a static_response handler that replies 403.
func forbiddenResponse() StaticResponse {
	return StaticResponse{
		Handler:    "static_response",
		StatusCode: "403",
		Body:       "Forbidden",
	}
}

// slugify converts an FQDN into a safe ID string by replacing dots and special
// characters with dashes and collapsing consecutive dashes.
func slugify(fqdn string) string {
	s := strings.ToLower(fqdn)
	s = slugRe.ReplaceAllString(s, "-")
	// Collapse consecutive dashes
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	s = strings.Trim(s, "-")
	return s
}

// routeID is the admin-API @id of a host's route. Caddy refuses a second route
// with the same @id, so a host whose slug another host can share gets a hash
// behind a double dash, which no slug contains. legacy keeps the bare slug.
func routeID(host string, legacy bool) string {
	id := "domain-" + slugify(host)
	if suffix := proxymodel.HostNameSuffix(host); suffix != "" && !legacy {
		id += "--" + suffix
	}
	return id
}

// replaceLegacyRouteID gives a raw route of host that still carries the
// generated legacy @id the current one: a manual config or a restored version
// from before routeID told colliding hosts apart would otherwise keep the @id
// another host now uses. An @id of the operator's own and every other byte
// stay as they are.
func replaceLegacyRouteID(raw json.RawMessage, host string) json.RawMessage {
	legacy, current := routeID(host, true), routeID(host, false)
	if legacy == current {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return raw
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return raw
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return raw
		}
		if key != "@id" {
			continue
		}
		var id string
		if err := json.Unmarshal(value, &id); err != nil || id != legacy {
			return raw
		}
		end := int(dec.InputOffset())
		return slices.Concat(raw[:end-len(value)], json.RawMessage(strconv.Quote(current)), raw[end:])
	}
	return raw
}

// IsWildcardHost reports whether host is a catch-all such as "*.example.com".
// Caddy serves a request with the first route that matches, unlike nginx, so
// catch-all routes must come after the routes of single hosts.
func IsWildcardHost(host string) bool {
	return strings.HasPrefix(host, "*")
}

// rateLimitZone returns the events and window of caddy-ratelimit for a rate
// per second. The module counts whole events, so a rate below 1 is one event
// in a longer window, at most a day.
func rateLimitZone(perSecond float64) (events int, window string) {
	if perSecond >= 1 {
		return int(perSecond), "1s"
	}
	seconds := min(1/perSecond, (24 * time.Hour).Seconds())
	return 1, time.Duration(seconds * float64(time.Second)).String()
}

// pathRewrites returns the rewrite handlers for the route's own path rules,
// which apply to the default upstream only.
func pathRewrites(route proxymodel.Route) []interface{} {
	var handlers []interface{}
	if route.Path.StripPrefix != "" {
		handlers = append(handlers, map[string]interface{}{
			"handler":           "rewrite",
			"strip_path_prefix": route.Path.StripPrefix,
		})
	}
	if route.Path.Rewrite != "" {
		handlers = append(handlers, map[string]interface{}{
			"handler": "rewrite",
			"uri":     route.Path.Rewrite,
		})
	}
	return handlers
}

// pathMatcher returns the Caddy path matcher patterns for a path route. A
// prefix "/api" matches "/api" and "/api/*", so it stops at a segment
// boundary like the nginx rendering. Caddy compares paths case-insensitively,
// unlike nginx and Apache.
func pathMatcher(p proxymodel.PathRoute) []string {
	if p.Match == proxymodel.PathMatchExact {
		return []string{p.Path}
	}
	return []string{p.Path, p.Path + "/*"}
}

// reverseProxy builds the reverse_proxy handler for one upstream. Request
// and response headers and timeouts come from the route, so every path of
// the host forwards the same way.
func reverseProxy(route proxymodel.Route, upstream proxymodel.Upstream, scheme proxymodel.Scheme, websocket bool) ReverseProxy {
	rp := ReverseProxy{
		Handler: "reverse_proxy",
		Upstreams: []Upstream{
			{Dial: fmt.Sprintf("%s:%d", upstream.Addr, upstream.Port)},
		},
	}

	requestHeaders := make(map[string][]string, len(route.RequestHeaders)+3)
	for k, v := range route.RequestHeaders {
		requestHeaders[k] = []string{v}
	}
	// Default forwarding headers. The operator's value wins whatever the case
	// of its name: Caddy applies two spellings of one header in random order.
	setDefault := func(name, value string) {
		for k := range route.RequestHeaders {
			if strings.EqualFold(k, name) {
				return
			}
		}
		requestHeaders[name] = []string{value}
	}
	setDefault("X-Forwarded-Proto", "{http.request.scheme}")
	setDefault("X-Real-IP", clientAddrPlaceholder(route))
	// Since 2.11 Caddy sends an HTTPS upstream its own address as Host. Older
	// versions, nginx and Apache pass the visitor's Host on.
	if scheme == proxymodel.SchemeHTTPS {
		setDefault("Host", "{http.request.hostport}")
	}

	rp.Headers = &HeaderOps{
		Request: &HeaderMod{Set: requestHeaders},
	}

	// Custom response headers.
	if len(route.ResponseHeaders) > 0 {
		respHeaders := make(map[string][]string, len(route.ResponseHeaders))
		for k, v := range route.ResponseHeaders {
			respHeaders[k] = []string{v}
		}
		rp.Headers.Response = &HeaderMod{Set: respHeaders}
	}

	// WebSocket support.
	if websocket {
		rp.FlushInterval = -1
	}

	// Upstream transport: needed when talking HTTPS to the backend or when any
	// upstream timeout is configured.
	httpsUpstream := scheme == proxymodel.SchemeHTTPS
	if httpsUpstream || route.Timeouts.Read > 0 || route.Timeouts.Write > 0 || route.Timeouts.Idle > 0 {
		t := &Transport{Protocol: "http"}
		if httpsUpstream {
			t.TLS = &TLS{}
		}
		// Map our read/write/idle timeouts onto the closest valid Caddy http
		// transport fields.
		if route.Timeouts.Write > 0 {
			t.DialTimeout = fmt.Sprintf("%ds", route.Timeouts.Write)
		}
		if route.Timeouts.Read > 0 {
			t.ResponseHeaderTimeout = fmt.Sprintf("%ds", route.Timeouts.Read)
		}
		if route.Timeouts.Idle > 0 {
			t.KeepAlive = &KeepAlive{IdleTimeout: fmt.Sprintf("%ds", route.Timeouts.Idle)}
		}
		rp.Transport = t
	}
	return rp
}

// clientAddrPlaceholder is the placeholder for the visitor's address. A route
// with ClientIP uses Caddy's client_ip, which the server's trusted_proxies
// and client_ip_headers (GenerateServerClientIP) resolve from the header for
// a trusted peer and from the TCP peer otherwise. Every other route keeps the
// TCP peer.
func clientAddrPlaceholder(route proxymodel.Route) string {
	if route.ClientIP.Active() {
		return "{http.vars.client_ip}"
	}
	return "{http.request.remote.host}"
}

// clientMatcher is the IP list matcher module: client_ip for a route with
// ClientIP, remote_ip (the TCP peer) otherwise.
func clientMatcher(route proxymodel.Route) string {
	if route.ClientIP.Active() {
		return "client_ip"
	}
	return "remote_ip"
}

// RouteOptions carries facts about the Caddy instance a route is rendered for
// that are not part of the route itself. The zero value renders for a Caddy
// serving HTTPS on the standard port.
type RouteOptions struct {
	// HTTPSPort is the port Caddy serves HTTPS on. A value other than 0 or 443
	// is written into the force-HTTPS redirect target.
	HTTPSPort int
	// ErrorPagePath is the on-disk HTML file served for the route's
	// ErrorPage. It is only used when the route has an ErrorPage; a route with
	// an ErrorPage but no path renders without the custom page.
	ErrorPagePath string
	// MaintenancePagePath is the on-disk HTML file served for the route's
	// Maintenance. A route in maintenance without a path still answers
	// proxymodel.MaintenanceStatus, with an empty body.
	MaintenancePagePath string
	// LegacyRouteID keeps the @id every host had before colliding hosts got
	// their own (routeID). An agent from before then finds the route it
	// replaces or deletes over its local API by that ID.
	LegacyRouteID bool
}

// GenerateRoute produces a Caddy JSON route configuration from a backend-neutral
// proxymodel.Route. The returned json.RawMessage is ready to be sent to the
// Caddy admin API.
func GenerateRoute(route proxymodel.Route) (json.RawMessage, error) {
	return GenerateRouteWith(route, RouteOptions{})
}

// GenerateRouteWith is GenerateRoute for a Caddy described by opts.
func GenerateRouteWith(route proxymodel.Route, opts RouteOptions) (json.RawMessage, error) {
	// Manual override: return the raw Caddy JSON directly. The escape hatch is
	// honored only when tagged for the caddy backend (a payload tagged for
	// nginx/apache is not ours to emit).
	if route.IsRaw() {
		if route.Raw.Backend != backendCaddy {
			return nil, fmt.Errorf("raw config targets backend %q, not %q", route.Raw.Backend, backendCaddy)
		}
		// Validate that it is well-formed JSON.
		var raw json.RawMessage
		if err := json.Unmarshal([]byte(route.Raw.Content), &raw); err != nil {
			return nil, fmt.Errorf("invalid raw Caddy JSON: %w", err)
		}
		if !opts.LegacyRouteID {
			raw = replaceLegacyRouteID(raw, route.Host)
		}
		return raw, nil
	}

	if route.Host == "" {
		return nil, fmt.Errorf("host is required")
	}
	if route.Upstream.Addr == "" {
		return nil, fmt.Errorf("upstream address is required")
	}
	if route.Upstream.Port == 0 {
		return nil, fmt.Errorf("upstream port is required")
	}
	if err := proxymodel.ValidatePathRoutes(route.PathRoutes, true); err != nil {
		return nil, err
	}
	errorRoutes, err := errorPageRoutes(route, opts.ErrorPagePath)
	if err != nil {
		return nil, err
	}
	maintenance, err := maintenanceRoute(route, opts.MaintenancePagePath)
	if err != nil {
		return nil, err
	}

	// Build the inner handlers for the main route (the request pipeline that
	// runs once access-control guards have passed).
	var innerHandlers []interface{}

	// Path manipulation (rewrite handler) runs first so downstream handlers and
	// the upstream see the modified path.
	innerHandlers = append(innerHandlers, pathRewrites(route)...)

	// HTTP basic authentication.
	if route.BasicAuth != nil && route.BasicAuth.Username != "" && route.BasicAuth.PasswordHash != "" {
		innerHandlers = append(innerHandlers, map[string]interface{}{
			"handler": "authentication",
			"providers": map[string]interface{}{
				"http_basic": map[string]interface{}{
					"hash": map[string]interface{}{"algorithm": "bcrypt"},
					"accounts": []map[string]interface{}{
						{
							"username": route.BasicAuth.Username,
							// Caddy expects the hashed password base64-encoded.
							"password": base64.StdEncoding.EncodeToString([]byte(route.BasicAuth.PasswordHash)),
						},
					},
				},
			},
		})
	}

	// Rate limiting (requires the caddy-ratelimit module).
	if route.RateLimit.RequestsPerSecond > 0 {
		events, window := rateLimitZone(route.RateLimit.RequestsPerSecond)
		innerHandlers = append(innerHandlers, map[string]interface{}{
			"handler": "rate_limit",
			"rate_limits": map[string]interface{}{
				// Zones of one name share their counters across all routes.
				strings.ToLower(route.Host): map[string]interface{}{
					"key":        clientAddrPlaceholder(route),
					"window":     window,
					"max_events": events,
				},
			},
		})
	}

	// Body size limit handler (before reverse_proxy).
	maxBody, err := bodyLimit(route.MaxBodySize)
	if err != nil {
		return nil, err
	}
	if maxBody > 0 {
		innerHandlers = append(innerHandlers, Handler{Handler: "request_body", MaxSize: maxBody})
	}

	rp := reverseProxy(route, route.Upstream, route.EffectiveScheme(), route.WebSocket)

	if len(route.PathRoutes) == 0 {
		innerHandlers = append(innerHandlers, rp)
	} else {
		// Path routes: the guards above (auth, rate limit, body size) run
		// once for every request, then a nested subroute picks the upstream.
		// Its routes are tried in order and the first match is terminal, so
		// they are emitted most specific first; the default upstream with the
		// domain's own path rules comes last.
		guards := innerHandlers[len(pathRewrites(route)):]
		var paths []Route
		for _, p := range proxymodel.SortedPathRoutes(route.PathRoutes) {
			var handle []interface{}
			if p.StripPrefix {
				handle = append(handle, map[string]interface{}{
					"handler":           "rewrite",
					"strip_path_prefix": p.Path,
				})
			}
			handle = append(handle, reverseProxy(route, p.Upstream, p.EffectiveScheme(), p.WebSocket))
			paths = append(paths, Route{
				Match:    []map[string]interface{}{{"path": pathMatcher(p)}},
				Handle:   handle,
				Terminal: true,
			})
		}
		paths = append(paths, Route{Handle: append(pathRewrites(route), rp)})
		innerHandlers = append(append([]interface{}{}, guards...), Handler{Handler: "subroute", Routes: paths})
	}

	// Build the subroute's inner routes. IP allow/block guards run first as
	// terminal routes so blocked clients never reach the proxy.
	var innerRoutes []Route
	if len(route.IPBlocklist) > 0 {
		innerRoutes = append(innerRoutes, Route{
			Match:    []map[string]interface{}{{clientMatcher(route): map[string]interface{}{"ranges": route.IPBlocklist}}},
			Handle:   []interface{}{forbiddenResponse()},
			Terminal: true,
		})
	}
	if len(route.IPAllowlist) > 0 {
		// Deny everything that is NOT in the allowlist.
		innerRoutes = append(innerRoutes, Route{
			Match: []map[string]interface{}{{
				"not": []map[string]interface{}{
					{clientMatcher(route): map[string]interface{}{"ranges": route.IPAllowlist}},
				},
			}},
			Handle:   []interface{}{forbiddenResponse()},
			Terminal: true,
		})
	}
	// Maintenance comes after the access guards, so a blocked client still
	// gets 403, and before every handler that reaches an upstream.
	if maintenance != nil {
		innerRoutes = append(innerRoutes, *maintenance)
	}
	innerRoutes = append(innerRoutes, Route{Handle: innerHandlers})

	// Build the subroute.
	subroute := Handler{
		Handler: "subroute",
		Routes:  innerRoutes,
		Errors:  errorRoutes,
	}

	// Build top-level handlers.
	var topHandlers []Handler

	// ForceHTTPS: redirect plaintext (HTTP) requests to HTTPS. The inner route
	// is matched on the "http" protocol and marked terminal so it ONLY fires on
	// non-TLS requests — otherwise an HTTPS request would also match and create
	// an infinite redirect loop.
	if route.ForceHTTPS {
		// {http.request.host} carries no port, so a non-standard HTTPS port is
		// spelled out; the standard port keeps the plain form.
		location := "https://{http.request.host}{http.request.uri}"
		if opts.HTTPSPort != 0 && opts.HTTPSPort != 443 {
			location = fmt.Sprintf("https://{http.request.host}:%d{http.request.uri}", opts.HTTPSPort)
		}
		topHandlers = append(topHandlers, Handler{
			Handler: "subroute",
			Routes: []Route{
				{
					Match: []map[string]interface{}{{"protocol": "http"}},
					Handle: []interface{}{
						StaticResponse{
							Handler:    "static_response",
							StatusCode: "302",
							Headers: map[string][]string{
								"Location": {location},
							},
						},
					},
					Terminal: true,
				},
			},
		})
	}

	topHandlers = append(topHandlers, subroute)

	caddyRoute := CaddyRoute{
		ID:       routeID(route.Host, opts.LegacyRouteID),
		Match:    []Match{{Host: []string{route.Host}}},
		Handle:   topHandlers,
		Terminal: true,
	}

	data, err := json.Marshal(caddyRoute)
	if err != nil {
		return nil, fmt.Errorf("marshaling route: %w", err)
	}
	return json.RawMessage(data), nil
}

// errorPageRoutes renders the error handling that serves a route's custom
// error page, or nil when the route has none or no page file is known. The
// page is served by file_server from its file: a static_response body would
// expand placeholders such as {env.*} or {file.*} in the HTML.
//
// Every error a handler of the route returns reaches these routes: an
// unreachable upstream, but also a missing password (401), a request body over
// the limit (413) or a rate limit (429). Errors without a matching route would
// end as an empty 200, so the last route answers them with their own status.
// An error status the upstream itself sends is a normal response and passes
// through unchanged.
func errorPageRoutes(route proxymodel.Route, pagePath string) (*ErrorRoutes, error) {
	if route.ErrorPage == nil || pagePath == "" {
		return nil, nil
	}
	if err := route.ErrorPage.Validate(); err != nil {
		return nil, err
	}
	if err := proxymodel.ValidateErrorPagePath(pagePath); err != nil {
		return nil, err
	}
	statuses := make([]string, 0, len(proxymodel.ErrorPageStatuses))
	for _, code := range proxymodel.ErrorPageStatuses {
		statuses = append(statuses, strconv.Itoa(code))
	}
	headers := map[string][]string{}
	for name, value := range route.ResponseHeaders {
		if !strings.EqualFold(name, "Cache-Control") {
			headers[name] = []string{value}
		}
	}
	headers["Cache-Control"] = []string{"no-store"}
	page := Route{
		Match: []map[string]interface{}{{
			"expression": "{http.error.status_code} in [" + strings.Join(statuses, ", ") + "]",
		}},
		Handle: []interface{}{
			map[string]interface{}{
				"handler":  "headers",
				"request":  map[string]interface{}{"delete": partialRequestHeaders},
				"response": map[string]interface{}{"set": headers},
			},
			map[string]interface{}{
				"handler": "rewrite",
				"uri":     "/" + path.Base(pagePath),
			},
			map[string]interface{}{
				"handler":     "file_server",
				"root":        path.Dir(pagePath),
				"status_code": "{http.error.status_code}",
			},
		},
		Terminal: true,
	}
	other := Route{Handle: []interface{}{
		StaticResponse{Handler: "static_response", StatusCode: "{http.error.status_code}"},
	}}
	return &ErrorRoutes{Routes: []Route{page, other}}, nil
}

// partialRequestHeaders are the request headers that would let file_server
// answer the error or maintenance page with an empty or partial body instead
// of the whole page.
var partialRequestHeaders = []string{"If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Range"}

// maintenanceRoute renders the terminal route that answers every client
// outside the route's maintenance allow list with proxymodel.MaintenanceStatus
// and the maintenance page, or nil when the route is not in maintenance. Like
// the error page, the page is served by file_server from its file and never
// inlined. Without a page file the route still answers the status, with an
// empty body: a route in maintenance never falls back to proxying.
func maintenanceRoute(route proxymodel.Route, pagePath string) (*Route, error) {
	m := route.Maintenance
	if m == nil {
		return nil, nil
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	headers := map[string][]string{}
	for name, value := range route.ResponseHeaders {
		if !strings.EqualFold(name, "Cache-Control") && !strings.EqualFold(name, "Retry-After") {
			headers[name] = []string{value}
		}
	}
	headers["Cache-Control"] = []string{"no-store"}
	if m.RetryAfter != "" {
		headers["Retry-After"] = []string{m.RetryAfter}
	}
	status := strconv.Itoa(proxymodel.MaintenanceStatus)
	var handle []interface{}
	if pagePath == "" {
		handle = []interface{}{StaticResponse{Handler: "static_response", StatusCode: status, Headers: headers}}
	} else {
		if err := proxymodel.ValidateErrorPagePath(pagePath); err != nil {
			return nil, err
		}
		handle = []interface{}{
			map[string]interface{}{
				"handler":  "headers",
				"request":  map[string]interface{}{"delete": partialRequestHeaders},
				"response": map[string]interface{}{"set": headers},
			},
			// file_server answers only GET and HEAD; any other method would
			// get 405 instead of the page.
			map[string]interface{}{
				"handler": "rewrite",
				"method":  "GET",
				"uri":     "/" + path.Base(pagePath),
			},
			map[string]interface{}{
				"handler":     "file_server",
				"root":        path.Dir(pagePath),
				"status_code": status,
			},
		}
	}
	out := &Route{Handle: handle, Terminal: true}
	if len(m.Allow) > 0 {
		out.Match = []map[string]interface{}{{
			"not": []map[string]interface{}{
				{clientMatcher(route): map[string]interface{}{"ranges": m.Allow}},
			},
		}}
	}
	return out, nil
}
