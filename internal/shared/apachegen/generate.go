// Package apachegen is the pure Apache (httpd) renderer (§5, §13 phase 6): it
// turns a backend-neutral proxymodel.Route into a native Apache
// `<VirtualHost>` block built on mod_proxy.
//
// Like caddygen and nginxgen, it is a pure function — intent in, bytes out —
// with no host, no I/O, and no apache binary involved, so it is fully
// table-driven testable (§14). The agent's apache backend calls Render, writes
// the result into sites-available (Debian) or conf.d (RHEL), validates with
// `apachectl configtest`, and reloads (§10); none of that lives here.
//
// Unsupported options are never fatal. Where the Route carries something Apache
// (as rendered by this package) cannot express — notably per-client rate
// limiting, which core httpd has no equivalent for — the option is DROPPED and
// reported as a Warning rather than failing the whole render (invariant #4 /
// §8). The caller is responsible for logging + auditing each warning.
package apachegen

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// backendApache is the backend tag the apache renderer recognizes on a raw
// escape-hatch payload (proxymodel.RawConfig.Backend).
const backendApache = "apache"

// Input bundles a Route with the host-resolved facts the pure renderer needs
// but that do not belong in the backend-neutral intent: the on-disk cert/key
// paths the agent already installed via InstallCerts (§7), and the htpasswd
// file path for basic auth. The agent fills these from its own layout before
// calling Render; the renderer only references them.
type Input struct {
	// Route is the backend-neutral proxy intent.
	Route proxymodel.Route
	// CertPath is the on-disk leaf+chain PEM path for the central provided-cert
	// path (§7). Required (non-empty) to emit a TLS VirtualHost; when empty on a
	// central-TLS route the TLS listener is dropped with a warning.
	CertPath string
	// KeyPath is the on-disk private-key path. Required alongside CertPath.
	KeyPath string
	// AuthFile is the path to the htpasswd file Apache reads for basic auth. The
	// agent writes the bcrypt entry from Route.BasicAuth to this file; the
	// renderer only references it via AuthUserFile. When BasicAuth is set but
	// AuthFile is empty, basic auth is dropped with a warning.
	AuthFile string
	// ErrorPagePath is the on-disk HTML file served for the route's
	// ErrorPage. When the route has an ErrorPage but ErrorPagePath is empty,
	// the custom error page is dropped with a warning.
	ErrorPagePath string
	// MaintenancePagePath is the on-disk HTML file served for the route's
	// Maintenance. While the route is in maintenance it takes the error page's
	// place at proxymodel.ErrorPageURI. A route in maintenance without a path
	// still answers proxymodel.MaintenanceStatus, with httpd's own page.
	MaintenancePagePath string
	// RemoteIPMissing reports that the host's httpd does not load
	// mod_remoteip. A route with ClientIP still renders its directives
	// (inside <IfModule remoteip_module>, so httpd accepts the config), and
	// the renderer warns that the visitor address stays the proxy's until the
	// module is enabled.
	RemoteIPMissing bool
}

// Warning records a single Route option this renderer could not express in the
// Apache config it produced, so it was dropped (invariant #4 / §8). It is data,
// not a log line: the caller (agent backend) logs + audits it with the right
// context (agent, domain, actor). A non-fatal render can return many warnings.
type Warning struct {
	// Option is a stable identifier for the dropped option, e.g. "rate_limit".
	Option string
	// Reason is a human-readable explanation of why it was dropped.
	Reason string
}

func (w Warning) String() string { return fmt.Sprintf("%s: %s", w.Option, w.Reason) }

// Result is the rendered Apache artifact: the VirtualHost block(s) plus any
// global-context preamble it depends on, and the warnings for dropped options.
type Result struct {
	// Preamble holds directives that must live in the server (global) context,
	// OUTSIDE the VirtualHost — currently the LoadModule hints are NOT emitted
	// (the operator's httpd already loads its modules); this is reserved for any
	// future global directive a route needs. It is empty for every current route.
	Preamble string
	// VHost is the `<VirtualHost>` block (one, or two when ForceHTTPS adds a
	// :80 redirect host). Always present for a structured route; for a raw route
	// it is the operator's verbatim content.
	VHost string
	// Warnings lists options dropped because this apache renderer cannot express
	// them. len 0 means a clean render.
	Warnings []Warning
}

// Render produces an Apache VirtualHost block from a proxymodel.Route (§5). It
// is a pure function: deterministic, no I/O, order-stable output.
//
// A raw escape-hatch route tagged for apache is returned verbatim (the operator
// owns it; apachectl configtest validates it later). A raw route tagged for
// another backend is an error — it is not ours to emit.
//
// Structured routes render the supported options (reverse proxy, websocket,
// force-https, custom req/resp headers, path strip/rewrite, basic auth, IP
// allow/block, max body size, upstream scheme + timeouts, provided certs).
// Options Apache-as-rendered-here cannot express (per-client rate limiting) are
// dropped and reported in Result.Warnings — never an error (invariant #4).
func Render(in Input) (Result, error) {
	route := in.Route

	if route.IsRaw() {
		if route.Raw.Backend != backendApache {
			return Result{}, fmt.Errorf("raw config targets backend %q, not %q", route.Raw.Backend, backendApache)
		}
		return Result{VHost: route.Raw.Content}, nil
	}

	if route.Host == "" {
		return Result{}, fmt.Errorf("host is required")
	}
	if route.Upstream.Addr == "" {
		return Result{}, fmt.Errorf("upstream address is required")
	}
	if route.Upstream.Port <= 0 || route.Upstream.Port > 65535 {
		return Result{}, fmt.Errorf("upstream port %d out of range (1-65535)", route.Upstream.Port)
	}
	// Apache reads one directive per line and has no policy check on the
	// rendered vhost, so every interpolated value must pass the model's value
	// checks (plain names, no control characters or backslashes).
	if err := route.Validate(); err != nil {
		return Result{}, err
	}
	// Quoting does not stop httpd from replacing "${NAME}" in a header value
	// with a process environment variable or Define value.
	if err := proxymodel.CheckHeaderConfigVars(route.RequestHeaders, route.ResponseHeaders); err != nil {
		return Result{}, err
	}

	var warnings []Warning
	warn := func(option, reason string) {
		warnings = append(warnings, Warning{Option: option, Reason: reason})
	}

	// The page served at ErrorPageURI: the maintenance page while the route is
	// in maintenance, else the custom error page.
	errorPagePath := ""
	switch {
	case route.Maintenance != nil && in.MaintenancePagePath == "":
		warn("maintenance", "no maintenance page file path provided; answering 503 with httpd's own page")
	case route.Maintenance != nil:
		if err := proxymodel.ValidateErrorPagePath(in.MaintenancePagePath); err != nil {
			return Result{}, err
		}
		errorPagePath = in.MaintenancePagePath
	case route.ErrorPage == nil:
	case in.ErrorPagePath == "":
		warn("error_page", "no error page file path provided; custom error page dropped")
	default:
		if err := proxymodel.ValidateErrorPagePath(in.ErrorPagePath); err != nil {
			return Result{}, err
		}
		errorPagePath = in.ErrorPagePath
	}

	// Resolve TLS up front: it drives the listen port and whether a force-https
	// redirect host is even meaningful.
	tlsEnabled := resolveTLS(in, warn)

	// Apache core has no per-client rate limiting (mod_ratelimit only throttles
	// bandwidth, not request rate); drop it with a warning rather than emit a
	// directive that does not exist (invariant #4 / §8).
	if route.RateLimit.RequestsPerSecond > 0 {
		warn("rate_limit", "Apache core has no per-client request rate limiting; option dropped")
	}

	var b strings.Builder

	// ForceHTTPS: a dedicated :80 VirtualHost that redirects all traffic to
	// https. Only meaningful when TLS is actually enabled; otherwise dropped with
	// a warning (redirecting to a non-existent https listener would break the
	// site).
	if route.ForceHTTPS {
		if tlsEnabled {
			fmt.Fprintf(&b, "<VirtualHost *:80>\n")
			writeServerName(&b, route.Host)
			writeLogDirectives(&b, route)
			writeHTTPSRedirect(&b, route.Host)
			fmt.Fprintf(&b, "</VirtualHost>\n\n")
		} else {
			warn("force_https", "no TLS certificate available for this route; HTTP→HTTPS redirect dropped")
		}
	}

	// Main VirtualHost.
	port := "80"
	if tlsEnabled {
		port = "443"
	}
	fmt.Fprintf(&b, "<VirtualHost *:%s>\n", port)
	writeServerName(&b, route.Host)

	if tlsEnabled {
		fmt.Fprintf(&b, "\n")
		fmt.Fprintf(&b, "    SSLEngine on\n")
		fmt.Fprintf(&b, "    SSLCertificateFile %s\n", in.CertPath)
		fmt.Fprintf(&b, "    SSLCertificateKeyFile %s\n", in.KeyPath)
	}

	if route.ClientIP.Active() {
		writeRemoteIP(&b, route.ClientIP)
		if in.RemoteIPMissing {
			warn("client_ip", "mod_remoteip is not loaded; IP rules, X-Forwarded-For and the access log see the proxy's address until it is enabled (a2enmod remoteip) and httpd reloaded")
		}
	}

	if route.AccessLog != proxymodel.AccessLogDefault || route.ErrorLogLevel != "" {
		b.WriteString("\n")
		writeLogDirectives(&b, route)
	}

	// Max body size (Apache uses bytes for LimitRequestBody; "0" = unlimited).
	if size := normalizeBodySize(route.MaxBodySize, warn); size != "" {
		fmt.Fprintf(&b, "\n    LimitRequestBody %s\n", size)
	}

	// Access control (IP allow/block and basic auth). Apache accepts Require and
	// <RequireAll> only in directory context, never directly in <VirtualHost>,
	// so the rules go in a <Location /> covering every request the vhost
	// proxies. With both an IP rule and basic auth a request must pass both,
	// matching nginx's default `satisfy all`.
	authFile := ""
	if route.BasicAuth != nil {
		if in.AuthFile != "" {
			authFile = in.AuthFile
		} else {
			warn("basic_auth", "no htpasswd file path provided; basic auth dropped")
		}
	}
	writeAccessControl(&b, route, authFile)
	retryAfter := ""
	if route.Maintenance != nil {
		retryAfter = route.Maintenance.RetryAfter
	}
	if errorPagePath != "" {
		writeErrorPage(&b, errorPagePath, retryAfter)
		if route.Maintenance != nil && authFile != "" {
			writeMaintenancePageAuth(&b)
		}
	}
	if route.Maintenance != nil {
		writeMaintenance(&b, route, errorPagePath != "")
	}

	// Response headers via mod_headers (always set, even on proxied/error
	// responses, matching nginx's "always").
	if len(route.ResponseHeaders) > 0 {
		b.WriteString("\n")
		for _, k := range sortedKeys(route.ResponseHeaders) {
			fmt.Fprintf(&b, "    Header always set %s %s\n", k, headerValue(route.ResponseHeaders[k]))
		}
	}

	// Custom request headers via mod_headers (set on the request before it is
	// proxied upstream).
	if len(route.RequestHeaders) > 0 {
		b.WriteString("\n")
		for _, k := range sortedKeys(route.RequestHeaders) {
			fmt.Fprintf(&b, "    RequestHeader set %s %s\n", k, headerValue(route.RequestHeaders[k]))
		}
	}

	// Standard forwarding headers. Apache's mod_proxy_http sets X-Forwarded-For,
	// X-Forwarded-Host and X-Forwarded-Server automatically; we add
	// X-Forwarded-Proto explicitly to mirror nginx/caddy behavior.
	b.WriteString("\n")
	proto := "http"
	if tlsEnabled {
		proto = "https"
	}
	fmt.Fprintf(&b, "    RequestHeader set X-Forwarded-Proto %s\n", proto)

	// Preserve the original Host header to the upstream (mirrors nginx
	// "proxy_set_header Host $host"). Off by default in Apache, so set it on.
	b.WriteString("    ProxyPreserveHost On\n")
	// mod_proxy refuses to talk TLS to a backend (500) unless SSLProxyEngine
	// is on in the vhost.
	if anyHTTPSUpstream(route) {
		b.WriteString("    SSLProxyEngine on\n")
	}

	upstreamScheme := "http"
	if route.EffectiveScheme() == proxymodel.SchemeHTTPS {
		upstreamScheme = "https"
	}
	upstreamBase := upstreamScheme + "://" + proxymodel.UpstreamHostPort(route.Upstream.Addr, route.Upstream.Port)

	// Path routes come before the default upstream: mod_proxy tries ProxyPass
	// and ProxyPassMatch in file order and the first match wins, so they are
	// rendered most specific first. The default upstream's catch-all
	// RewriteRules run before any ProxyPass (mod_rewrite translates first),
	// so each one is fenced off from the path routes with a RewriteCond.
	pathRoutes := proxymodel.SortedPathRoutes(route.PathRoutes)
	if errorPagePath != "" {
		// mod_proxy tries exclusions in file order with every other
		// ProxyPass, so it comes first.
		fmt.Fprintf(&b, "\n    ProxyPass %s !\n", proxymodel.ErrorPageURI)
	}
	writePathRoutes(&b, pathRoutes, route.Timeouts)
	exclude := pathRouteExclusions(pathRoutes)
	if errorPagePath != "" {
		// The ErrorDocument redirect passes through mod_rewrite again, so a
		// catch-all [P] rule must not send it upstream.
		exclude += fmt.Sprintf("    RewriteCond %%{REQUEST_URI} !=%s\n", proxymodel.ErrorPageURI)
	}

	// Path handling. Apache expresses prefix strip / rewrite via mod_rewrite;
	// otherwise a plain ProxyPass at "/" forwards everything.
	switch {
	case route.Path.Rewrite != "":
		// Full URI rewrite then proxy: rewrite to the target path and hand to the
		// upstream via the [P] proxy flag.
		b.WriteString("\n    RewriteEngine On\n")
		b.WriteString(exclude)
		fmt.Fprintf(&b, "    RewriteRule ^.*$ %s%s [P]\n", upstreamBase, route.Path.Rewrite)
		fmt.Fprintf(&b, "    ProxyPassReverse / %s/\n", upstreamBase)
	case route.Path.StripPrefix != "":
		// Strip a leading prefix before proxying: rewrite ^/prefix/(.*) to /$1 and
		// proxy that to the upstream root.
		prefix := "/" + strings.Trim(route.Path.StripPrefix, "/")
		b.WriteString("\n    RewriteEngine On\n")
		b.WriteString(exclude)
		fmt.Fprintf(&b, "    RewriteRule ^%s/?(.*)$ %s/$1 [P]\n", regexpEscape(prefix), upstreamBase)
		fmt.Fprintf(&b, "    ProxyPassReverse / %s/\n", upstreamBase)
	default:
		b.WriteString("\n")
		// WebSocket: route Upgrade requests to ws(s):// via mod_rewrite + mod_proxy_wstunnel
		// BEFORE the plain ProxyPass, so the upgrade handshake is tunneled.
		if route.WebSocket {
			b.WriteString("    RewriteEngine On\n")
			b.WriteString("    RewriteCond %{HTTP:Upgrade} =websocket [NC]\n")
			b.WriteString(exclude)
			fmt.Fprintf(&b, "    RewriteRule ^/?(.*)$ %s://%s/$1 [P,L]\n", wsScheme(route.EffectiveScheme()), proxymodel.UpstreamHostPort(route.Upstream.Addr, route.Upstream.Port))
		}
		fmt.Fprintf(&b, "    ProxyPass / %s/%s\n", upstreamBase, timeoutParams(route.Timeouts))
		fmt.Fprintf(&b, "    ProxyPassReverse / %s/\n", upstreamBase)
	}

	b.WriteString("</VirtualHost>\n")

	return Result{
		VHost:    b.String(),
		Warnings: warnings,
	}, nil
}

// writeRemoteIP renders the visitor address from a trusted proxy's header
// (mod_remoteip). The module replaces the request's client address before
// access checks, so Require ip, mod_proxy's X-Forwarded-For and the %a log
// field use the visitor's address; a request from any other peer keeps its
// own. RemoteIPTrustedProxy (not InternalProxy) also refuses a private
// address in the header. <IfModule> keeps the vhost valid on an httpd without
// the module.
func writeRemoteIP(b *strings.Builder, c *proxymodel.ClientIP) {
	b.WriteString("\n    <IfModule remoteip_module>\n")
	fmt.Fprintf(b, "        RemoteIPHeader %s\n", c.Header())
	for _, cidr := range c.TrustedProxies() {
		fmt.Fprintf(b, "        RemoteIPTrustedProxy %s\n", cidr)
	}
	b.WriteString("    </IfModule>\n")
}

// timeoutParams renders the upstream timeouts as ProxyPass worker parameters
// (seconds), with a leading space, or "" when none is set.
func timeoutParams(t proxymodel.Timeouts) string {
	var s strings.Builder
	if t.Write > 0 {
		fmt.Fprintf(&s, " connectiontimeout=%d", t.Write)
	}
	if t.Read > 0 {
		fmt.Fprintf(&s, " timeout=%d", t.Read)
	}
	return s.String()
}

// anyHTTPSUpstream reports whether the default upstream or a path route is
// reached over HTTPS.
func anyHTTPSUpstream(route proxymodel.Route) bool {
	if route.EffectiveScheme() == proxymodel.SchemeHTTPS {
		return true
	}
	for _, p := range route.PathRoutes {
		if p.EffectiveScheme() == proxymodel.SchemeHTTPS {
			return true
		}
	}
	return false
}

// wsScheme is the mod_proxy_wstunnel scheme for an upstream scheme.
func wsScheme(s proxymodel.Scheme) string {
	if s == proxymodel.SchemeHTTPS {
		return "wss"
	}
	return "ws"
}

// pathRouteRegex is the regex body (without anchors) matching a path route's
// request paths: the path itself for an exact route, and the path plus
// anything below it on a segment boundary for a prefix route.
func pathRouteRegex(p proxymodel.PathRoute) string {
	if p.Match == proxymodel.PathMatchExact {
		return regexpEscape(p.Path)
	}
	return regexpEscape(p.Path) + "(?:/.*)?"
}

// stripRouteRegex matches a stripping prefix route and captures the rest of
// the path after the prefix and its slash ("" for the prefix itself).
func stripRouteRegex(p proxymodel.PathRoute) string {
	return "^" + regexpEscape(p.Path) + "(?:/(.*))?$"
}

// writePathRoutes renders the path routes, most specific first. Without a
// substitution in the target, ProxyPassMatch appends the whole request path
// to it, so a plain route forwards the path unchanged; a stripping route
// forwards only what follows the prefix. WebSocket upgrades go through
// mod_rewrite to ws(s):// like the default upstream's, ahead of everything
// else.
func writePathRoutes(b *strings.Builder, routes []proxymodel.PathRoute, timeouts proxymodel.Timeouts) {
	if len(routes) == 0 {
		return
	}
	b.WriteString("\n")
	engineOn := false
	for _, p := range routes {
		if !p.WebSocket {
			continue
		}
		if !engineOn {
			b.WriteString("    RewriteEngine On\n")
			engineOn = true
		}
		hostPort := proxymodel.UpstreamHostPort(p.Upstream.Addr, p.Upstream.Port)
		b.WriteString("    RewriteCond %{HTTP:Upgrade} =websocket [NC]\n")
		if p.StripPrefix {
			fmt.Fprintf(b, "    RewriteRule %s %s://%s/$1 [P,L]\n", stripRouteRegex(p), wsScheme(p.EffectiveScheme()), hostPort)
		} else {
			// The capture leaves out the leading slash, so the target keeps a
			// path after host:port, the URL form the helper's policy admits.
			fmt.Fprintf(b, "    RewriteRule ^/(%s)$ %s://%s/$1 [P,L]\n", pathRouteRegex(p)[1:], wsScheme(p.EffectiveScheme()), hostPort)
		}
	}
	for _, p := range routes {
		base := string(p.EffectiveScheme()) + "://" + proxymodel.UpstreamHostPort(p.Upstream.Addr, p.Upstream.Port)
		if p.StripPrefix {
			fmt.Fprintf(b, "    ProxyPassMatch %s %s/$1%s\n", stripRouteRegex(p), base, timeoutParams(timeouts))
			fmt.Fprintf(b, "    ProxyPassReverse %s/ %s/\n", p.Path, base)
			continue
		}
		fmt.Fprintf(b, "    ProxyPassMatch ^%s$ %s%s\n", pathRouteRegex(p), base, timeoutParams(timeouts))
		fmt.Fprintf(b, "    ProxyPassReverse / %s/\n", base)
	}
}

// pathRouteExclusions renders one RewriteCond per path route that keeps a
// following catch-all RewriteRule off the route's paths, or "" without path
// routes.
func pathRouteExclusions(routes []proxymodel.PathRoute) string {
	var s strings.Builder
	for _, p := range routes {
		fmt.Fprintf(&s, "    RewriteCond %%{REQUEST_URI} !^%s$\n", pathRouteRegex(p))
	}
	return s.String()
}

// writeErrorPage renders the custom error page: ErrorDocument sends the
// statuses mod_proxy itself produces when the upstream is unreachable or times
// out to a local URL aliased to the page file. ProxyErrorOverride stays off,
// so an error status the upstream sends passes through unchanged. The file is
// granted through <Directory>/<Files> rather than a <Location>, so the
// route's <Location /> access rules still apply to the page. A client asking
// for the page URL itself gets 404, as nginx's `internal` answers: only the
// ErrorDocument redirect sets REDIRECT_STATUS.
//
// In maintenance the page is the maintenance page, and its Retry-After is set
// next to Cache-Control.
func writeErrorPage(b *strings.Builder, pagePath, retryAfter string) {
	b.WriteString("\n")
	for _, code := range proxymodel.ErrorPageStatuses {
		fmt.Fprintf(b, "    ErrorDocument %d %s\n", code, proxymodel.ErrorPageURI)
	}
	fmt.Fprintf(b, "    Alias %s %s\n", proxymodel.ErrorPageURI, pagePath)
	fmt.Fprintf(b, "    <Directory %s>\n", path.Dir(pagePath))
	fmt.Fprintf(b, "        <Files %s>\n", path.Base(pagePath))
	b.WriteString("            Require all granted\n")
	b.WriteString("            Header always set Cache-Control \"no-store\"\n")
	if retryAfter != "" {
		fmt.Fprintf(b, "            Header always set Retry-After %s\n", quoteValue(retryAfter))
	}
	b.WriteString("        </Files>\n")
	b.WriteString("    </Directory>\n")
	b.WriteString("    RewriteEngine On\n")
	b.WriteString("    RewriteCond %{ENV:REDIRECT_STATUS} ^$\n")
	fmt.Fprintf(b, "    RewriteRule %s - [R=404]\n", proxymodel.ErrorPageApacheDirectPattern)
}

// writeMaintenancePageAuth exempts the maintenance page from the route's basic
// auth. The maintenance rule answers 503 at translate_name, before the auth
// checks, and the ErrorDocument redirect to the page runs them again: the
// <Location /> rules merge after <Directory>/<Files> and would replace their
// grant, so httpd would answer with its own 503 page and a note about a 401.
// A later <Location> overrides <Location /> for the page alone. Only the
// ErrorDocument redirect reaches the page (a direct request gets 404), and the
// maintenance rule already left out the clients the IP rules refuse.
func writeMaintenancePageAuth(b *strings.Builder) {
	fmt.Fprintf(b, "    <Location %s>\n", proxymodel.ErrorPageURI)
	b.WriteString("        AuthType None\n")
	b.WriteString("        Require all granted\n")
	b.WriteString("    </Location>\n")
}

// writeAccessControl renders the <Location /> block holding the route's
// authorization rules, or nothing when the route has none. authFile is the
// htpasswd path; empty means no basic auth.
//
// The IP rules and `Require valid-user` share one <RequireAll>, so every rule
// must pass. Apache refuses a <RequireAll> made only of negations, so a
// blocklist gets `Require all granted` beside its `Require not ip` lines
// unless an allowlist or valid-user already supplies the positive rule.
func writeAccessControl(b *strings.Builder, route proxymodel.Route, authFile string) {
	hasIP := len(route.IPAllowlist) > 0 || len(route.IPBlocklist) > 0
	if !hasIP && authFile == "" {
		return
	}
	b.WriteString("\n    <Location />\n")
	if authFile != "" {
		b.WriteString("        AuthType Basic\n")
		fmt.Fprintf(b, "        AuthName %s\n", quoteValue(basicAuthRealm(route.Host)))
		fmt.Fprintf(b, "        AuthUserFile %s\n", authFile)
	}
	if !hasIP {
		b.WriteString("        Require valid-user\n")
		b.WriteString("    </Location>\n")
		return
	}
	b.WriteString("        <RequireAll>\n")
	switch {
	case len(route.IPAllowlist) > 0:
		fmt.Fprintf(b, "            Require ip %s\n", strings.Join(httpdNetworks(route.IPAllowlist), " "))
	case authFile == "":
		b.WriteString("            Require all granted\n")
	}
	for _, cidr := range httpdNetworks(route.IPBlocklist) {
		fmt.Fprintf(b, "            Require not ip %s\n", cidr)
	}
	if authFile != "" {
		b.WriteString("            Require valid-user\n")
	}
	b.WriteString("        </RequireAll>\n")
	b.WriteString("    </Location>\n")
}

// accessLogSink is where a vhost with the access log turned off sends its
// access log. Apache has no "CustomLog off", but a vhost with its own CustomLog
// stops writing to the server-wide one, so pointing it at /dev/null drops the
// lines without creating any file.
const accessLogSink = "/dev/null"

// writeLogDirectives emits the per-route logging overrides. It writes nothing
// for a route on the host defaults, which keeps those configs byte-identical to
// what earlier versions rendered.
func writeLogDirectives(b *strings.Builder, route proxymodel.Route) {
	if route.AccessLog == proxymodel.AccessLogOff {
		fmt.Fprintf(b, "    CustomLog %s common\n", accessLogSink)
	}
	if route.ErrorLogLevel != "" {
		fmt.Fprintf(b, "    LogLevel %s\n", route.ErrorLogLevel)
	}
}

// resolveTLS decides whether the VirtualHost gets a TLS listener (:443 +
// SSLEngine). The central provided-cert path needs both cert+key paths;
// self-acme is a Caddy-only fallback and off means plaintext (§7).
func resolveTLS(in Input, warn func(option, reason string)) (tlsEnabled bool) {
	switch in.Route.TLS.Policy {
	case proxymodel.TLSPolicyOff:
		return false
	case proxymodel.TLSPolicySelfACME:
		// Self-ACME is a Caddy-only fallback (§7); Apache never does its own ACME in
		// this design. Drop to plaintext with a warning rather than emit a broken
		// TLS listener.
		warn("tls", "self-acme is not supported by the apache backend; route served over plaintext HTTP")
		return false
	default:
		// Central provided certs (the default). Need both files on disk.
		if in.CertPath == "" || in.KeyPath == "" {
			warn("tls", "no provided certificate available; route served over plaintext HTTP")
			return false
		}
		if in.Route.TLS.Wildcard {
			// Not a drop — just surface the shared-key caveat (§7) so it is audited.
			warn("tls_wildcard", "wildcard certificate shares one private key across hosts (§7)")
		}
		return true
	}
}

// normalizeBodySize maps the intent's human-readable size onto Apache's
// LimitRequestBody, which takes a byte count (no k/m/g suffixes). "unlimited"
// maps to "0" (Apache's "no limit"). An unparseable size is dropped with a
// warning rather than emitting an invalid directive. Empty stays empty.
func normalizeBodySize(s string, warn func(option, reason string)) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.EqualFold(s, "unlimited") {
		return "0"
	}
	bytes, ok := parseSizeToBytes(s)
	if !ok {
		warn("max_body_size", fmt.Sprintf("could not parse size %q; LimitRequestBody dropped", s))
		return ""
	}
	return strconv.FormatInt(bytes, 10)
}

// parseSizeToBytes converts a human-readable size like "10MB", "512k", "1G", or
// a plain byte count into bytes. It accepts optional k/m/g (decimal, 1000-based
// to match common human intent) with an optional trailing "b". Returns ok=false
// for anything it cannot parse.
func parseSizeToBytes(s string) (int64, bool) {
	lower := strings.ToLower(strings.TrimSpace(s))
	lower = strings.TrimSuffix(lower, "b")
	if lower == "" {
		return 0, false
	}
	mult := int64(1)
	switch lower[len(lower)-1] {
	case 'k':
		mult = 1000
		lower = lower[:len(lower)-1]
	case 'm':
		mult = 1000 * 1000
		lower = lower[:len(lower)-1]
	case 'g':
		mult = 1000 * 1000 * 1000
		lower = lower[:len(lower)-1]
	}
	lower = strings.TrimSpace(lower)
	n, err := strconv.ParseInt(lower, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n * mult, true
}

// basicAuthRealm builds the AuthName realm string for a host.
func basicAuthRealm(host string) string { return "Restricted: " + host }

// headerValue renders a Header or RequestHeader value so mod_headers sets it
// literally. mod_headers reads the value as a format string: "%" starts a
// format specifier such as %{NAME}e (an environment variable) and "\"
// starts an escape such as \n, so both are doubled. The result is then
// written as one quoted word. proxymodel refuses values that start with
// "expr=" (also behind leading quotes or spaces), which mod_headers would
// evaluate as an expression.
func headerValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	return quoteValue(strings.ReplaceAll(v, "%", "%%"))
}

// quoteValue renders v as one double-quoted Apache directive argument, so
// the word Apache's config tokenizer (ap_getword_conf) hands to the
// directive is exactly v. Inside double quotes that tokenizer turns `\\`
// into `\` and `\"` into `"` and keeps every other character as is, so
// backslashes are escaped before double quotes.
func quoteValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	return `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`
}

// regexpEscape escapes the regex metacharacters that can appear in a URL path
// prefix so a literal prefix is matched literally in an Apache RewriteRule.
func regexpEscape(s string) string {
	const special = `.+*?()|[]{}^$\`
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(special, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// sortedKeys returns the map keys in deterministic (sorted) order so rendered
// output is byte-stable across runs.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// writeMaintenance renders the rule that answers a route in maintenance with
// proxymodel.MaintenanceStatus; ErrorDocument then serves the maintenance page
// when the vhost has one. mod_rewrite runs before the access checks, so the
// rule leaves out every client the route's IP rules refuse: those still get
// their 403 from <Location />, as on Caddy, where the IP guards come before
// maintenance. A client in the maintenance allow list is left out too and
// reaches the upstream. -R matches the address mod_remoteip already replaced,
// so ClientIP applies as it does to Require ip.
//
// The ErrorDocument redirect to the page passes through mod_rewrite again;
// with a page the rule therefore skips ErrorPageURI, or the redirect would
// get the 503 once more and httpd its own page.
func writeMaintenance(b *strings.Builder, route proxymodel.Route, hasPage bool) {
	if hasPage {
		// writeErrorPage already turned the engine on.
		fmt.Fprintf(b, "    RewriteCond %%{REQUEST_URI} !=%s\n", proxymodel.ErrorPageURI)
	} else {
		b.WriteString("\n    RewriteEngine On\n")
	}
	for _, cidr := range httpdNetworks(route.IPBlocklist) {
		fmt.Fprintf(b, "    RewriteCond expr \"! -R '%s'\"\n", cidr)
	}
	allowlist := httpdNetworks(route.IPAllowlist)
	for i, cidr := range allowlist {
		or := " [OR]"
		if i == len(allowlist)-1 {
			or = ""
		}
		fmt.Fprintf(b, "    RewriteCond expr \"-R '%s'\"%s\n", cidr, or)
	}
	for _, cidr := range httpdNetworks(route.Maintenance.Allow) {
		fmt.Fprintf(b, "    RewriteCond expr \"! -R '%s'\"\n", cidr)
	}
	fmt.Fprintf(b, "    RewriteRule ^ - [R=%d]\n", proxymodel.MaintenanceStatus)
}
