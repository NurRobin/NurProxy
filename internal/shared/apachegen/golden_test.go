package apachegen

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

// goldenCases covers the route shapes in use today plus the logging overrides.
// The files for the cases without logging were written by the renderer as it
// was before per-route logging existed, so a diff there means existing vhosts
// would change on disk and every agent would re-apply them.
func goldenCases() []struct {
	name  string
	input Input
} {
	tlsInput := func(r proxymodel.Route) Input {
		r.TLS = proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyCentral}
		return Input{Route: r, CertPath: "/var/lib/nurproxy-agent/certs/app.example.com.crt", KeyPath: "/var/lib/nurproxy-agent/certs/app.example.com.key.plain"}
	}
	full := func() proxymodel.Route {
		r := baseRoute()
		r.ForceHTTPS = true
		r.WebSocket = true
		r.MaxBodySize = "50MB"
		r.RequestHeaders = map[string]string{"X-Team": "edge"}
		r.ResponseHeaders = map[string]string{"X-Frame-Options": "DENY"}
		r.Timeouts = proxymodel.Timeouts{Read: 60, Write: 30}
		r.BasicAuth = &proxymodel.BasicAuth{Username: "u", PasswordHash: "$2a$10$x"}
		r.IPAllowlist = []string{"10.0.0.0/8"}
		r.IPBlocklist = []string{"10.6.6.6/32"}
		return r
	}
	withLogging := func(in Input, mode proxymodel.AccessLogMode, level string) Input {
		in.Route.AccessLog = mode
		in.Route.ErrorLogLevel = level
		return in
	}
	fullTLS := tlsInput(full())
	fullTLS.AuthFile = "/etc/apache2/nurproxy-auth/app.example.com.htpasswd"
	withPaths := func(in Input) Input {
		in.Route.PathRoutes = samplePathRoutes()
		return in
	}
	stripped := withPaths(Input{Route: baseRoute()})
	stripped.Route.Path = proxymodel.PathRules{StripPrefix: "/app"}

	withErrorPage := func(in Input) Input {
		in.Route.ErrorPage = &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>down</p>")}
		in.ErrorPagePath = "/etc/apache2/nurproxy-auth/errorpage-app.example.com.html"
		return in
	}

	withMaintenance := func(in Input, page bool) Input {
		in.Route.Maintenance = &proxymodel.Maintenance{
			PageDigest: proxymodel.ErrorPageDigest("<p>maintenance</p>"),
			RetryAfter: "Thu, 24 Dec 2026 06:00:00 GMT",
			Allow:      []string{"10.1.0.0/16", "203.0.113.7", "2001:db8::/32"},
		}
		if page {
			in.MaintenancePagePath = "/etc/apache2/nurproxy-errorpages/errorpage-maintenance.html"
		}
		return in
	}

	withClientIP := func(in Input, source proxymodel.ClientIPSource) Input {
		in.Route.ClientIP = &proxymodel.ClientIP{Source: source}
		return in
	}

	return []struct {
		name  string
		input Input
	}{
		{"plain", Input{Route: baseRoute()}},
		{"tls", tlsInput(baseRoute())},
		{"full_tls", fullTLS},
		{"plain_access_off", withLogging(Input{Route: baseRoute()}, proxymodel.AccessLogOff, "")},
		{"plain_error_crit", withLogging(Input{Route: baseRoute()}, proxymodel.AccessLogDefault, "crit")},
		{"full_tls_access_off_error_crit", withLogging(fullTLS, proxymodel.AccessLogOff, "crit")},
		{"plain_path_routes", withPaths(Input{Route: baseRoute()})},
		{"full_tls_path_routes", withPaths(fullTLS)},
		{"strip_prefix_path_routes", stripped},
		{"plain_error_page", withErrorPage(Input{Route: baseRoute()})},
		{"full_tls_error_page", withErrorPage(fullTLS)},
		{"full_tls_path_routes_error_page", withErrorPage(withPaths(fullTLS))},
		{"strip_prefix_error_page", withErrorPage(stripped)},
		{"plain_client_ip_cloudflare", withClientIP(Input{Route: baseRoute()}, proxymodel.ClientIPSourceCloudflare)},
		{"plain_client_ip_tunnel", withClientIP(Input{Route: baseRoute()}, proxymodel.ClientIPSourceTunnel)},
		{"full_tls_client_ip_cloudflare", withClientIP(fullTLS, proxymodel.ClientIPSourceCloudflare)},
		{"plain_maintenance", withMaintenance(Input{Route: baseRoute()}, true)},
		{"plain_maintenance_no_page", withMaintenance(Input{Route: baseRoute()}, false)},
		{"full_tls_path_routes_error_page_maintenance", withMaintenance(withErrorPage(withPaths(fullTLS)), true)},
		{"strip_prefix_maintenance", withMaintenance(stripped, true)},
		{"full_tls_client_ip_maintenance", withMaintenance(withClientIP(fullTLS, proxymodel.ClientIPSourceCloudflare), true)},
	}
}

// samplePathRoutes covers every path route form: an exact route, a prefix
// route, a stripping prefix route to an HTTPS WebSocket upstream, and an
// exact route next to a prefix route for the same path.
func samplePathRoutes() []proxymodel.PathRoute {
	return []proxymodel.PathRoute{
		{Match: proxymodel.PathMatchPrefix, Path: "/media", Upstream: proxymodel.Upstream{Addr: "10.0.0.7", Port: 9000}},
		{Match: proxymodel.PathMatchExact, Path: "/api/world", Upstream: proxymodel.Upstream{Addr: "192.168.178.210", Port: 80}},
		{Match: proxymodel.PathMatchPrefix, Path: "/ws.v1", StripPrefix: true, WebSocket: true, Upstream: proxymodel.Upstream{Addr: "fd00::5", Port: 8443, Scheme: proxymodel.SchemeHTTPS}},
		{Match: proxymodel.PathMatchPrefix, Path: "/admin", Upstream: proxymodel.Upstream{Addr: "10.0.0.8", Port: 8081}},
		{Match: proxymodel.PathMatchExact, Path: "/admin", Upstream: proxymodel.Upstream{Addr: "10.0.0.9", Port: 8082}},
	}
}

func TestRender_golden(t *testing.T) {
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Render(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			got := res.Preamble + "----\n" + res.VHost
			path := filepath.Join("testdata", tc.name+".golden")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("render differs from %s\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
			}
		})
	}
}
