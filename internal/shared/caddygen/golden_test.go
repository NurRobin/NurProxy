package caddygen

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

func goldenFullRoute() proxymodel.Route {
	return proxymodel.Route{
		Host:            "app.example.com",
		Upstream:        proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080},
		ForceHTTPS:      true,
		WebSocket:       true,
		MaxBodySize:     "50MB",
		RequestHeaders:  map[string]string{"X-Team": "edge"},
		ResponseHeaders: map[string]string{"X-Frame-Options": "DENY"},
		Path:            proxymodel.PathRules{StripPrefix: "/app"},
		Timeouts:        proxymodel.Timeouts{Read: 60, Write: 30},
		BasicAuth:       &proxymodel.BasicAuth{Username: "u", PasswordHash: "$2a$10$x"},
		IPAllowlist:     []string{"10.0.0.0/8"},
		IPBlocklist:     []string{"10.6.6.6/32"},
		RateLimit:       proxymodel.RateLimit{RequestsPerSecond: 5},
	}
}

// TestGenerateRoute_golden pins the route JSON. A diff in full.golden means
// routes without path routes, pages or a client address header change too, and
// every such route on a built-in Caddy gets a new config version.
func TestGenerateRoute_golden(t *testing.T) {
	withPaths := goldenFullRoute()
	withPaths.PathRoutes = []proxymodel.PathRoute{
		{Match: proxymodel.PathMatchPrefix, Path: "/media", Upstream: proxymodel.Upstream{Addr: "10.0.0.7", Port: 9000}},
		{Match: proxymodel.PathMatchExact, Path: "/api/world", Upstream: proxymodel.Upstream{Addr: "192.168.178.210", Port: 80}},
		{Match: proxymodel.PathMatchPrefix, Path: "/ws", StripPrefix: true, WebSocket: true, Upstream: proxymodel.Upstream{Addr: "10.0.0.8", Port: 8443, Scheme: proxymodel.SchemeHTTPS}},
	}
	withErrorPage := func(r proxymodel.Route) proxymodel.Route {
		r.ErrorPage = &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>down</p>")}
		return r
	}
	withClientIP := func(r proxymodel.Route, source proxymodel.ClientIPSource) proxymodel.Route {
		r.ClientIP = &proxymodel.ClientIP{Source: source}
		return r
	}
	withMaintenance := func(r proxymodel.Route) proxymodel.Route {
		r.Maintenance = &proxymodel.Maintenance{
			PageDigest: proxymodel.ErrorPageDigest("<p>maintenance</p>"),
			RetryAfter: "Thu, 24 Dec 2026 17:00:00 GMT",
			Allow:      []string{"192.0.2.7", "2001:db8::/32"},
		}
		return r
	}
	pageOpts := RouteOptions{ErrorPagePath: "/var/lib/nurproxy-agent/errorpages/errorpage-app.example.com.html"}
	maintenanceOpts := pageOpts
	maintenanceOpts.MaintenancePagePath = "/var/lib/nurproxy-agent/errorpages/errorpage-maintenance.html"
	type goldenCase struct {
		route proxymodel.Route
		opts  RouteOptions
	}
	for name, tc := range map[string]goldenCase{
		"full":                         {route: goldenFullRoute()},
		"full_path_routes":             {route: withPaths},
		"full_error_page":              {route: withErrorPage(goldenFullRoute()), opts: pageOpts},
		"full_path_routes_error_page":  {route: withErrorPage(withPaths), opts: pageOpts},
		"full_client_ip_cloudflare":    {route: withClientIP(goldenFullRoute(), proxymodel.ClientIPSourceCloudflare)},
		"full_client_ip_tunnel":        {route: withClientIP(goldenFullRoute(), proxymodel.ClientIPSourceTunnel)},
		"full_maintenance":             {route: withMaintenance(withErrorPage(goldenFullRoute())), opts: maintenanceOpts},
		"full_path_routes_maintenance": {route: withMaintenance(withPaths), opts: maintenanceOpts},
		"full_client_ip_maintenance":   {route: withMaintenance(withClientIP(goldenFullRoute(), proxymodel.ClientIPSourceCloudflare)), opts: maintenanceOpts},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := GenerateRouteWith(tc.route, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := json.Indent(&got, raw, "", "  "); err != nil {
				t.Fatal(err)
			}
			got.WriteString("\n")
			path := filepath.Join("testdata", name+".golden.json")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != string(want) {
				t.Errorf("route differs from %s\n--- got ---\n%s\n--- want ---\n%s", path, got.String(), want)
			}
		})
	}
}
