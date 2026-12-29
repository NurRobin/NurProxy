package caddygen

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const maintenancePagePath = "/var/lib/nurproxy-agent/state/errorpages-caddy/errorpage-m.html"

func maintenanceOf(allow ...string) *proxymodel.Maintenance {
	return &proxymodel.Maintenance{
		PageDigest: proxymodel.ErrorPageDigest("<p>maintenance {env.HOME}</p>"),
		RetryAfter: "Thu, 24 Dec 2026 17:00:00 GMT",
		Allow:      allow,
	}
}

// innerRoutesOf returns the routes of the host subroute (the last top-level
// handler) of a rendered route.
func innerRoutesOf(t *testing.T, raw json.RawMessage) []map[string]any {
	t.Helper()
	var r struct {
		Handle []struct {
			Routes []map[string]any `json:"routes"`
		} `json:"handle"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Handle) == 0 {
		t.Fatalf("route has no handlers: %s", raw)
	}
	return r.Handle[len(r.Handle)-1].Routes
}

// TestGenerateRoute_maintenanceOnlyWhenSet pins that the page path alone
// changes nothing: a route without Maintenance renders byte for byte as
// before.
func TestGenerateRoute_maintenanceOnlyWhenSet(t *testing.T) {
	r := goldenFullRoute()
	want, err := GenerateRoute(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := GenerateRouteWith(r, RouteOptions{MaintenancePagePath: maintenancePagePath})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("page path without Maintenance changed the route:\n%s", got)
	}
}

// TestGenerateRoute_maintenanceOrder: the IP blocklist and allowlist keep
// answering 403 first; maintenance comes next, before auth, rate limit and
// every upstream.
func TestGenerateRoute_maintenanceOrder(t *testing.T) {
	r := goldenFullRoute()
	r.Maintenance = maintenanceOf("192.0.2.7", "2001:db8::/32")
	raw, err := GenerateRouteWith(r, RouteOptions{MaintenancePagePath: maintenancePagePath})
	if err != nil {
		t.Fatal(err)
	}
	routes := innerRoutesOf(t, raw)
	if len(routes) != 4 {
		t.Fatalf("got %d inner routes, want blocklist, allowlist, maintenance, proxy:\n%s", len(routes), raw)
	}
	m, _ := json.Marshal(routes[2])
	for _, s := range []string{`"terminal":true`, `"file_server"`, `"status_code":"503"`, `"remote_ip"`, `"192.0.2.7"`, `"2001:db8::/32"`, `"not"`} {
		if !strings.Contains(string(m), s) {
			t.Errorf("maintenance route misses %s: %s", s, m)
		}
	}
	for i, s := range []string{`"10.6.6.6/32"`, `"10.0.0.0/8"`} {
		b, _ := json.Marshal(routes[i])
		if !strings.Contains(string(b), s) || !strings.Contains(string(b), `"403"`) {
			t.Errorf("inner route %d is not the IP guard %s: %s", i, s, b)
		}
	}
	last, _ := json.Marshal(routes[3])
	if !strings.Contains(string(last), "reverse_proxy") || !strings.Contains(string(last), "authentication") {
		t.Errorf("last inner route is not the proxy pipeline: %s", last)
	}
	if strings.Contains(string(m), "reverse_proxy") || strings.Contains(string(m), "authentication") {
		t.Errorf("maintenance route reaches the upstream or asks for a password: %s", m)
	}
}

// TestGenerateRoute_maintenanceServesFileForEveryRequest pins what keeps the
// page whole for every request: file_server only answers GET and HEAD (405
// otherwise), and conditional or range headers would turn the 503 into an
// empty or partial body.
func TestGenerateRoute_maintenanceServesFileForEveryRequest(t *testing.T) {
	r := proxymodel.Route{Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080}, Maintenance: maintenanceOf()}
	raw, err := GenerateRouteWith(r, RouteOptions{MaintenancePagePath: maintenancePagePath})
	if err != nil {
		t.Fatal(err)
	}
	routes := innerRoutesOf(t, raw)
	if len(routes) != 2 {
		t.Fatalf("got %d inner routes, want maintenance and proxy:\n%s", len(routes), raw)
	}
	if _, ok := routes[0]["match"]; ok {
		t.Errorf("maintenance without an allow list matches only some clients: %v", routes[0]["match"])
	}
	m, _ := json.Marshal(routes[0])
	for _, s := range []string{
		`"method":"GET"`, `"uri":"/errorpage-m.html"`, `"root":"/var/lib/nurproxy-agent/state/errorpages-caddy"`,
		`"Retry-After":["Thu, 24 Dec 2026 17:00:00 GMT"]`, `"Cache-Control":["no-store"]`,
		`"If-None-Match"`, `"If-Modified-Since"`, `"If-Match"`, `"If-Unmodified-Since"`, `"If-Range"`, `"Range"`,
	} {
		if !strings.Contains(string(m), s) {
			t.Errorf("maintenance route misses %s: %s", s, m)
		}
	}
	for _, s := range []string{"static_response", `"body"`, "env.HOME"} {
		if strings.Contains(string(m), s) {
			t.Errorf("maintenance route contains %s: %s", s, m)
		}
	}
}

// TestGenerateRoute_maintenanceWithoutEndSendsNoRetryAfter: without an end
// time there is no date to name.
func TestGenerateRoute_maintenanceWithoutEndSendsNoRetryAfter(t *testing.T) {
	r := proxymodel.Route{Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080}, Maintenance: maintenanceOf()}
	r.Maintenance.RetryAfter = ""
	raw, err := GenerateRouteWith(r, RouteOptions{MaintenancePagePath: maintenancePagePath})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Retry-After") {
		t.Fatalf("route without end time sends Retry-After: %s", raw)
	}
}

// TestGenerateRoute_maintenanceWithoutPageStill503: a route in maintenance
// whose page file is missing answers 503 with an empty body rather than
// proxying again.
func TestGenerateRoute_maintenanceWithoutPageStill503(t *testing.T) {
	r := proxymodel.Route{Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080}, Maintenance: maintenanceOf()}
	raw, err := GenerateRoute(r)
	if err != nil {
		t.Fatal(err)
	}
	routes := innerRoutesOf(t, raw)
	if len(routes) != 2 {
		t.Fatalf("got %d inner routes, want maintenance and proxy:\n%s", len(routes), raw)
	}
	m, _ := json.Marshal(routes[0])
	for _, s := range []string{`"static_response"`, `"status_code":"503"`, `"Retry-After"`, `"terminal":true`} {
		if !strings.Contains(string(m), s) {
			t.Errorf("maintenance route without page misses %s: %s", s, m)
		}
	}
	if strings.Contains(string(m), `"body"`) || strings.Contains(string(m), "file_server") {
		t.Errorf("maintenance route without page has a body: %s", m)
	}
}

// TestGenerateRoute_maintenanceAllowUsesClientIP: behind Cloudflare the allow
// list checks the visitor address, like the IP filters.
func TestGenerateRoute_maintenanceAllowUsesClientIP(t *testing.T) {
	r := proxymodel.Route{
		Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080},
		ClientIP:    &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceCloudflare},
		Maintenance: maintenanceOf("192.0.2.7"),
	}
	raw, err := GenerateRouteWith(r, RouteOptions{MaintenancePagePath: maintenancePagePath})
	if err != nil {
		t.Fatal(err)
	}
	m, _ := json.Marshal(innerRoutesOf(t, raw)[0])
	if !strings.Contains(string(m), `"client_ip"`) || strings.Contains(string(m), `"remote_ip"`) {
		t.Fatalf("allow list does not match on client_ip: %s", m)
	}
}

func TestGenerateRoute_maintenanceRefusesHostileInput(t *testing.T) {
	base := func() proxymodel.Route {
		return proxymodel.Route{Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080}, Maintenance: maintenanceOf()}
	}
	for _, p := range hostileErrorPagePaths {
		if raw, err := GenerateRouteWith(base(), RouteOptions{MaintenancePagePath: p}); err == nil {
			t.Errorf("path %q rendered:\n%s", p, raw)
		}
	}
	for name, mutate := range map[string]func(*proxymodel.Maintenance){
		"digest":      func(m *proxymodel.Maintenance) { m.PageDigest = "{env.HOME}" },
		"retry-after": func(m *proxymodel.Maintenance) { m.RetryAfter = "{env.HOME}" },
		"allow":       func(m *proxymodel.Maintenance) { m.Allow = []string{"{env.HOME}"} },
	} {
		r := base()
		mutate(r.Maintenance)
		if raw, err := GenerateRouteWith(r, RouteOptions{MaintenancePagePath: maintenancePagePath}); err == nil {
			t.Errorf("bad %s rendered:\n%s", name, raw)
		}
	}
}
