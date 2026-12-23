package nginxparse

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/nginxgen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const policyTestMaintenancePage = "/var/lib/nurproxy-agent/errorpages/errorpage-maintenance.html"

// policyTestMaintenancePolicy is policyTestPolicy for a route in maintenance.
var policyTestMaintenancePolicy = func() ManagedPolicy {
	p := policyTestPolicy
	p.MaintenancePagePath = policyTestMaintenancePage
	return p
}()

func policyTestMaintenance() *proxymodel.Maintenance {
	return &proxymodel.Maintenance{
		PageDigest: proxymodel.ErrorPageDigest("<p>maintenance</p>"),
		RetryAfter: "Thu, 24 Dec 2026 06:00:00 GMT",
		Allow:      []string{"203.0.113.7", "2001:db8::/32"},
	}
}

// policyTestMaintenanceRendered renders route in maintenance the way the
// helper does, with the error and maintenance page files it writes.
func policyTestMaintenanceRendered(t *testing.T, route proxymodel.Route, version string) string {
	t.Helper()
	res, err := nginxgen.Render(nginxgen.Input{Route: route, CertPath: policyTestCert, KeyPath: policyTestKey, AuthFile: policyTestAuth,
		ErrorPagePath: policyTestPage, MaintenancePagePath: policyTestMaintenancePage, NginxVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected render warnings %v", res.Warnings)
	}
	return strings.TrimSuffix(res.HTTPPreamble, "\n") + "\n\n" + res.Server
}

// TestValidateRenderedAdmitsMaintenance requires every vhost nginxgen renders
// for a route in maintenance to pass the rendered policy that names the
// maintenance page.
func TestValidateRenderedAdmitsMaintenance(t *testing.T) {
	variants := map[string]func(*proxymodel.Route){
		"plain":           func(*proxymodel.Route) {},
		"no allow list":   func(r *proxymodel.Route) { r.Maintenance.Allow = nil },
		"no retry after":  func(r *proxymodel.Route) { r.Maintenance.RetryAfter = "" },
		"with error page": func(r *proxymodel.Route) { r.ErrorPage = policyTestErrorPage },
		"ip rules": func(r *proxymodel.Route) {
			r.IPAllowlist = []string{"10.0.0.0/8", "2001:db8::/32"}
			r.IPBlocklist = []string{"10.6.6.6", "::ffff:10.7.0.0/112"}
		},
		"path routes and everything": func(r *proxymodel.Route) {
			r.PathRoutes = policyTestPathRoutes()
			r.WebSocket = true
			r.Path.StripPrefix = "/app"
			r.ResponseHeaders = map[string]string{"X-Frame-Options": "DENY", "Retry-After": "120", "Cache-Control": "max-age=60"}
			r.BasicAuth = &proxymodel.BasicAuth{Username: "admin", PasswordHash: "$2y$10$abc"}
			r.RateLimit.RequestsPerSecond = 3
			r.ClientIP = &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceCloudflare}
		},
		"rewrite": func(r *proxymodel.Route) { r.Path.Rewrite = "/new/path" },
	}
	for name, mutate := range variants {
		for _, mode := range []struct {
			name    string
			policy  proxymodel.TLSPolicy
			force   bool
			version string
		}{
			{name: "plaintext", policy: proxymodel.TLSPolicyOff},
			{name: "tls force-https", policy: proxymodel.TLSPolicyCentral, force: true},
			{name: "tls old nginx", policy: proxymodel.TLSPolicyCentral, version: "1.18.0"},
		} {
			t.Run(name+"/"+mode.name, func(t *testing.T) {
				route := proxymodel.Route{Host: policyTestHost, Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080},
					TLS: proxymodel.TLSConfig{Policy: mode.policy}, ForceHTTPS: mode.force, Maintenance: policyTestMaintenance()}
				mutate(&route)
				content := policyTestMaintenanceRendered(t, route, mode.version)
				if err := ValidateRendered(content, policyTestMaintenancePolicy); err != nil {
					t.Fatalf("rendered maintenance vhost refused: %v\n%s", err, content)
				}
			})
		}
	}
}

// TestMaintenancePolicyRefusesOtherForms admits the maintenance geo block and
// its `if` only for a route in maintenance, only as nginxgen renders them,
// and never in a raw config.
func TestMaintenancePolicyRefusesOtherForms(t *testing.T) {
	route := proxymodel.Route{Host: policyTestHost, Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080},
		Maintenance: policyTestMaintenance(), PathRoutes: policyTestPathRoutes()[:1]}
	sample := policyTestMaintenanceRendered(t, route, "")
	if err := ValidateRendered(sample, policyTestMaintenancePolicy); err != nil {
		t.Fatalf("rendered sample refused: %v\n%s", err, sample)
	}
	variable := nginxgen.MaintenanceVariable(policyTestHost)
	geoHeader := "geo $" + variable + " {\n"
	check := "        if ($" + variable + ") {\n            return 503;\n        }\n"
	replace := func(old, new string) string {
		if !strings.Contains(sample, old) {
			t.Fatalf("sample lacks %q", old)
		}
		return strings.Replace(sample, old, new, 1)
	}
	withoutMaintenance := policyTestPolicy
	errorPageOnly := policyTestPolicy
	errorPageOnly.ErrorPagePath = policyTestMaintenancePage
	refused := []struct {
		name    string
		content string
		policy  ManagedPolicy
	}{
		{name: "policy without maintenance", content: sample, policy: withoutMaintenance},
		{name: "maintenance page passed as error page", content: sample, policy: errorPageOnly},
		{name: "geo of another host", content: strings.ReplaceAll(sample, variable, nginxgen.MaintenanceVariable("other.example.test"))},
		{name: "geo with a source variable", content: replace(geoHeader, "geo $http_x_forwarded_for $"+variable+" {\n")},
		{name: "geo default", content: replace("    0.0.0.0/0 1;\n", "    default 0;\n")},
		{name: "geo include", content: replace("    0.0.0.0/0 1;\n", "    0.0.0.0/0 1;\n    include /etc/passwd;\n")},
		{name: "geo ranges", content: replace("    0.0.0.0/0 1;\n", "    ranges;\n    0.0.0.0/0 1;\n")},
		{name: "geo proxy", content: replace("    0.0.0.0/0 1;\n", "    proxy 10.0.0.0/8;\n    0.0.0.0/0 1;\n")},
		{name: "geo other value", content: replace("    0.0.0.0/0 1;\n", "    0.0.0.0/0 $host;\n")},
		{name: "geo quoted value", content: replace("    0.0.0.0/0 1;\n", "    0.0.0.0/0 \"1\";\n")},
		{name: "geo network twice", content: replace("    0.0.0.0/0 1;\n", "    0.0.0.0/0 1;\n    0.0.0.0/0 0;\n")},
		{name: "geo nested block", content: replace("    0.0.0.0/0 1;\n", "    0.0.0.0/0 1;\n    server { }\n")},
		{name: "geo empty", content: replace(sample[len(geoHeader):strings.Index(sample, "}\n")], "")},
		{name: "two geo blocks", content: sample[:strings.Index(sample, "}\n")+2] + "\n" + sample},
		{name: "map instead of geo", content: replace(geoHeader, "map $remote_addr $"+variable+" {\n")},
		{name: "if on another variable", content: replace("        if ($"+variable+") {\n", "        if ($http_x_bypass) {\n")},
		{name: "if with a comparison", content: replace("        if ($"+variable+") {\n", "        if ($"+variable+" = 1) {\n")},
		{name: "if returning another status", content: replace("            return 503;\n", "            return 302 https://evil.test/;\n")},
		{name: "if with another directive", content: replace("            return 503;\n", "            return 503;\n            rewrite ^ /x break;\n")},
		{name: "if setting a variable", content: replace("            return 503;\n", "            set $x 1;\n")},
		{name: "if twice in a location", content: replace(check, check+check)},
		{name: "if at server level", content: replace("    error_page ", "    if ($"+variable+") {\n        return 503;\n    }\n    error_page ")},
		{name: "if in the page location", content: replace("        internal;\n", "        internal;\n"+check)},
		{name: "alias to the error page", content: replace("alias "+policyTestMaintenancePage, "alias "+policyTestPage)},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			policy := tt.policy
			if policy.Host == "" {
				policy = policyTestMaintenancePolicy
			}
			if err := ValidateRendered(tt.content, policy); err == nil {
				t.Fatalf("rendered config admitted:\n%s", tt.content)
			}
		})
	}
	t.Run("raw config", func(t *testing.T) {
		if err := ValidateManaged(sample, policyTestMaintenancePolicy); err == nil {
			t.Fatal("raw config with maintenance admitted")
		}
		server := sample[strings.Index(sample, "server {"):]
		if err := ValidateManaged(server, policyTestMaintenancePolicy); err == nil {
			t.Fatal("raw server block with the maintenance check admitted")
		}
	})
}

// TestMaintenancePolicyPageExemptions admits `auth_basic off` in the page
// location and limit_req in the proxying locations only for a route in
// maintenance, and only in the forms nginxgen renders.
func TestMaintenancePolicyPageExemptions(t *testing.T) {
	route := proxymodel.Route{Host: policyTestHost, Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080},
		Maintenance: policyTestMaintenance(), PathRoutes: policyTestPathRoutes()[:1],
		BasicAuth: &proxymodel.BasicAuth{Username: "admin", PasswordHash: "$2y$10$abc"}, RateLimit: proxymodel.RateLimit{RequestsPerSecond: 3}}
	sample := policyTestMaintenanceRendered(t, route, "")
	if err := ValidateRendered(sample, policyTestMaintenancePolicy); err != nil {
		t.Fatalf("rendered sample refused: %v\n%s", err, sample)
	}
	const pageAuth = "        internal;\n        alias " + policyTestMaintenancePage + ";\n        auth_basic off;\n"
	const limit = "        limit_req zone=nurproxy_app_example_test burst=3 nodelay;\n"
	for _, want := range []string{pageAuth, limit} {
		if !strings.Contains(sample, want) {
			t.Fatalf("sample lacks %q:\n%s", want, sample)
		}
	}
	if strings.Contains(sample, "\n    limit_req ") {
		t.Fatalf("route in maintenance kept a server-level limit_req:\n%s", sample)
	}
	replace := func(old, new string) string {
		if !strings.Contains(sample, old) {
			t.Fatalf("sample lacks %q", old)
		}
		return strings.Replace(sample, old, new, 1)
	}
	refused := map[string]string{
		"auth_basic with a realm in the page location": replace("auth_basic off;", `auth_basic "x";`),
		"auth_basic off in a proxying location":        replace(limit, limit+"        auth_basic off;\n"),
		"auth_basic off twice":                         replace("auth_basic off;\n", "auth_basic off;\n        auth_basic off;\n"),
		"limit_req of another zone":                    replace("zone=nurproxy_app_example_test burst", "zone=other burst"),
		"limit_req in the page location":               replace("auth_basic off;\n", "auth_basic off;\n"+limit),
	}
	for name, content := range refused {
		t.Run(name, func(t *testing.T) {
			if err := ValidateRendered(content, policyTestMaintenancePolicy); err == nil {
				t.Fatalf("rendered config admitted:\n%s", content)
			}
		})
	}

	// Outside maintenance both forms stay refused.
	plain := route
	plain.Maintenance = nil
	plain.ErrorPage = policyTestErrorPage
	res, err := nginxgen.Render(nginxgen.Input{Route: plain, CertPath: policyTestCert, KeyPath: policyTestKey, AuthFile: policyTestAuth, ErrorPagePath: policyTestPage})
	if err != nil {
		t.Fatal(err)
	}
	normal := strings.TrimSuffix(res.HTTPPreamble, "\n") + "\n\n" + res.Server
	if err := ValidateRendered(normal, policyTestPolicy); err != nil {
		t.Fatalf("rendered error page config refused: %v\n%s", err, normal)
	}
	if strings.Contains(normal, "auth_basic off") {
		t.Fatalf("route outside maintenance exempts the error page from auth:\n%s", normal)
	}
	for name, content := range map[string]string{
		"auth_basic off without maintenance":     strings.Replace(normal, "        internal;\n", "        internal;\n        auth_basic off;\n", 1),
		"location limit_req without maintenance": strings.Replace(normal, "    location / {\n", "    location / {\n"+limit, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if content == normal {
				t.Fatal("mutation did not apply")
			}
			if err := ValidateRendered(content, policyTestPolicy); err == nil {
				t.Fatalf("rendered config admitted:\n%s", content)
			}
		})
	}
}
