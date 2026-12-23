package apacheparse

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/apachegen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const testMaintenancePage = "/var/lib/nurproxy-agent/errorpages/errorpage-maintenance.html"

// testMaintenancePolicy is the helper's policy for a route in maintenance.
var testMaintenancePolicy = func() ManagedPolicy {
	p := testPolicy
	p.ErrorPagePath = testPage
	p.MaintenancePagePath = testMaintenancePage
	return p
}()

func renderMaintenanceVHost(t *testing.T, route proxymodel.Route) string {
	t.Helper()
	res, err := apachegen.Render(apachegen.Input{Route: route, CertPath: testCert, KeyPath: testKey, AuthFile: testAuth, ErrorPagePath: testPage, MaintenancePagePath: testMaintenancePage})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected render warnings %v", res.Warnings)
	}
	if !strings.Contains(res.VHost, "RewriteRule ^ - [R=503]") {
		t.Fatalf("render has no maintenance rule:\n%s", res.VHost)
	}
	return res.Preamble + res.VHost
}

// TestValidateManagedAdmitsMaintenance requires every vhost apachegen renders
// for a route in maintenance to pass the policy that names the maintenance
// page, next to each part of a vhost the error page routes cover.
func TestValidateManagedAdmitsMaintenance(t *testing.T) {
	for name, route := range errorPageRoutes() {
		for variant, m := range map[string]proxymodel.Maintenance{
			"allow list": {RetryAfter: "Thu, 24 Dec 2026 06:00:00 GMT", Allow: []string{"203.0.113.7", "2001:db8::/32"}},
			"no end":     {},
		} {
			t.Run(name+"/"+variant, func(t *testing.T) {
				m.PageDigest = proxymodel.ErrorPageDigest("<p>maintenance</p>")
				route.Maintenance = &m
				route.IPBlocklist = []string{"10.6.6.6", "fd00::/8"}
				route.IPAllowlist = append(route.IPAllowlist, "192.168.0.0/16")
				vhost := renderMaintenanceVHost(t, route)
				if err := ValidateManaged(vhost, testMaintenancePolicy); err != nil {
					t.Fatalf("generator output refused: %v\n%s", err, vhost)
				}
			})
		}
	}
}

// TestValidateManagedRefusesOtherMaintenance admits the maintenance rule, its
// conditions and the Retry-After header only with the policy's maintenance
// page, and only in the forms apachegen renders.
func TestValidateManagedRefusesOtherMaintenance(t *testing.T) {
	route := errorPageRoutes()["plain"]
	route.IPAllowlist = []string{"10.0.0.0/8", "192.168.0.0/16"}
	route.Maintenance = &proxymodel.Maintenance{
		PageDigest: proxymodel.ErrorPageDigest("<p>maintenance</p>"),
		RetryAfter: "Thu, 24 Dec 2026 06:00:00 GMT",
		Allow:      []string{"203.0.113.7"},
	}
	vhost := renderMaintenanceVHost(t, route)
	if err := ValidateManaged(vhost, testMaintenancePolicy); err != nil {
		t.Fatalf("sample refused: %v\n%s", err, vhost)
	}
	replace := func(old, new string) string {
		t.Helper()
		if !strings.Contains(vhost, old) {
			t.Fatalf("vhost lacks %q:\n%s", old, vhost)
		}
		return strings.Replace(vhost, old, new, 1)
	}
	errorPageOnly := testPolicy
	errorPageOnly.ErrorPagePath = testMaintenancePage
	cases := []struct {
		name    string
		content string
		policy  ManagedPolicy
	}{
		{name: "policy without maintenance", content: vhost, policy: errorPageOnly},
		{name: "policy without any page", content: vhost, policy: testPolicy},
		{name: "rule with another status", content: replace("- [R=503]", "- [R=302]")},
		{name: "rule redirecting", content: replace("RewriteRule ^ - [R=503]", "RewriteRule ^ https://evil.test/ [R=503]")},
		{name: "rule with an env flag", content: replace("- [R=503]", "- [R=503,E=X:1]")},
		{name: "rule on another pattern", content: replace("RewriteRule ^ - [R=503]", "RewriteRule ^/x - [R=503]")},
		{name: "condition reading a file", content: replace(`"! -R '203.0.113.7'"`, `"-f '/etc/shadow'"`)},
		{name: "condition with a function", content: replace(`"! -R '203.0.113.7'"`, `"file('/etc/shadow') =~ /x/"`)},
		{name: "condition with two tests", content: replace(`"! -R '203.0.113.7'"`, `"! -R '203.0.113.7' && -R '10.0.0.0/8'"`)},
		{name: "condition on a variable", content: replace(`"! -R '203.0.113.7'"`, `"! -R '%{HTTP:X-Bypass}'"`)},
		{name: "condition on a host name", content: replace(`"! -R '203.0.113.7'"`, `"! -R 'evil.test'"`)},
		{name: "condition on an invalid range", content: replace(`"! -R '203.0.113.7'"`, `"! -R '203.0.113.7/99'"`)},
		{name: "condition unquoted", content: replace(`expr "! -R '203.0.113.7'"`, `expr !-R`)},
		{name: "condition with escapes", content: replace(`"! -R '203.0.113.7'"`, `"! -R \"203.0.113.7\""`)},
		{name: "negated condition chained with OR", content: replace(`"! -R '203.0.113.7'"`, `"! -R '203.0.113.7'" [OR]`)},
		{name: "condition with another flag", content: replace(`"-R '10.0.0.0/8'" [OR]`, `"-R '10.0.0.0/8'" [NC]`)},
		{name: "retry-after not a date", content: replace(`Retry-After "Thu, 24 Dec 2026 06:00:00 GMT"`, `Retry-After "%{file:/etc/shadow}"`)},
		{name: "retry-after as an expression", content: replace(`Retry-After "Thu, 24 Dec 2026 06:00:00 GMT"`, `Retry-After "expr=%{file:/etc/shadow}"`)},
		{name: "retry-after twice", content: replace(`            Header always set Retry-After "Thu, 24 Dec 2026 06:00:00 GMT"`+"\n", `            Header always set Retry-After "Thu, 24 Dec 2026 06:00:00 GMT"`+"\n"+`            Header always set Retry-After "Thu, 24 Dec 2026 06:00:00 GMT"`+"\n")},
		{name: "cache-control twice", content: replace(`            Header always set Retry-After "Thu, 24 Dec 2026 06:00:00 GMT"`+"\n", `            Header always set Cache-Control "no-store"`+"\n")},
		{name: "alias to the error page", content: replace("Alias "+proxymodel.ErrorPageURI+" "+testMaintenancePage, "Alias "+proxymodel.ErrorPageURI+" "+testPage)},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.policy
			if p.Host == "" {
				p = testMaintenancePolicy
			}
			if err := ValidateManaged(tt.content, p); err == nil {
				t.Fatalf("vhost admitted:\n%s", tt.content)
			}
		})
	}
	t.Run("rule only in maintenance", func(t *testing.T) {
		withRule := strings.Replace(proxiedVHost, "%s", "    RewriteEngine On\n    RewriteCond expr \"! -R '203.0.113.7'\"\n    RewriteRule ^ - [R=503]\n    ProxyPass / http://10.0.0.4:8080/", 1)
		if err := ValidateManaged(withRule, testPolicy); err == nil {
			t.Fatal("maintenance rule admitted without a maintenance page")
		}
		policy := testPolicy
		policy.MaintenancePagePath = testMaintenancePage
		if err := ValidateManaged(withRule, policy); err != nil {
			t.Fatalf("maintenance rule refused: %v", err)
		}
	})
}
