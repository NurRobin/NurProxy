package apachegen

import (
	"slices"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestRender_wildcardHost: httpd refuses "*" in ServerName, and Redirect
// would send every client to the literal host "*.example.com".
func TestRender_wildcardHost(t *testing.T) {
	route := baseRoute()
	route.Host = "*.example.com"
	route.ForceHTTPS = true
	route.TLS = proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyCentral}
	res, err := Render(Input{Route: route, CertPath: "/c.crt", KeyPath: "/c.key"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.VHost, "ServerName *") || strings.Contains(res.VHost, "https://*") {
		t.Errorf("wildcard used as a server name or redirect target:\n%s", res.VHost)
	}
	if n := strings.Count(res.VHost, "    ServerName _wildcard.example.com\n    ServerAlias *.example.com\n"); n != 2 {
		t.Errorf("%d vhosts carry the wildcard alias, want both:\n%s", n, res.VHost)
	}
	if !strings.Contains(res.VHost, "RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [R=301,L]") {
		t.Errorf("no redirect to the requested name:\n%s", res.VHost)
	}
}

func TestHTTPDNetworks(t *testing.T) {
	tests := []struct {
		entry string
		want  []string
	}{
		{"10.0.0.1", []string{"10.0.0.1"}},
		{"10.0.0.1/8", []string{"10.0.0.1/8"}},
		{"2001:DB8::1", []string{"2001:DB8::1"}},
		{"0.0.0.0/0", []string{"0.0.0.0/1", "128.0.0.0/1"}},
		{"10.0.0.0/0", []string{"0.0.0.0/1", "128.0.0.0/1"}},
		{"::/0", []string{"::/1", "8000::/1"}},
		{"::ffff:1.2.3.4", []string{"1.2.3.4"}},
		{"::ffff:1.2.3.0/120", []string{"1.2.3.0/24"}},
		{"::ffff:0:0/96", []string{"0.0.0.0/1", "128.0.0.0/1"}},
		{"::ffff:1.2.3.4/90", []string{"::ffc0:0:0/90"}},
	}
	for _, tt := range tests {
		if got := httpdNetworks([]string{tt.entry}); !slices.Equal(got, tt.want) {
			t.Errorf("httpdNetworks(%q) = %v, want %v", tt.entry, got, tt.want)
		}
	}
}

// TestRender_networksHTTPDRefuses covers every place an IP list entry is
// rendered.
func TestRender_networksHTTPDRefuses(t *testing.T) {
	route := baseRoute()
	route.IPAllowlist = []string{"0.0.0.0/0", "::ffff:1.2.3.4"}
	route.IPBlocklist = []string{"::/0", "::ffff:5.6.7.8"}
	route.Maintenance = &proxymodel.Maintenance{PageDigest: proxymodel.ErrorPageDigest("x"), Allow: []string{"0.0.0.0/0", "::ffff:9.9.9.9"}}
	res, err := Render(Input{Route: route})
	if err != nil {
		t.Fatal(err)
	}
	for _, refused := range []string{"/0 ", "/0'", "/0\n", "::ffff:"} {
		if strings.Contains(res.VHost, refused) {
			t.Errorf("vhost contains %q, which httpd refuses:\n%s", refused, res.VHost)
		}
	}
	for _, want := range []string{
		"Require ip 0.0.0.0/1 128.0.0.0/1 1.2.3.4\n",
		"Require not ip ::/1\n", "Require not ip 8000::/1\n", "Require not ip 5.6.7.8\n",
		"RewriteCond expr \"-R '128.0.0.0/1'\" [OR]\n", "RewriteCond expr \"-R '1.2.3.4'\"\n",
		"RewriteCond expr \"! -R '9.9.9.9'\"\n",
	} {
		if !strings.Contains(res.VHost, want) {
			t.Errorf("vhost lacks %q:\n%s", want, res.VHost)
		}
	}
}
