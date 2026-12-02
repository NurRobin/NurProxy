package apacheparse

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/apachegen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const testPage = "/var/lib/nurproxy-agent/errorpages/errorpage-app.example.com.html"

// errorPageRoutes are route shapes that each place the custom error page
// next to a different part of an apachegen vhost.
func errorPageRoutes() map[string]proxymodel.Route {
	ref := &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>down</p>")}
	base := proxymodel.Route{Host: testHost, Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080}, ErrorPage: ref}
	routes := map[string]proxymodel.Route{"plain": base}

	full := base
	full.ForceHTTPS = true
	full.WebSocket = true
	full.TLS = proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyCentral}
	full.BasicAuth = &proxymodel.BasicAuth{Username: "u", PasswordHash: "$2a$10$x"}
	full.IPAllowlist = []string{"10.0.0.0/8"}
	full.ResponseHeaders = map[string]string{"X-Frame-Options": "DENY", "Cache-Control": "max-age=60"}
	routes["full tls"] = full

	strip := base
	strip.Path.StripPrefix = "/app"
	strip.WebSocket = true
	routes["strip prefix websocket"] = strip

	paths := base
	paths.PathRoutes = []proxymodel.PathRoute{
		{Match: proxymodel.PathMatchExact, Path: "/api/world", Upstream: proxymodel.Upstream{Addr: "192.168.178.210", Port: 80}},
		{Match: proxymodel.PathMatchPrefix, Path: "/media", Upstream: proxymodel.Upstream{Addr: "10.0.0.7", Port: 9000}},
		{Match: proxymodel.PathMatchPrefix, Path: "/ws.v1", StripPrefix: true, WebSocket: true, Upstream: proxymodel.Upstream{Addr: "fd00::5", Port: 8443, Scheme: proxymodel.SchemeHTTPS}},
	}
	routes["path routes"] = paths
	return routes
}

func renderErrorPageVHost(t *testing.T, route proxymodel.Route) string {
	t.Helper()
	res, err := apachegen.Render(apachegen.Input{Route: route, CertPath: testCert, KeyPath: testKey, AuthFile: testAuth, ErrorPagePath: testPage})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected render warnings %v", res.Warnings)
	}
	if !strings.Contains(res.VHost, "ErrorDocument 502 "+proxymodel.ErrorPageURI) {
		t.Fatalf("render has no error page:\n%s", res.VHost)
	}
	return res.VHost
}

func TestValidateManagedAdmitsErrorPage(t *testing.T) {
	policy := testPolicy
	policy.ErrorPagePath = testPage
	for name, route := range errorPageRoutes() {
		t.Run(name, func(t *testing.T) {
			vhost := renderErrorPageVHost(t, route)
			if err := ValidateManaged(vhost, policy); err != nil {
				t.Fatalf("generator output refused: %v\n%s", err, vhost)
			}
		})
	}
}

// TestValidateManagedRefusesOtherErrorPages admits the custom error page only
// in the form apachegen renders and only for the helper-written file: no
// other file, directory, status or handler, and nothing without the policy's
// error page path (a raw config).
func TestValidateManagedRefusesOtherErrorPages(t *testing.T) {
	policy := testPolicy
	policy.ErrorPagePath = testPage
	vhost := renderErrorPageVHost(t, errorPageRoutes()["plain"])
	replace := func(old, new string) string {
		t.Helper()
		if !strings.Contains(vhost, old) {
			t.Fatalf("vhost lacks %q:\n%s", old, vhost)
		}
		return strings.Replace(vhost, old, new, 1)
	}
	noPage := testPolicy
	cases := []struct {
		name    string
		content string
		policy  ManagedPolicy
	}{
		{name: "no error page path", content: vhost, policy: noPage},
		{name: "alias to other file", content: replace("Alias "+proxymodel.ErrorPageURI+" "+testPage, "Alias "+proxymodel.ErrorPageURI+" /etc/shadow")},
		{name: "alias at other uri", content: replace("Alias "+proxymodel.ErrorPageURI, "Alias /x")},
		{name: "alias of directory", content: replace("Alias "+proxymodel.ErrorPageURI+" "+testPage, "Alias /e/ /var/lib/nurproxy-agent/errorpages/")},
		{name: "directory elsewhere", content: replace("<Directory /var/lib/nurproxy-agent/errorpages>", "<Directory />")},
		{name: "files other name", content: replace("<Files errorpage-app.example.com.html>", "<Files *>")},
		{name: "options in directory", content: replace("        <Files", "        Options +Indexes\n        <Files")},
		{name: "sethandler in files", content: replace("            Require all granted\n", "            Require all granted\n            SetHandler cgi-script\n")},
		{name: "files without grant", content: replace("            Require all granted\n", "")},
		{name: "other header in files", content: replace(`Cache-Control "no-store"`, `Cache-Control "public"`)},
		{name: "two files", content: replace("        </Files>\n", "        </Files>\n        <Files errorpage-app.example.com.html>\n            Require all granted\n            Header always set Cache-Control \"no-store\"\n        </Files>\n")},
		{name: "second directory", content: replace("    </Directory>\n", "    </Directory>\n    <Directory /var/lib/nurproxy-agent/errorpages>\n        <Files errorpage-app.example.com.html>\n            Require all granted\n            Header always set Cache-Control \"no-store\"\n        </Files>\n    </Directory>\n")},
		{name: "errordocument other status", content: replace("ErrorDocument 502", "ErrorDocument 500")},
		{name: "errordocument twice", content: replace("ErrorDocument 503", "ErrorDocument 502")},
		{name: "errordocument other target", content: replace("ErrorDocument 504 "+proxymodel.ErrorPageURI, "ErrorDocument 504 https://evil.test/")},
		{name: "errordocument text", content: replace("ErrorDocument 504 "+proxymodel.ErrorPageURI, `ErrorDocument 504 "%{file:/etc/shadow}"`)},
		{name: "missing errordocument", content: replace("    ErrorDocument 504 "+proxymodel.ErrorPageURI+"\n", "")},
		{name: "missing alias", content: replace("    Alias "+proxymodel.ErrorPageURI+" "+testPage+"\n", "")},
		{name: "proxypass exclusion of other path", content: replace("ProxyPass "+proxymodel.ErrorPageURI+" !", "ProxyPass /admin !")},
		{name: "proxy error override", content: replace("    ProxyPreserveHost On\n", "    ProxyPreserveHost On\n    ProxyErrorOverride On\n")},
		{name: "missing proxypass exclusion", content: replace("    ProxyPass "+proxymodel.ErrorPageURI+" !\n", "")},
		{name: "proxypass exclusion after catch-all", content: strings.Replace(replace("    ProxyPass "+proxymodel.ErrorPageURI+" !\n", ""), "    ProxyPassReverse / ", "    ProxyPass "+proxymodel.ErrorPageURI+" !\n    ProxyPassReverse / ", 1)},
		{name: "missing direct-request guard", content: replace("    RewriteCond %{ENV:REDIRECT_STATUS} ^$\n", "")},
		{name: "missing direct-request rule", content: replace("    RewriteCond %{ENV:REDIRECT_STATUS} ^$\n    RewriteRule "+proxymodel.ErrorPageApacheDirectPattern+" - [R=404]\n", "")},
		{name: "guard restricted further", content: replace("    RewriteCond %{ENV:REDIRECT_STATUS} ^$\n", "    RewriteCond %{HTTP:Upgrade} =websocket [NC]\n    RewriteCond %{ENV:REDIRECT_STATUS} ^$\n")},
		{name: "guard on another rule", content: replace("    RewriteRule "+proxymodel.ErrorPageApacheDirectPattern+" - [R=404]\n", "    RewriteRule ^/?(.*)$ http://10.0.0.4:8080/$1 [P]\n    RewriteRule "+proxymodel.ErrorPageApacheDirectPattern+" - [R=404]\n")},
		{name: "direct-request rule allows", content: replace("- [R=404]", "- [R=200]")},
		{name: "direct-request rule narrower", content: replace(proxymodel.ErrorPageApacheDirectPattern, `^/__nurproxy_error\.html$`)},
		{name: "rewrite engine off last", content: replace("    ProxyPass / ", "    RewriteEngine Off\n    ProxyPass / ")},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.policy
			if p.Host == "" {
				p = policy
			}
			if err := ValidateManaged(tt.content, p); err == nil {
				t.Fatalf("vhost admitted:\n%s", tt.content)
			}
		})
	}
	t.Run("rewrite exclusion only with error page", func(t *testing.T) {
		withCond := strings.Replace(proxiedVHost, "%s", "    RewriteEngine On\n    RewriteCond %{REQUEST_URI} !="+proxymodel.ErrorPageURI+"\n    RewriteRule ^/?(.*)$ http://10.0.0.4:8080/$1 [P]", 1)
		if err := ValidateManaged(withCond, testPolicy); err == nil {
			t.Fatal("error page RewriteCond admitted without an error page path")
		}
		if err := ValidateManaged(withCond, policy); err != nil {
			t.Fatalf("error page RewriteCond refused: %v", err)
		}
	})
}
