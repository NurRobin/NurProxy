//go:build integration

package apachegen

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"golang.org/x/crypto/bcrypt"
)

// maintenanceHTML carries config syntax like errorPageHTML, so a byte-exact
// body shows the page never went through a config parser.
const maintenanceHTML = "<!doctype html><p>nurproxy-maintenance $host ${HOME} \"; } %{REQUEST_URI}</p>\n"

// maintenanceMainConf runs the upstream on 127.0.0.1:8081, which answers
// every request with 410 "backend", and a hop on :8090 that forwards to the
// rendered vhosts from loopback with the visitor address a request names in
// X-Test-Client. The routes' tunnel ClientIP trusts loopback, so the test
// picks every client address, the way mod_remoteip sees a real visitor's.
// The %s is the vhost file to include.
const maintenanceMainConf = `ServerRoot "/usr/local/apache2"
Listen 80
Listen 8090
Listen 127.0.0.1:8081
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule authn_core_module modules/mod_authn_core.so
LoadModule authn_file_module modules/mod_authn_file.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_host_module modules/mod_authz_host.so
LoadModule authz_user_module modules/mod_authz_user.so
LoadModule auth_basic_module modules/mod_auth_basic.so
LoadModule alias_module modules/mod_alias.so
LoadModule headers_module modules/mod_headers.so
LoadModule rewrite_module modules/mod_rewrite.so
LoadModule remoteip_module modules/mod_remoteip.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so
User daemon
Group daemon
ServerName localhost
ErrorLog /proc/self/fd/2
<Directory />
    Require all denied
</Directory>
<VirtualHost 127.0.0.1:8081>
    ErrorDocument 410 "backend"
    RewriteEngine On
    RewriteRule ^ - [R=410,L]
</VirtualHost>
<VirtualHost *:8090>
    RequestHeader set CF-Connecting-IP "expr=%%{req:X-Test-Client}"
    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:80/
</VirtualHost>
Include %s
`

// TestIntegration_httpdServesMaintenance renders routes in maintenance,
// checks them with `httpd -t` and sends requests through a real httpd: a
// client outside the allow list gets 503 with the page, Retry-After and
// no-store whatever its method or conditional headers, an allowed client
// reaches the upstream, and the route's IP rules still answer 403 first.
func TestIntegration_httpdServesMaintenance(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker not usable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	dir, err := os.MkdirTemp("", "apachegen-maintenance-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	digest := proxymodel.ErrorPageDigest(maintenanceHTML)
	pagePath := filepath.Join(dir, proxymodel.ErrorPageFileName(digest))
	writeFile(t, pagePath, maintenanceHTML)
	const retryAfter = "Thu, 24 Dec 2026 06:00:00 GMT"
	authFile := filepath.Join(dir, "auth.htpasswd")
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, authFile, "alice:"+string(hash)+"\n")

	var vhosts strings.Builder
	for _, tc := range []struct {
		host  string
		page  bool
		route func(*proxymodel.Route)
	}{
		{host: "maint.example.com", page: true, route: func(r *proxymodel.Route) {
			r.IPBlocklist = []string{"203.0.113.66"}
			r.Maintenance.Allow = []string{"203.0.113.7", "2001:db8::/32"}
			r.ErrorPage = &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>own error page</p>")}
		}},
		{host: "allowonly.example.com", page: true, route: func(r *proxymodel.Route) {
			r.IPAllowlist = []string{"198.51.100.0/24", "192.0.2.128/25"}
			r.Maintenance.Allow = []string{"198.51.100.7"}
		}},
		{host: "paths.example.com", page: true, route: func(r *proxymodel.Route) {
			r.Path = proxymodel.PathRules{StripPrefix: "/app"}
			r.WebSocket = true
			r.PathRoutes = []proxymodel.PathRoute{{Match: proxymodel.PathMatchPrefix, Path: "/api", StripPrefix: true, Upstream: proxymodel.Upstream{Addr: "127.0.0.1", Port: 8081}}}
		}},
		{host: "nopage.example.com"},
		// The maintenance 503 fires before the auth checks; the page must
		// still come without credentials, not httpd's own 503 about a 401.
		{host: "auth.example.com", page: true, route: func(r *proxymodel.Route) {
			r.BasicAuth = &proxymodel.BasicAuth{Username: "alice", PasswordHash: "$2a$10$x"}
			r.Maintenance.Allow = []string{"203.0.113.7"}
		}},
	} {
		route := proxymodel.Route{
			Host:            tc.host,
			Upstream:        proxymodel.Upstream{Addr: "127.0.0.1", Port: 8081},
			TLS:             proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff},
			ClientIP:        &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceTunnel},
			ResponseHeaders: map[string]string{"X-Frame-Options": "DENY"},
			Maintenance:     &proxymodel.Maintenance{PageDigest: digest, RetryAfter: retryAfter},
		}
		if tc.route != nil {
			tc.route(&route)
		}
		in := Input{Route: route, ErrorPagePath: filepath.Join(dir, "does-not-exist.html")}
		if tc.page {
			in.MaintenancePagePath = pagePath
		}
		if route.BasicAuth != nil {
			in.AuthFile = authFile
		}
		res, err := Render(in)
		if err != nil {
			t.Fatal(err)
		}
		vhosts.WriteString(res.VHost + "\n")
	}
	writeFile(t, filepath.Join(dir, "vhosts.conf"), vhosts.String())
	conf := filepath.Join(dir, "httpd.conf")
	writeFile(t, conf, fmt.Sprintf(maintenanceMainConf, filepath.Join(dir, "vhosts.conf")))

	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "-p", "127.0.0.1::8090",
		"-v", dir+":"+dir+":ro", "--entrypoint", "sleep", httpdImage, "300").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	container := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", container).Run() })

	if out, err := exec.CommandContext(ctx, "docker", "exec", container, "httpd", "-t", "-f", conf).CombinedOutput(); err != nil || !strings.Contains(string(out), "Syntax OK") {
		t.Fatalf("httpd -t: %v\n%s\n--- vhosts ---\n%s", err, out, vhosts.String())
	}
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", container, "httpd-foreground", "-f", conf).CombinedOutput(); err != nil {
		t.Fatalf("starting httpd: %v\n%s", err, out)
	}
	out, err = exec.CommandContext(ctx, "docker", "port", container, "8090/tcp").CombinedOutput()
	if err != nil {
		t.Fatalf("docker port: %v\n%s", err, out)
	}
	send := maintenanceClient(t, strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]))

	tests := []struct {
		name, method, host, target, client string
		header                             map[string]string
		status                             int
		body                               string
		page                               bool
	}{
		{name: "visitor gets the page", method: "GET", host: "maint.example.com", target: "/deep?q=1", client: "198.51.100.1", status: 503, body: maintenanceHTML, page: true},
		{name: "POST gets the page", method: "POST", host: "maint.example.com", target: "/form", client: "198.51.100.1", status: 503, body: maintenanceHTML, page: true},
		{name: "HEAD gets the status", method: "HEAD", host: "maint.example.com", target: "/", client: "198.51.100.1", status: 503, page: true},
		{name: "conditional and range get the whole page", method: "GET", host: "maint.example.com", target: "/", client: "198.51.100.1",
			header: map[string]string{"If-None-Match": "*", "If-Modified-Since": "Thu, 01 Jan 2026 00:00:00 GMT", "Range": "bytes=0-3"}, status: 503, body: maintenanceHTML, page: true},
		{name: "IPv6 visitor gets the page", method: "GET", host: "maint.example.com", target: "/", client: "2001:db9::1", status: 503, body: maintenanceHTML, page: true},
		{name: "allowed address reaches the upstream", method: "GET", host: "maint.example.com", target: "/", client: "203.0.113.7", status: 410, body: "backend"},
		{name: "allowed range reaches the upstream", method: "GET", host: "maint.example.com", target: "/", client: "2001:db8::42", status: 410, body: "backend"},
		{name: "blocklist answers 403 first", method: "GET", host: "maint.example.com", target: "/", client: "203.0.113.66", status: 403},
		{name: "page URL stays unreachable", method: "GET", host: "maint.example.com", target: proxymodel.ErrorPageURI, client: "198.51.100.1", status: 404},
		{name: "outside the IP allowlist answers 403", method: "GET", host: "allowonly.example.com", target: "/", client: "192.0.2.1", status: 403},
		{name: "inside the IP allowlist gets the page", method: "GET", host: "allowonly.example.com", target: "/", client: "198.51.100.5", status: 503, body: maintenanceHTML, page: true},
		{name: "inside the second IP allowlist range gets the page", method: "GET", host: "allowonly.example.com", target: "/", client: "192.0.2.200", status: 503, body: maintenanceHTML, page: true},
		{name: "allowed inside the IP allowlist reaches the upstream", method: "GET", host: "allowonly.example.com", target: "/", client: "198.51.100.7", status: 410, body: "backend"},
		{name: "path route gets the page", method: "GET", host: "paths.example.com", target: "/api/x", client: "198.51.100.1", status: 503, body: maintenanceHTML, page: true},
		{name: "stripped default gets the page", method: "GET", host: "paths.example.com", target: "/app/x", client: "198.51.100.1", status: 503, body: maintenanceHTML, page: true},
		{name: "websocket upgrade gets the page", method: "GET", host: "paths.example.com", target: "/app/x", client: "198.51.100.1",
			header: map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"}, status: 503, body: maintenanceHTML, page: true},
		{name: "basic auth visitor gets the page without credentials", method: "GET", host: "auth.example.com", target: "/", client: "198.51.100.1", status: 503, body: maintenanceHTML, page: true},
		{name: "basic auth page URL stays unreachable", method: "GET", host: "auth.example.com", target: proxymodel.ErrorPageURI, client: "198.51.100.1", status: 404},
		{name: "basic auth still guards the allowed client", method: "GET", host: "auth.example.com", target: "/", client: "203.0.113.7", status: 401},
		{name: "basic auth allowed client with credentials reaches the upstream", method: "GET", host: "auth.example.com", target: "/", client: "203.0.113.7",
			header: map[string]string{"Authorization": "Basic YWxpY2U6czNjcmV0"}, status: 410, body: "backend"},
		{name: "without a page file still 503", method: "GET", host: "nopage.example.com", target: "/", client: "198.51.100.1", status: 503},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, header, body := send(tt.method, tt.host, tt.target, tt.client, tt.header)
			if status != tt.status || (tt.body != "" && body != tt.body) {
				logs, _ := exec.CommandContext(ctx, "docker", "logs", container).CombinedOutput()
				t.Fatalf("%s %s%s from %s = %d %q, want %d %q\n%s", tt.method, tt.host, tt.target, tt.client, status, body, tt.status, tt.body, logs)
			}
			if tt.status != 503 && strings.Contains(body, "nurproxy-maintenance") {
				t.Fatalf("client outside maintenance got the maintenance page")
			}
			if !tt.page {
				return
			}
			if header.Get("Retry-After") != retryAfter || header.Get("Cache-Control") != "no-store" || header.Get("X-Frame-Options") != "DENY" {
				t.Errorf("maintenance headers = %v, want Retry-After %q, no-store and the route's X-Frame-Options", header, retryAfter)
			}
		})
	}
}

// maintenanceClient waits until the hop at addr answers and returns a
// request function that names the virtual host and the client address.
func maintenanceClient(t *testing.T, addr string) func(method, host, target, client string, header map[string]string) (int, http.Header, string) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	send := func(method, host, target, from string, header map[string]string) (int, http.Header, string) {
		req, err := http.NewRequest(method, "http://"+addr+target, strings.NewReader(""))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("X-Test-Client", from)
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(body)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if status, _, _ := send("GET", "maint.example.com", "/", "203.0.113.7", nil); status != 0 {
			return send
		}
		if time.Now().After(deadline) {
			t.Fatal("proxy did not start serving")
		}
		time.Sleep(200 * time.Millisecond)
	}
}
