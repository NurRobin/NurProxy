//go:build integration

package nginxgen

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// maintenanceHTML carries config syntax like errorPageHTML, so a byte-exact
// body shows the page never went through a config parser.
const maintenanceHTML = "<!doctype html><p>nurproxy-maintenance $host ${HOME} \"; } %{REQUEST_URI}</p>\n"

// maintenanceHop is a hand-written server in front of the rendered vhosts:
// it forwards to them from loopback with the visitor address a request names
// in X-Test-Client, which the routes' tunnel ClientIP trusts. That lets the
// test pick every client address, the way realip sees a real visitor's.
const maintenanceHop = `server {
    listen 8090;
    location / {
        proxy_pass http://127.0.0.1:80;
        proxy_set_header Host $http_x_test_host;
        proxy_set_header CF-Connecting-IP $http_x_test_client;
    }
}
server {
    listen 127.0.0.1:8081;
    location / { return 200 "backend"; }
}
`

// TestIntegration_nginxServesMaintenance renders routes in maintenance,
// checks them with `nginx -t` and sends requests through a real nginx: a
// client outside the allow list gets 503 with the page, Retry-After and
// no-store whatever its method or conditional headers, an allowed client
// reaches the upstream, and the route's IP rules still answer 403 first.
func TestIntegration_nginxServesMaintenance(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker not usable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	digest := proxymodel.ErrorPageDigest(maintenanceHTML)
	if err := os.WriteFile(filepath.Join(dir, proxymodel.ErrorPageFileName(digest)), []byte(maintenanceHTML), 0o644); err != nil {
		t.Fatal(err)
	}
	pagePath := "/conf/" + proxymodel.ErrorPageFileName(digest)
	if err := os.WriteFile(filepath.Join(dir, "auth.htpasswd"), []byte("alice:{PLAIN}s3cret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const retryAfter = "Thu, 24 Dec 2026 06:00:00 GMT"

	var conf strings.Builder
	conf.WriteString("events {}\nhttp {\n")
	conf.WriteString(maintenanceHop)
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
			r.IPAllowlist = []string{"198.51.100.0/24"}
			r.Maintenance.Allow = []string{"198.51.100.7"}
		}},
		{host: "paths.example.com", page: true, route: func(r *proxymodel.Route) {
			r.Path = proxymodel.PathRules{StripPrefix: "/app"}
			r.PathRoutes = []proxymodel.PathRoute{{Match: proxymodel.PathMatchPrefix, Path: "/api", StripPrefix: true, Upstream: proxymodel.Upstream{Addr: "127.0.0.1", Port: 8081}}}
		}},
		{host: "nopage.example.com"},
		// The maintenance 503 fires before the access phase; the page must
		// still come without credentials, not as a 401.
		{host: "auth.example.com", page: true, route: func(r *proxymodel.Route) {
			r.BasicAuth = &proxymodel.BasicAuth{Username: "alice", PasswordHash: "$2a$10$x"}
			r.Maintenance.Allow = []string{"203.0.113.7"}
		}},
		// The maintenance 503 fires before limit_req; a busy client must
		// keep getting the page, not nginx's own 503.
		{host: "limited.example.com", page: true, route: func(r *proxymodel.Route) {
			r.RateLimit = proxymodel.RateLimit{RequestsPerSecond: 1}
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
		in := Input{Route: route, ErrorPagePath: "/conf/does-not-exist.html"}
		if tc.page {
			in.MaintenancePagePath = pagePath
		}
		if route.BasicAuth != nil {
			in.AuthFile = "/conf/auth.htpasswd"
		}
		res, err := Render(in)
		if err != nil {
			t.Fatal(err)
		}
		conf.WriteString(res.HTTPPreamble)
		conf.WriteString(res.Server)
	}
	conf.WriteString("}\n")
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "-p", "127.0.0.1::8090",
		"-v", dir+":/conf:ro", "--entrypoint", "sleep", nginxImage, "300").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	container := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", container).Run() })

	if out, err := exec.CommandContext(ctx, "docker", "exec", container, "nginx", "-t", "-c", "/conf/nginx.conf").CombinedOutput(); err != nil {
		t.Fatalf("nginx -t: %v\n%s\n--- config ---\n%s", err, out, conf.String())
	} else if strings.Contains(string(out), "[warn]") {
		t.Fatalf("nginx -t warned:\n%s\n--- config ---\n%s", out, conf.String())
	}
	if out, err := exec.CommandContext(ctx, "docker", "exec", "-d", container, "nginx", "-c", "/conf/nginx.conf", "-g", "daemon off;").CombinedOutput(); err != nil {
		t.Fatalf("starting nginx: %v\n%s", err, out)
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
		{name: "allowed address reaches the upstream", method: "GET", host: "maint.example.com", target: "/", client: "203.0.113.7", status: 200, body: "backend"},
		{name: "allowed range reaches the upstream", method: "GET", host: "maint.example.com", target: "/", client: "2001:db8::42", status: 200, body: "backend"},
		{name: "blocklist answers 403 first", method: "GET", host: "maint.example.com", target: "/", client: "203.0.113.66", status: 403},
		{name: "page location stays internal", method: "GET", host: "maint.example.com", target: proxymodel.ErrorPageURI, client: "203.0.113.7", status: 404},
		{name: "outside the IP allowlist answers 403", method: "GET", host: "allowonly.example.com", target: "/", client: "192.0.2.1", status: 403},
		{name: "inside the IP allowlist gets the page", method: "GET", host: "allowonly.example.com", target: "/", client: "198.51.100.5", status: 503, body: maintenanceHTML, page: true},
		{name: "allowed inside the IP allowlist reaches the upstream", method: "GET", host: "allowonly.example.com", target: "/", client: "198.51.100.7", status: 200, body: "backend"},
		{name: "path route gets the page", method: "GET", host: "paths.example.com", target: "/api/x", client: "198.51.100.1", status: 503, body: maintenanceHTML, page: true},
		{name: "stripped default gets the page", method: "GET", host: "paths.example.com", target: "/app/x", client: "198.51.100.1", status: 503, body: maintenanceHTML, page: true},
		{name: "basic auth visitor gets the page without credentials", method: "GET", host: "auth.example.com", target: "/", client: "198.51.100.1", status: 503, body: maintenanceHTML, page: true},
		{name: "basic auth still guards the allowed client", method: "GET", host: "auth.example.com", target: "/", client: "203.0.113.7", status: 401},
		{name: "basic auth allowed client with credentials reaches the upstream", method: "GET", host: "auth.example.com", target: "/", client: "203.0.113.7",
			header: map[string]string{"Authorization": "Basic YWxpY2U6czNjcmV0"}, status: 200, body: "backend"},
		{name: "without a page file still 503", method: "GET", host: "nopage.example.com", target: "/", client: "198.51.100.1", status: 503},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, header, body := send(tt.method, tt.host, tt.target, tt.client, tt.header)
			if status != tt.status || (tt.body != "" && body != tt.body) {
				t.Fatalf("%s %s%s from %s = %d %q, want %d %q", tt.method, tt.host, tt.target, tt.client, status, body, tt.status, tt.body)
			}
			if tt.status == 200 && strings.Contains(body, "nurproxy-maintenance") {
				t.Fatalf("allowed client got the maintenance page")
			}
			if !tt.page {
				return
			}
			if header.Get("Retry-After") != retryAfter || header.Get("Cache-Control") != "no-store" || header.Get("X-Frame-Options") != "DENY" {
				t.Errorf("maintenance headers = %v, want Retry-After %q, no-store and the route's X-Frame-Options", header, retryAfter)
			}
		})
	}

	// More requests than rate (1/s) plus burst (1) from one client: every
	// one still gets the page with its headers.
	t.Run("rate limit does not take the page away", func(t *testing.T) {
		for i := range 6 {
			status, header, body := send("GET", "limited.example.com", "/", "198.51.100.9", nil)
			if status != 503 || body != maintenanceHTML || header.Get("Retry-After") != retryAfter || header.Get("Cache-Control") != "no-store" {
				t.Fatalf("request %d = %d %q %v, want 503 with the maintenance page, Retry-After and no-store", i+1, status, body, header)
			}
		}
	})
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
		req.Header.Set("X-Test-Host", host)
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
