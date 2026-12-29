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
)

// errorPageHTML carries config syntax of every backend. It must reach the
// client byte for byte, which shows it never went through a config parser.
const errorPageHTML = "<!doctype html><p>nurproxy-down {env.HOME} {file./etc/hostname} $host ${HOME} \"; } %{REQUEST_URI}</p>\n"

// errorPageMainConf runs one upstream on 127.0.0.1:8081 that answers every
// request with its own 502. The %s is the vhost file to include.
const errorPageMainConf = `ServerRoot "/usr/local/apache2"
Listen 80
Listen 127.0.0.1:8081
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule alias_module modules/mod_alias.so
LoadModule headers_module modules/mod_headers.so
LoadModule rewrite_module modules/mod_rewrite.so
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
    ErrorDocument 502 "backend-own"
    RewriteEngine On
    RewriteRule ^ - [R=502,L]
</VirtualHost>
Include %s
`

// TestIntegration_httpdServesErrorPage renders routes with a custom error
// page, checks them with `httpd -t` and sends requests through a real httpd:
// an unreachable upstream gets the page with the original status, a catch-all
// rewrite does not proxy the page, and an error status the upstream sends
// itself passes through, and a client asking for the page URL itself gets
// 404. The server denies the file system by default, as
// Debian and RHEL do, so the page needs the vhost's own grant.
func TestIntegration_httpdServesErrorPage(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker not usable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	dir, err := os.MkdirTemp("", "apachegen-errorpage-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ref := &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest(errorPageHTML)}
	pagePath := filepath.Join(dir, proxymodel.ErrorPageFileName(ref.Digest))
	writeFile(t, pagePath, errorPageHTML)

	var vhosts strings.Builder
	for _, tc := range []struct {
		host      string
		port      int
		page      bool
		websocket bool
		path      proxymodel.PathRules
		paths     []proxymodel.PathRoute
	}{
		{host: "err.example.com", port: 8099, page: true},
		{host: "ws.example.com", port: 8099, page: true, websocket: true},
		{host: "strip.example.com", port: 8099, page: true, path: proxymodel.PathRules{StripPrefix: "/app"}},
		{host: "rewrite.example.com", port: 8099, page: true, path: proxymodel.PathRules{Rewrite: "/fixed"}},
		{host: "paths.example.com", port: 8081, page: true, paths: []proxymodel.PathRoute{
			{Match: proxymodel.PathMatchPrefix, Path: "/down", Upstream: proxymodel.Upstream{Addr: "127.0.0.1", Port: 8099}},
		}},
		{host: "own.example.com", port: 8081, page: true},
		{host: "plain.example.com", port: 8099},
	} {
		in := Input{Route: proxymodel.Route{
			Host:            tc.host,
			Upstream:        proxymodel.Upstream{Addr: "127.0.0.1", Port: tc.port},
			TLS:             proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff},
			WebSocket:       tc.websocket,
			Path:            tc.path,
			PathRoutes:      tc.paths,
			ResponseHeaders: map[string]string{"X-Frame-Options": "DENY"},
		}}
		if tc.page {
			in.Route.ErrorPage = ref
			in.ErrorPagePath = pagePath
		}
		res, err := Render(in)
		if err != nil {
			t.Fatal(err)
		}
		vhosts.WriteString(res.VHost + "\n")
	}
	writeFile(t, filepath.Join(dir, "vhosts.conf"), vhosts.String())
	conf := filepath.Join(dir, "httpd.conf")
	writeFile(t, conf, fmt.Sprintf(errorPageMainConf, filepath.Join(dir, "vhosts.conf")))

	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "-p", "127.0.0.1::80",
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
	addr := publishedAddr(ctx, t, container)

	get := waitForProxy(t, addr, "own.example.com")
	tests := []struct {
		host, target string
		status       int
		body         string
		noStore      bool
	}{
		{"err.example.com", "/", 503, errorPageHTML, true},
		{"err.example.com", "/deep/path?q=1", 503, errorPageHTML, true},
		{"ws.example.com", "/", 503, errorPageHTML, true},
		{"strip.example.com", "/app/x", 503, errorPageHTML, true},
		{"rewrite.example.com", "/x", 503, errorPageHTML, true},
		{"paths.example.com", "/down/x", 503, errorPageHTML, true},
		{"paths.example.com", "/", 502, "backend-own", false},
		{"own.example.com", "/", 502, "backend-own", false},
	}
	for _, tt := range tests {
		t.Run(tt.host+tt.target, func(t *testing.T) {
			status, header, body := get(tt.host, tt.target)
			if status != tt.status || body != tt.body {
				logs, _ := exec.CommandContext(ctx, "docker", "logs", container).CombinedOutput()
				t.Fatalf("GET %s%s = %d %q, want %d %q\n%s", tt.host, tt.target, status, body, tt.status, tt.body, logs)
			}
			if got := header.Get("Cache-Control") == "no-store"; got != tt.noStore {
				t.Errorf("Cache-Control = %q, want no-store: %v", header.Get("Cache-Control"), tt.noStore)
			}
			if tt.noStore && header.Get("X-Frame-Options") != "DENY" {
				t.Errorf("error page lost the route's response header: %v", header)
			}
		})
	}
	if _, _, body := get("plain.example.com", "/"); strings.Contains(body, "nurproxy-down") {
		t.Errorf("route without error page served it: %q", body)
	}
	// Like nginx's `internal`, the page URL is not reachable from outside:
	// a client asking for it gets 404, whatever the route's shape.
	for _, host := range []string{"err.example.com", "ws.example.com", "strip.example.com", "rewrite.example.com", "paths.example.com", "own.example.com"} {
		for _, target := range []string{proxymodel.ErrorPageURI, "/" + proxymodel.ErrorPageURI, proxymodel.ErrorPageURI + "/x", proxymodel.ErrorPageURI + "?q=1"} {
			status, _, body := get(host, target)
			if status != http.StatusNotFound || strings.Contains(body, "nurproxy-down") {
				t.Errorf("direct GET %s%s = %d %q, want 404 without the page", host, target, status, body)
			}
		}
	}
}

// publishedAddr returns the host address docker published the container's
// port 80 on.
func publishedAddr(ctx context.Context, t *testing.T, container string) string {
	t.Helper()
	out, err := exec.CommandContext(ctx, "docker", "port", container, "80/tcp").CombinedOutput()
	if err != nil {
		t.Fatalf("docker port: %v\n%s", err, out)
	}
	return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
}

// waitForProxy waits until the proxy at addr answers for host and returns a
// request function.
func waitForProxy(t *testing.T, addr, host string) func(host, target string) (int, http.Header, string) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	get := func(host, target string) (int, http.Header, string) {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+target, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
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
		if status, _, _ := get(host, "/"); status != 0 {
			return get
		}
		if time.Now().After(deadline) {
			t.Fatal("proxy did not start serving")
		}
		time.Sleep(200 * time.Millisecond)
	}
}
