//go:build integration

// Package clientip runs routes with Route.ClientIP through a real Caddy,
// nginx and httpd. Each proxy runs in an unprivileged container with the
// probe binary (testdata/probe) as its echo upstream and as the client:
// requests from 127.0.0.1 come from a trusted tunnel connector, requests from
// 127.0.0.2 are loopback but not trusted, and requests from the host arrive
// over the docker bridge. No network namespace or host network change is
// needed.
package clientip

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/apachegen"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/nginxgen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const (
	caddyImage = "caddy:2-alpine"
	nginxImage = "nginx:1.29-alpine"
	httpdImage = "httpd:2.4-alpine"

	blocked = "203.0.113.7"
	visitor = "198.51.100.9"
)

// testRoutes are the three hosts every proxy serves: a tunnel route that
// trusts loopback, a Cloudflare route that trusts only Cloudflare's networks
// (so loopback's header is ignored) and a route without ClientIP. All three
// block the same address.
func testRoutes() []proxymodel.Route {
	route := func(host string, source proxymodel.ClientIPSource) proxymodel.Route {
		r := proxymodel.Route{
			Host:        host,
			Upstream:    proxymodel.Upstream{Addr: "127.0.0.1", Port: 8081},
			TLS:         proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff},
			IPBlocklist: []string{blocked},
		}
		if source != "" {
			r.ClientIP = &proxymodel.ClientIP{Source: source}
		}
		return r
	}
	return []proxymodel.Route{
		route("tun.example.com", proxymodel.ClientIPSourceTunnel),
		route("cf.example.com", proxymodel.ClientIPSourceCloudflare),
		route("plain.example.com", ""),
	}
}

// probeCase is one request from inside the container.
type probeCase struct {
	host, header, src string
	status            int
	// seen is the address the upstream must get as X-Real-IP (Caddy,
	// nginx) or X-Forwarded-For (nginx, httpd). Empty for a 403.
	seen string
}

func probeCases() []probeCase {
	return []probeCase{
		// Trusted peer: the header decides, for the blocklist and upstream.
		{host: "tun.example.com", header: blocked, src: "127.0.0.1", status: 403},
		{host: "tun.example.com", header: visitor, src: "127.0.0.1", status: 200, seen: visitor},
		// Loopback, but not the trusted 127.0.0.1: the header is ignored.
		{host: "tun.example.com", header: blocked, src: "127.0.0.2", status: 200, seen: "127.0.0.2"},
		// The Cloudflare source does not trust loopback.
		{host: "cf.example.com", header: blocked, src: "127.0.0.1", status: 200, seen: "127.0.0.1"},
		// Without ClientIP nothing changes.
		{host: "plain.example.com", header: blocked, src: "127.0.0.1", status: 200, seen: "127.0.0.1"},
	}
}

func TestIntegration_clientIPCaddy(t *testing.T) {
	dir, probe := setup(t)
	routes := testRoutes()
	rendered := make([]json.RawMessage, 0, len(routes))
	for _, r := range routes {
		raw, err := caddygen.GenerateRoute(r)
		if err != nil {
			t.Fatal(err)
		}
		rendered = append(rendered, raw)
	}
	// Caddy trusts proxies per server, and an agent serves one source, so
	// the Cloudflare route gets its own server on :81 (caddygen.ServerClientIP).
	server := func(listen string, idx ...int) map[string]any {
		var rs []proxymodel.Route
		var raws []json.RawMessage
		for _, i := range idx {
			rs = append(rs, routes[i])
			raws = append(raws, rendered[i])
		}
		cfg := caddygen.GenerateServerClientIP(rs)
		return map[string]any{
			"listen":            []string{listen},
			"routes":            raws,
			"automatic_https":   map[string]any{"disable": true},
			"trusted_proxies":   cfg.TrustedProxies,
			"client_ip_headers": cfg.ClientIPHeaders,
		}
	}
	servers := map[string]any{"tunnel": server(":80", 0, 2), "cloudflare": server(":81", 1)}
	config, err := json.MarshalIndent(map[string]any{"apps": map[string]any{"http": map[string]any{"servers": servers}}}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "caddy.json"), string(config))

	c := startContainer(t, caddyImage, dir)
	c.exec(t, "caddy validate", "caddy", "validate", "--config", "/conf/caddy.json")
	c.execDetached(t, "caddy", "run", "--config", "/conf/caddy.json")
	c.execDetached(t, probe, "serve", "127.0.0.1:8081")
	run(t, c, "caddy", map[string]string{"cf.example.com": "http://127.0.0.1:81/"}, func(body string, pc probeCase) bool { return strings.Contains(body, "xri="+pc.seen+" ") })
}

func TestIntegration_clientIPNginx(t *testing.T) {
	dir, probe := setup(t)
	var conf strings.Builder
	conf.WriteString("events {}\nhttp {\n")
	for _, r := range testRoutes() {
		res, err := nginxgen.Render(nginxgen.Input{Route: r})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Warnings) != 0 {
			t.Fatalf("warnings: %v", res.Warnings)
		}
		conf.WriteString(res.Server)
	}
	conf.WriteString("}\n")
	writeFile(t, filepath.Join(dir, "nginx.conf"), conf.String())

	c := startContainer(t, nginxImage, dir)
	c.exec(t, "nginx -t", "nginx", "-t", "-c", "/conf/nginx.conf")
	c.execDetached(t, "nginx", "-c", "/conf/nginx.conf", "-g", "daemon off;")
	c.execDetached(t, probe, "serve", "127.0.0.1:8081")
	run(t, c, "nginx", nil, func(body string, pc probeCase) bool {
		return strings.Contains(body, "xri="+pc.seen+" ") && strings.HasSuffix(body, "xff="+pc.seen)
	})
}

// httpdMainConf loads mod_remoteip and what the rendered vhosts need. The %s
// is the vhost file.
const httpdMainConf = `ServerRoot "/usr/local/apache2"
Listen 80
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_host_module modules/mod_authz_host.so
LoadModule headers_module modules/mod_headers.so
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so
LoadModule remoteip_module modules/mod_remoteip.so
User daemon
Group daemon
ServerName localhost
ErrorLog /proc/self/fd/2
Include %s
`

func TestIntegration_clientIPHttpd(t *testing.T) {
	dir, probe := setup(t)
	var vhosts strings.Builder
	for _, r := range testRoutes() {
		res, err := apachegen.Render(apachegen.Input{Route: r})
		if err != nil {
			t.Fatal(err)
		}
		vhosts.WriteString(res.VHost + "\n")
	}
	writeFile(t, filepath.Join(dir, "vhosts.conf"), vhosts.String())
	writeFile(t, filepath.Join(dir, "httpd.conf"), fmt.Sprintf(httpdMainConf, "/conf/vhosts.conf"))
	// The same vhosts without mod_remoteip: <IfModule> keeps them valid.
	writeFile(t, filepath.Join(dir, "httpd-noremoteip.conf"), strings.Replace(fmt.Sprintf(httpdMainConf, "/conf/vhosts.conf"), "LoadModule remoteip_module modules/mod_remoteip.so\n", "", 1))

	c := startContainer(t, httpdImage, dir)
	c.exec(t, "httpd -t without mod_remoteip", "httpd", "-t", "-f", "/conf/httpd-noremoteip.conf")
	c.exec(t, "httpd -t", "httpd", "-t", "-f", "/conf/httpd.conf")
	c.execDetached(t, "httpd-foreground", "-f", "/conf/httpd.conf")
	c.execDetached(t, probe, "serve", "127.0.0.1:8081")
	run(t, c, "httpd", nil, func(body string, pc probeCase) bool { return strings.HasSuffix(body, "xff="+pc.seen) })
}

// run sends the probe cases from inside the container and one request from
// the host over the docker bridge, which must never be treated as trusted.
// urls overrides http://127.0.0.1/ for a host.
func run(t *testing.T, c container, name string, urls map[string]string, sawVisitor func(body string, pc probeCase) bool) {
	t.Helper()
	probe := "/conf/probe"
	waitFor(t, func() bool {
		out, err := c.output(probe, "get", "http://127.0.0.1/", "plain.example.com", "", "127.0.0.1")
		return err == nil && strings.HasPrefix(out, "200 ")
	}, c)
	for _, pc := range probeCases() {
		t.Run(fmt.Sprintf("%s/%s from %s with %s", name, pc.host, pc.src, pc.header), func(t *testing.T) {
			url := "http://127.0.0.1/"
			if u, ok := urls[pc.host]; ok {
				url = u
			}
			out, err := c.output(probe, "get", url, pc.host, pc.header, pc.src)
			if err != nil {
				t.Fatalf("probe: %v\n%s", err, out)
			}
			status, body, _ := strings.Cut(out, " ")
			if status != fmt.Sprint(pc.status) {
				t.Fatalf("status %s, want %d (body %q)", status, pc.status, body)
			}
			if pc.seen != "" && !sawVisitor(body, pc) {
				t.Fatalf("upstream saw %q, want %s", body, pc.seen)
			}
		})
	}
	t.Run(name+"/tun.example.com from the docker bridge", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://"+c.addr+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "tun.example.com"
		req.Header.Set("CF-Connecting-IP", blocked)
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || strings.Contains(string(body), blocked) {
			t.Fatalf("bridge request with a forged header = %d %q, want 200 without the header address", resp.StatusCode, body)
		}
	})
}

// setup builds the probe for the container's platform into a fresh,
// world-readable directory and returns the directory and the probe's path
// inside the container.
func setup(t *testing.T) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker not usable: %v", err)
	}
	dir, err := os.MkdirTemp("", "clientip-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", filepath.Join(dir, "probe"), "./testdata/probe")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the probe: %v\n%s", err, out)
	}
	return dir, "/conf/probe"
}

type container struct {
	id   string
	addr string
}

func startContainer(t *testing.T, image, dir string) container {
	t.Helper()
	out, err := exec.Command("docker", "run", "-d", "--rm", "-p", "127.0.0.1::80",
		"-v", dir+":/conf:ro", "--entrypoint", "sleep", image, "300").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	c := container{id: strings.TrimSpace(string(out))}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", c.id).Run() })
	port, err := exec.Command("docker", "port", c.id, "80/tcp").CombinedOutput()
	if err != nil {
		t.Fatalf("docker port: %v\n%s", err, port)
	}
	c.addr = strings.TrimSpace(strings.SplitN(string(port), "\n", 2)[0])
	return c
}

func (c container) exec(t *testing.T, what string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", append([]string{"exec", c.id}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", what, err, out)
	}
}

func (c container) execDetached(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("docker", append([]string{"exec", "-d", c.id}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("docker exec -d %v: %v\n%s", args, err, out)
	}
}

func (c container) output(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", append([]string{"exec", c.id}, args...)...).CombinedOutput()
	return string(out), err
}

func waitFor(t *testing.T, ready func() bool, c container) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			logs, _ := exec.Command("docker", "logs", c.id).CombinedOutput()
			t.Fatalf("proxy did not start serving\n%s", logs)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
