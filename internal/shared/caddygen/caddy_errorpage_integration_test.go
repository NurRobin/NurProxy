//go:build integration

package caddygen

import (
	"context"
	"encoding/json"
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

// TestIntegration_caddyServesErrorPage loads routes with a custom error page
// into a real Caddy: an unreachable upstream gets the page with the original
// status, and an error status the upstream sends itself passes through.
func TestIntegration_caddyServesErrorPage(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(dir, "errorpage-err.example.com.html"), []byte(errorPageHTML), 0o644); err != nil {
		t.Fatal(err)
	}
	ref := &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest(errorPageHTML)}
	opts := RouteOptions{ErrorPagePath: "/conf/errorpage-err.example.com.html"}

	var rendered []json.RawMessage
	for _, tc := range []struct {
		host  string
		port  int
		page  bool
		path  proxymodel.PathRules
		paths []proxymodel.PathRoute
	}{
		{host: "err.example.com", port: 8099, page: true},
		{host: "strip.example.com", port: 8099, page: true, path: proxymodel.PathRules{StripPrefix: "/app"}},
		{host: "paths.example.com", port: 8081, page: true, paths: []proxymodel.PathRoute{
			{Match: proxymodel.PathMatchPrefix, Path: "/down", Upstream: proxymodel.Upstream{Addr: "127.0.0.1", Port: 8099}},
		}},
		{host: "own.example.com", port: 8081, page: true},
		{host: "plain.example.com", port: 8099},
	} {
		r := proxymodel.Route{
			Host:            tc.host,
			Upstream:        proxymodel.Upstream{Addr: "127.0.0.1", Port: tc.port},
			TLS:             proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff},
			Path:            tc.path,
			PathRoutes:      tc.paths,
			ResponseHeaders: map[string]string{"X-Frame-Options": "DENY"},
		}
		if tc.page {
			r.ErrorPage = ref
		}
		raw, err := GenerateRouteWith(r, opts)
		if err != nil {
			t.Fatal(err)
		}
		rendered = append(rendered, raw)
	}
	servers := map[string]any{
		"proxy": map[string]any{
			"listen":          []string{":80"},
			"routes":          rendered,
			"automatic_https": map[string]any{"disable": true},
		},
		"own": map[string]any{
			"listen": []string{"127.0.0.1:8081"},
			"routes": []any{map[string]any{"handle": []any{map[string]any{
				"handler": "static_response", "status_code": 502, "body": "backend-own",
			}}}},
			"automatic_https": map[string]any{"disable": true},
		},
	}
	config, err := json.MarshalIndent(map[string]any{"apps": map[string]any{"http": map[string]any{"servers": servers}}}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "caddy.json"), config, 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "-p", "127.0.0.1::80",
		"-v", dir+":/conf:ro", caddyImage, "caddy", "run", "--config", "/conf/caddy.json").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	container := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", container).Run() })
	if out, err := exec.CommandContext(ctx, "docker", "exec", container, "caddy", "validate", "--config", "/conf/caddy.json").CombinedOutput(); err != nil {
		t.Fatalf("caddy validate: %v\n%s\n--- config ---\n%s", err, out, config)
	}
	addr := publishedAddr(ctx, t, container)

	get := waitForProxy(t, addr, "own.example.com")
	tests := []struct {
		host, target string
		status       int
		body         string
		noStore      bool
	}{
		{"err.example.com", "/", 502, errorPageHTML, true},
		{"err.example.com", "/deep/path?q=1", 502, errorPageHTML, true},
		{"strip.example.com", "/app/x", 502, errorPageHTML, true},
		{"paths.example.com", "/down/x", 502, errorPageHTML, true},
		{"paths.example.com", "/", 502, "backend-own", false},
		{"own.example.com", "/", 502, "backend-own", false},
	}
	for _, tt := range tests {
		t.Run(tt.host+tt.target, func(t *testing.T) {
			status, header, body := get(tt.host, tt.target)
			if status != tt.status || body != tt.body {
				t.Fatalf("GET %s%s = %d %q, want %d %q", tt.host, tt.target, status, body, tt.status, tt.body)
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
