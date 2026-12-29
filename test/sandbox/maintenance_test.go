//go:build sandbox

package sandbox

import (
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestSandboxMaintenance runs a real Caddy behind a live agent (REQ-775): a
// domain in maintenance answers every request, whatever its method or
// conditional headers, with 503, Retry-After and the standard maintenance
// page; once loopback is in the allow list the request reaches the upstream
// again. It skips without a caddy binary.
func TestSandboxMaintenance(t *testing.T) {
	caddyBin := sandboxCaddy()
	if caddyBin == "" {
		t.Skip("live sandbox needs a real caddy binary (set NP_SANDBOX_CADDY or put caddy on PATH)")
	}
	bin := buildBinaries(t, repoRoot(t))
	dataRoot := t.TempDir()
	caddyDir := filepath.Join(dataRoot, "caddy-bin")
	if err := os.MkdirAll(caddyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(caddyBin, filepath.Join(caddyDir, "caddy")); err != nil {
		t.Fatalf("link caddy: %v", err)
	}

	upstreamAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	upstream := startProcess(t, bin.upstream, []string{"-listen", upstreamAddr, "-name", "maint-app"})
	t.Cleanup(upstream.stop)
	waitFor(t, 10*time.Second, func() bool { return httpOK("http://" + upstreamAddr + "/") })

	stack := startDryOrchestrator(t, bin, dataRoot)
	httpPort, httpsPort, adminPort := freePort(t), freePort(t), freePort(t)
	agentDataDir := filepath.Join(dataRoot, "agent-maint")
	env := append([]string{"PATH=" + caddyDir + string(os.PathListSeparator) + os.Getenv("PATH")}, caddyStateEnv(filepath.Join(dataRoot, "caddy-state"))...)
	agent := startProcess(t, bin.agent, []string{
		"-orchestrator", stack.base,
		"-fqdn", "edge-maint.sandbox.test",
		"-api-port", fmt.Sprintf("%d", freePort(t)),
		"-data-dir", agentDataDir,
		"-caddy-admin-port", fmt.Sprintf("%d", adminPort),
		"-caddy-http-port", fmt.Sprintf("%d", httpPort),
		"-caddy-https-port", fmt.Sprintf("%d", httpsPort),
		"-caddy-listen-host", "127.0.0.1",
	}, env...)
	t.Cleanup(func() {
		agent.terminate(15 * time.Second)
		stopCaddy(adminPort)
	})
	t.Cleanup(func() {
		if t.Failed() || os.Getenv("NP_SANDBOX_LOGS") == "1" {
			t.Logf("agent log tail:\n%s", agent.logTail(6000))
		}
	})

	agentID := stack.adoptAgent(t, "edge-maint.sandbox.test", "edge-maint")
	var server struct {
		ID string `json:"id"`
	}
	host, port, _ := net.SplitHostPort(upstreamAddr)
	stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "maint-app", "address": host}, &server)
	var dom struct {
		ID int64 `json:"id"`
	}
	stack.api.post("/api/v1/domains", map[string]any{
		"subdomain": "maint", "zone_id": stack.zone.ID, "server_id": server.ID,
		"port": mustAtoi(t, port), "ssl_mode": "central",
	}, &dom)

	const fqdn = "maint.sandbox.test"
	var stored string
	waitFor(t, 90*time.Second, func() bool {
		stored = findFile(agentDataDir, fqdn+".crt")
		return stored != ""
	})
	storedPEM, err := os.ReadFile(stored)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(storedPEM) {
		t.Fatalf("installed cert %s is not PEM", stored)
	}
	cli, _ := loopbackHTTPSClient(fmt.Sprintf("127.0.0.1:%d", httpsPort), fqdn, roots)
	base := fmt.Sprintf("https://%s:%d", fqdn, httpsPort)

	type answer struct {
		status int
		body   string
		header http.Header
	}
	send := func(method, path string, header map[string]string) (answer, error) {
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("form=1")
		}
		req, err := http.NewRequest(method, base+path, body)
		if err != nil {
			return answer{}, err
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := cli.Do(req)
		if err != nil {
			return answer{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return answer{resp.StatusCode, string(b), resp.Header}, err
	}
	reachesUpstream := func() bool {
		a, err := send(http.MethodGet, "/", nil)
		return err == nil && a.status == http.StatusOK && strings.Contains(a.body, upstreamMarker)
	}
	waitFor(t, 60*time.Second, reachesUpstream)

	// Maintenance on, with an end time and nobody let through.
	until := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	maintPath := fmt.Sprintf("/api/v1/domains/%d/maintenance", dom.ID)
	stack.api.put(maintPath, map[string]any{"enabled": true, "until": until.Format(time.RFC3339)}, nil)

	page := errorpage.DefaultMaintenance()
	pageFile := filepath.Join(agentDataDir, proxy.BuiltinErrorPageDirName, proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest(page)))
	waitFor(t, 60*time.Second, func() bool {
		a, err := send(http.MethodGet, "/", nil)
		return err == nil && a.status == http.StatusServiceUnavailable
	})
	if fileContent(pageFile) != page {
		t.Fatalf("maintenance page file %s does not hold the standard page", pageFile)
	}
	wantRetry := proxymodel.RetryAfterValue(until)
	for _, tc := range []struct {
		name, method, path string
		header             map[string]string
	}{
		{"get", http.MethodGet, "/", nil},
		{"deep path", http.MethodGet, "/deep/path?q=1", nil},
		{"post", http.MethodPost, "/submit", nil},
		{"if-none-match", http.MethodGet, "/", map[string]string{"If-None-Match": "*"}},
		{"range", http.MethodGet, "/", map[string]string{"Range": "bytes=0-3"}},
	} {
		a, err := send(tc.method, tc.path, tc.header)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if a.status != http.StatusServiceUnavailable || a.body != page {
			t.Errorf("%s: answered %d with %d bytes (%q…), want 503 with the standard maintenance page", tc.name, a.status, len(a.body), truncate(a.body, 80))
		}
		if got := a.header.Get("Retry-After"); got != wantRetry {
			t.Errorf("%s: Retry-After = %q, want %q", tc.name, got, wantRetry)
		}
		if got := a.header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", tc.name, got)
		}
	}

	// Loopback in the allow list reaches the upstream again.
	stack.api.put(maintPath, map[string]any{"allow": []string{"127.0.0.1", "::1"}}, nil)
	waitFor(t, 60*time.Second, reachesUpstream)

	// The page is a file: the live Caddy config only names it.
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/config/", adminPort))
	if err != nil {
		t.Fatalf("read caddy config: %v", err)
	}
	config, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(config), filepath.Base(pageFile)) || strings.Contains(string(config), "<html") {
		t.Fatalf("caddy config inlines the maintenance page or misses its file:\n%s", config)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// enableExistingNginxMaintenance puts a domain of the existing-mode nginx
// agent in maintenance (REQ-775) and waits for its vhost at vhostPath: the
// standard maintenance page as a file in the page subdirectory of
// configDir, served in the error page's place with Retry-After, the geo
// block that lets allowed only through, and the 503 in every location. The
// caller runs `nginx -t` over the result and calls the returned function to
// switch maintenance off again, which waits until the vhost proxies again.
func enableExistingNginxMaintenance(t *testing.T, api *apiClient, agentID string, domainID int, vhostPath, configDir string) func() {
	t.Helper()
	waitFor(t, 30*time.Second, func() bool {
		var agents []struct {
			ID   string `json:"id"`
			Caps struct {
				Maintenance bool `json:"maintenance"`
			} `json:"proxy_capabilities"`
		}
		api.get("/api/v1/agents", &agents)
		for _, a := range agents {
			if a.ID == agentID {
				return a.Caps.Maintenance
			}
		}
		return false
	})
	until := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	maintPath := fmt.Sprintf("/api/v1/domains/%d/maintenance", domainID)
	api.put(maintPath, map[string]any{"enabled": true, "until": until.Format(time.RFC3339), "allow": []string{"203.0.113.7"}}, nil)

	page := errorpage.DefaultMaintenance()
	pageFile := filepath.Join(configDir, proxy.ExistingErrorPageDirName, proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest(page)))
	want := []string{
		"geo $nurproxy_maintenance_",
		"    203.0.113.7/32 0;\n",
		"            return 503;\n",
		"error_page 502 503 504 " + proxymodel.ErrorPageURI + ";",
		"alias " + pageFile + ";",
		fmt.Sprintf("add_header Retry-After %q always;", proxymodel.RetryAfterValue(until)),
	}
	waitFor(t, 75*time.Second, func() bool {
		content := fileContent(vhostPath)
		for _, w := range want {
			if !strings.Contains(content, w) {
				return false
			}
		}
		return fileContent(pageFile) == page
	})
	if content := fileContent(vhostPath); strings.Contains(content, "<html") {
		t.Fatalf("vhost inlines the maintenance page:\n%s", content)
	}
	return func() {
		t.Helper()
		api.put(maintPath, map[string]any{"enabled": false}, nil)
		waitFor(t, 75*time.Second, func() bool {
			content := fileContent(vhostPath)
			return content != "" && !strings.Contains(content, "return 503;") && !strings.Contains(content, "geo $")
		})
	}
}
