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
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// errorPageHTML carries what Caddy would expand if the page ever reached its
// config ({env.*}, {file.*}) and what nginx or Apache would read as syntax.
// The response must carry it byte for byte.
const errorPageHTML = `<!doctype html><title>down</title><p>sandbox-error-page {env.HOME} {file./etc/hostname} $host ${X} "; }</p>`

// domainErrorPageHTML is the own page of the second domain (AC-768.2): it
// replaces the global page there and nowhere else.
const domainErrorPageHTML = `<!doctype html><title>own</title><p>sandbox-domain-page {env.HOME} $host</p>`

// TestSandboxErrorPageLive runs a real Caddy behind a live agent: with the
// global error page on, a request to a stopped backend gets the custom page
// with status 502, while a 502 the backend sends itself passes through
// unchanged. A second domain with its own page gets that page instead of the
// global one until its page is removed. It skips without a caddy binary.
func TestSandboxErrorPageLive(t *testing.T) {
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
	upstream := startProcess(t, bin.upstream, []string{"-listen", upstreamAddr, "-name", "page-app"})
	t.Cleanup(upstream.stop)
	waitFor(t, 10*time.Second, func() bool { return httpOK("http://" + upstreamAddr + "/") })

	stack := startDryOrchestrator(t, bin, dataRoot)
	httpPort, httpsPort, adminPort := freePort(t), freePort(t), freePort(t)
	agentDataDir := filepath.Join(dataRoot, "agent-page")
	env := append([]string{"PATH=" + caddyDir + string(os.PathListSeparator) + os.Getenv("PATH")}, caddyStateEnv(filepath.Join(dataRoot, "caddy-state"))...)
	agent := startProcess(t, bin.agent, []string{
		"-orchestrator", stack.base,
		"-fqdn", "edge-page.sandbox.test",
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

	agentID := stack.adoptAgent(t, "edge-page.sandbox.test", "edge-page")
	var server struct {
		ID string `json:"id"`
	}
	host, port, _ := net.SplitHostPort(upstreamAddr)
	stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "page-app", "address": host}, &server)
	stack.api.post("/api/v1/domains", map[string]any{
		"subdomain": "page", "zone_id": stack.zone.ID, "server_id": server.ID,
		"port": mustAtoi(t, port), "ssl_mode": "central",
	}, nil)
	var ownDomain struct {
		ID int64 `json:"id"`
	}
	stack.api.post("/api/v1/domains", map[string]any{
		"subdomain": "own-page", "zone_id": stack.zone.ID, "server_id": server.ID,
		"port": mustAtoi(t, port), "ssl_mode": "central",
	}, &ownDomain)
	stack.api.put("/api/v1/settings/error-page", map[string]any{"enabled": true, "mode": "custom", "html": errorPageHTML}, nil)
	ownPagePath := fmt.Sprintf("/api/v1/domains/%d/error-page", ownDomain.ID)
	stack.api.put(ownPagePath, map[string]any{"html": domainErrorPageHTML}, nil)

	const fqdn = "page.sandbox.test"
	const ownFQDN = "own-page.sandbox.test"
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
	var ownStored string
	waitFor(t, 90*time.Second, func() bool {
		ownStored = findFile(agentDataDir, ownFQDN+".crt")
		return ownStored != ""
	})
	ownPEM, err := os.ReadFile(ownStored)
	if err != nil {
		t.Fatal(err)
	}
	if !roots.AppendCertsFromPEM(ownPEM) {
		t.Fatalf("installed cert %s is not PEM", ownStored)
	}
	cli, _ := loopbackHTTPSClient(fmt.Sprintf("127.0.0.1:%d", httpsPort), fqdn, roots)
	ownCli, _ := loopbackHTTPSClient(fmt.Sprintf("127.0.0.1:%d", httpsPort), ownFQDN, roots)
	base := fmt.Sprintf("https://%s:%d", fqdn, httpsPort)
	ownBase := fmt.Sprintf("https://%s:%d", ownFQDN, httpsPort)

	type answer struct {
		status int
		body   string
		header http.Header
	}
	fetchFrom := func(c *http.Client, url string) (answer, error) {
		resp, err := c.Get(url)
		if err != nil {
			return answer{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return answer{resp.StatusCode, string(b), resp.Header}, err
	}
	fetch := func(path string) (answer, error) { return fetchFrom(cli, base+path) }
	fetchOwn := func(path string) (answer, error) { return fetchFrom(ownCli, ownBase+path) }

	// The page file is on disk before the backend goes away.
	pageDir := filepath.Join(agentDataDir, proxy.BuiltinErrorPageDirName)
	pageFile := filepath.Join(pageDir, proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest(errorPageHTML)))
	ownPageFile := filepath.Join(pageDir, proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest(domainErrorPageHTML)))
	waitFor(t, 90*time.Second, func() bool { return fileContent(pageFile) == errorPageHTML })
	waitFor(t, 90*time.Second, func() bool { return fileContent(ownPageFile) == domainErrorPageHTML })
	waitFor(t, 60*time.Second, func() bool {
		a, err := fetchOwn("/")
		return err == nil && a.status == http.StatusOK && strings.Contains(a.body, upstreamMarker)
	})
	waitFor(t, 60*time.Second, func() bool {
		a, err := fetch("/")
		return err == nil && a.status == http.StatusOK && strings.Contains(a.body, upstreamMarker)
	})

	// The backend's own 502 is passed through unchanged.
	own, err := fetch("/status/502")
	if err != nil {
		t.Fatal(err)
	}
	if own.status != http.StatusBadGateway || !strings.Contains(own.body, "own-502") || strings.Contains(own.body, "sandbox-error-page") {
		t.Fatalf("backend's own 502 was replaced: status %d body %q", own.status, own.body)
	}

	// Backend down: Caddy answers 502 with the custom page, verbatim.
	upstream.stop()
	var down answer
	waitFor(t, 30*time.Second, func() bool {
		down, err = fetch("/anything")
		return err == nil && down.status == http.StatusBadGateway
	})
	if down.body != errorPageHTML {
		t.Fatalf("stopped backend answered %d with %q, want the custom page verbatim", down.status, down.body)
	}
	if cc := down.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("error page Cache-Control = %q, want no-store", cc)
	}

	// The domain with its own page shows that page, not the global one.
	ownDown, err := fetchOwn("/anything")
	if err != nil {
		t.Fatal(err)
	}
	if ownDown.status != http.StatusBadGateway || ownDown.body != domainErrorPageHTML {
		t.Fatalf("domain with its own page answered %d with %q, want its own page verbatim", ownDown.status, ownDown.body)
	}

	// Removing the domain's page brings the global page back there, and the
	// unused page file goes once that push is live.
	stack.api.put(ownPagePath, map[string]any{"html": nil}, nil)
	waitFor(t, 60*time.Second, func() bool {
		a, err := fetchOwn("/anything")
		return err == nil && a.status == http.StatusBadGateway && a.body == errorPageHTML
	})
	waitFor(t, 60*time.Second, func() bool {
		_, err := os.Lstat(ownPageFile)
		return os.IsNotExist(err)
	})

	// The HTML is file content: the live Caddy config never holds it.
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/config/", adminPort))
	if err != nil {
		t.Fatalf("read caddy config: %v", err)
	}
	config, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(string(config), "sandbox-error-page") || strings.Contains(string(config), "sandbox-domain-page") || !strings.Contains(string(config), pageDir) {
		t.Fatalf("caddy config inlines the page or misses its directory:\n%s", config)
	}
}
