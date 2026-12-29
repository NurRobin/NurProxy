//go:build sandbox

package sandbox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// upstreamMarker is what the fake upstream (test/sandbox/fakeupstream) starts
// every response body with.
const upstreamMarker = "nurproxy-sandbox-upstream"

// TestSandboxLiveTraffic is the live profile of the sandbox (#96): the
// orchestrator is still dry (no external DNS or ACME), but the agent runs a REAL
// Caddy on unprivileged loopback ports and proxies to a fake upstream, so actual
// HTTP and TLS flow end to end through the config NurProxy rendered. It skips
// when no caddy binary is available (NP_SANDBOX_CADDY or PATH).
func TestSandboxLiveTraffic(t *testing.T) {
	caddyBin := sandboxCaddy()
	if caddyBin == "" {
		t.Skip("live sandbox needs a real caddy binary (set NP_SANDBOX_CADDY or put caddy on PATH)")
	}
	bin := buildBinaries(t, repoRoot(t))
	dataRoot := t.TempDir()

	// The agent finds Caddy as "caddy" on PATH, whatever NP_SANDBOX_CADDY names.
	caddyDir := filepath.Join(dataRoot, "caddy-bin")
	if err := os.MkdirAll(caddyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(caddyBin, filepath.Join(caddyDir, "caddy")); err != nil {
		t.Fatalf("link caddy: %v", err)
	}

	upstreamAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	upstream := startProcess(t, bin.upstream, []string{"-listen", upstreamAddr, "-name", "live-app"})
	t.Cleanup(upstream.stop)
	waitFor(t, 10*time.Second, func() bool { return httpOK("http://" + upstreamAddr + "/") })

	stack := startDryOrchestrator(t, bin, dataRoot)

	httpPort, httpsPort, adminPort := freePort(t), freePort(t), freePort(t)
	agentDataDir := filepath.Join(dataRoot, "agent-live")
	caddyState := filepath.Join(dataRoot, "caddy-state")
	env := append([]string{"PATH=" + caddyDir + string(os.PathListSeparator) + os.Getenv("PATH")}, caddyStateEnv(caddyState)...)
	agent := startProcess(t, bin.agent, []string{
		"-orchestrator", stack.base,
		"-fqdn", "edge-live.sandbox.test",
		"-api-port", fmt.Sprintf("%d", freePort(t)),
		"-data-dir", agentDataDir,
		"-caddy-admin-port", fmt.Sprintf("%d", adminPort),
		"-caddy-http-port", fmt.Sprintf("%d", httpPort),
		"-caddy-https-port", fmt.Sprintf("%d", httpsPort),
		"-caddy-listen-host", "127.0.0.1",
	}, env...)
	// SIGTERM lets the agent stop its Caddy; the admin /stop is the backstop
	// so no Caddy outlives the test even if the agent died first.
	t.Cleanup(func() {
		agent.terminate(15 * time.Second)
		stopCaddy(adminPort)
	})
	t.Cleanup(func() {
		if t.Failed() || os.Getenv("NP_SANDBOX_LOGS") == "1" {
			t.Logf("agent log tail:\n%s", agent.logTail(6000))
		}
	})

	agentID := stack.adoptAgent(t, "edge-live.sandbox.test", "edge-live")
	var server struct {
		ID string `json:"id"`
	}
	host, port, _ := net.SplitHostPort(upstreamAddr)
	stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "live-app", "address": host}, &server)
	var domain struct {
		ID int `json:"id"`
	}
	stack.api.post("/api/v1/domains", map[string]any{
		"subdomain": "app", "zone_id": stack.zone.ID, "server_id": server.ID,
		"port": mustAtoi(t, port), "ssl_mode": "central",
		"proxy_config": map[string]any{"force_https": true},
	}, &domain)

	// The dry orchestrator issues a self-signed cert and pushes it to the
	// agent's cert store; the HTTPS client trusts exactly that certificate, so
	// a successful handshake proves Caddy serves it.
	const fqdn = "app.sandbox.test"
	var stored string
	waitFor(t, 90*time.Second, func() bool {
		stored = findFile(agentDataDir, fqdn+".crt")
		return stored != ""
	})
	storedPEM, err := os.ReadFile(stored)
	if err != nil {
		t.Fatalf("read installed cert: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(storedPEM) {
		t.Fatalf("installed cert %s is not PEM", stored)
	}
	httpsClient, peer := loopbackHTTPSClient(fmt.Sprintf("127.0.0.1:%d", httpsPort), fqdn, roots)
	httpClient := loopbackHTTPClient(fmt.Sprintf("127.0.0.1:%d", httpPort))

	// HTTPS through the real Caddy reaches the fake upstream.
	var body string
	var lastErr error
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		body, lastErr = get(httpsClient, fmt.Sprintf("https://%s:%d/hello?x=1", fqdn, httpsPort), nil)
		if lastErr == nil && strings.Contains(body, upstreamMarker) {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !strings.Contains(body, upstreamMarker) {
		t.Fatalf("HTTPS request never reached the fake upstream through Caddy: last error %v, body %q", lastErr, body)
	}
	for _, want := range []string{"name=live-app", "host=" + fqdn, "path=/hello?x=1", "forwarded_proto=https"} {
		if !strings.Contains(body, want) {
			t.Errorf("upstream response %q lacks %q", body, want)
		}
	}

	// The TLS handshake presents the certificate the dry orchestrator issued
	// and pushed to the agent: same leaf as in the agent's cert store.
	leaf := peer()
	if leaf == nil {
		t.Fatal("no peer certificate captured")
	}
	if err := leaf.VerifyHostname(fqdn); err != nil {
		t.Errorf("served certificate does not cover %s: %v", fqdn, err)
	}
	if len(leaf.Subject.Organization) == 0 || leaf.Subject.Organization[0] != "NurProxy dry-run" {
		t.Errorf("served certificate is not the sandbox's self-signed one: subject %v", leaf.Subject)
	}
	if !sameLeaf(t, stored, leaf) {
		t.Errorf("served certificate differs from the one installed at %s", stored)
	}

	// Plain HTTP redirects to HTTPS (force_https).
	resp, err := httpClient.Get(fmt.Sprintf("http://%s:%d/hello?x=1", fqdn, httpPort))
	if err != nil {
		t.Fatalf("plain HTTP request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		t.Fatalf("plain HTTP status = %d, want a redirect", resp.StatusCode)
	}
	// The HTTPS port is not 443, so the redirect must carry it.
	wantLoc := fmt.Sprintf("https://%s:%d/hello?x=1", fqdn, httpsPort)
	if loc := resp.Header.Get("Location"); loc != wantLoc {
		t.Errorf("redirect Location = %q, want %s", loc, wantLoc)
	}

	// A change made through the API reaches the running Caddy: the re-apply
	// replaces routes and TLS strategy on a live admin API, not a fresh one.
	stack.api.put(fmt.Sprintf("/api/v1/domains/%d", domain.ID), map[string]any{
		"proxy_config": map[string]any{
			"force_https":             true,
			"custom_response_headers": map[string]string{"X-Sandbox-Live": "yes"},
		},
	}, nil)
	var header string
	deadline = time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		h := http.Header{}
		if _, err := get(httpsClient, fmt.Sprintf("https://%s:%d/", fqdn, httpsPort), h); err == nil {
			if header = h.Get("X-Sandbox-Live"); header == "yes" {
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	if header != "yes" {
		t.Fatalf("response header from the updated domain never appeared (got %q)", header)
	}

	// The built-in proxy is kept running: a Caddy that dies is started again
	// by the agent's supervisor, and "restart proxy now" replaces a running
	// one. Both times the restarted Caddy starts empty, so serving the updated
	// domain with its certificate again proves the routes and the TLS strategy
	// were put back.
	liveProxyRestart(t, stack, agent, agentID, adminPort, httpsPort, func() error {
		h := http.Header{}
		if _, err := get(httpsClient, fmt.Sprintf("https://%s:%d/", fqdn, httpsPort), h); err != nil {
			return err
		}
		if got := h.Get("X-Sandbox-Live"); got != "yes" {
			return fmt.Errorf("X-Sandbox-Live = %q, want yes", got)
		}
		return nil
	})

	// A second domain added to a Caddy that already has a TLS strategy: its
	// certificate must be loaded too, which needs the re-apply to replace the
	// strategy rather than fail on keys that already exist.
	const fqdn2 = "app2.sandbox.test"
	var domain2 struct {
		ID int `json:"id"`
	}
	stack.api.post("/api/v1/domains", map[string]any{
		"subdomain": "app2", "zone_id": stack.zone.ID, "server_id": server.ID,
		"port": mustAtoi(t, port), "ssl_mode": "central",
	}, &domain2)
	var stored2 string
	waitFor(t, 90*time.Second, func() bool {
		stored2 = findFile(agentDataDir, fqdn2+".crt")
		return stored2 != ""
	})
	pem2, err := os.ReadFile(stored2)
	if err != nil {
		t.Fatalf("read second cert: %v", err)
	}
	roots2 := x509.NewCertPool()
	roots2.AppendCertsFromPEM(pem2)
	httpsClient2, _ := loopbackHTTPSClient(fmt.Sprintf("127.0.0.1:%d", httpsPort), fqdn2, roots2)
	body, lastErr = "", nil
	deadline = time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		body, lastErr = get(httpsClient2, fmt.Sprintf("https://%s:%d/", fqdn2, httpsPort), nil)
		if lastErr == nil && strings.Contains(body, "host="+fqdn2) {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !strings.Contains(body, "host="+fqdn2) {
		t.Fatalf("second domain never served with its own certificate: last error %v, body %q", lastErr, body)
	}

	liveManualRoute(t, stack, domain2.ID, httpsClient2, fmt.Sprintf("https://%s:%d/", fqdn2, httpsPort))
	liveCatchAll(t, stack, agentDataDir, server.ID, mustAtoi(t, port), httpsPort)

	// Removing every domain leaves no provided cert: the TLS apply must unload
	// them (an empty load_files, which Caddy accepts where null is refused), so
	// a handshake for the removed host finds no certificate any more.
	stack.api.del(fmt.Sprintf("/api/v1/domains/%d", domain2.ID))
	stack.api.del(fmt.Sprintf("/api/v1/domains/%d", domain.ID))
	var handshakeErr error
	deadline = time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if handshakeErr = tlsHandshake(fmt.Sprintf("127.0.0.1:%d", httpsPort), fqdn, roots); handshakeErr != nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if handshakeErr == nil {
		t.Fatalf("Caddy still presents the certificate of the removed domain %s", fqdn)
	}
	if strings.Contains(agent.logTail(1<<20), "failed to configure TLS strategy") {
		t.Errorf("agent failed a TLS strategy apply:\n%s", agent.logTail(4000))
	}

	t.Logf("live sandbox: real Caddy on 127.0.0.1:%d/%d served %s and %s via the fake upstream with the dry-issued certs; HTTP redirected to the HTTPS port; updates applied live; certs unloaded after removal (%v)", httpPort, httpsPort, fqdn, fqdn2, handshakeErr)
}

// liveManualRoute edits a domain's route by hand and checks that the domain is
// still served over HTTPS with its certificate: a Caddy route cannot load one
// itself, so the agent has to keep it loaded for a raw route too.
func liveManualRoute(t *testing.T, stack *sandboxStack, domainID int, client *http.Client, url string) {
	t.Helper()
	path := fmt.Sprintf("/api/v1/domains/%d/config", domainID)
	var current struct {
		Config map[string]any `json:"config"`
	}
	stack.api.get(path, &current)
	handle, ok := current.Config["handle"].([]any)
	if !ok {
		t.Fatalf("domain config has no handlers: %v", current.Config)
	}
	mark := map[string]any{"handler": "headers", "response": map[string]any{"set": map[string]any{"X-Manual": []string{"yes"}}}}
	current.Config["handle"] = append([]any{mark}, handle...)
	stack.api.put(path, map[string]any{"config": current.Config}, nil)
	liveHeader(t, client, url, "X-Manual", "yes")
}

// liveCatchAll creates a catch-all domain and then a single host below it.
// Caddy serves the first matching route, so the single host must be put in
// front although it is the newer one. Both domains are removed again.
func liveCatchAll(t *testing.T, stack *sandboxStack, agentDataDir, serverID string, port, httpsPort int) {
	t.Helper()
	create := func(subdomain string) int {
		var dom struct {
			ID int `json:"id"`
		}
		stack.api.post("/api/v1/domains", map[string]any{
			"subdomain": subdomain, "zone_id": stack.zone.ID, "server_id": serverID,
			"port": port, "ssl_mode": "central",
			"proxy_config": map[string]any{"custom_response_headers": map[string]string{"X-Domain": subdomain}},
		}, &dom)
		return dom.ID
	}
	for _, tt := range []struct{ subdomain, request, certFile string }{
		{"*", "anything.sandbox.test", "_wildcard.sandbox.test.crt"},
		{"late", "late.sandbox.test", "late.sandbox.test.crt"},
	} {
		id := create(tt.subdomain)
		defer stack.api.del(fmt.Sprintf("/api/v1/domains/%d", id))
		var file string
		waitFor(t, 90*time.Second, func() bool {
			file = findFile(agentDataDir, tt.certFile)
			return file != ""
		})
		pem, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(pem)
		client, _ := loopbackHTTPSClient(fmt.Sprintf("127.0.0.1:%d", httpsPort), tt.request, roots)
		liveHeader(t, client, fmt.Sprintf("https://%s:%d/", tt.request, httpsPort), "X-Domain", tt.subdomain)
	}
}

// liveHeader waits until url answers with the response header name set to want.
func liveHeader(t *testing.T, client *http.Client, url, name, want string) {
	t.Helper()
	var got string
	var err error
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(300 * time.Millisecond) {
		h := http.Header{}
		if _, err = get(client, url, h); err == nil {
			if got = h.Get(name); got == want {
				return
			}
		}
	}
	t.Fatalf("%s: %s = %q, want %q (last error %v)", url, name, got, want, err)
}

// liveProxyRestart kills the agent's real Caddy and then restarts it through
// the API, and checks after each that serve (an HTTPS request for a domain
// that was set up before) succeeds again on a new Caddy process.
func liveProxyRestart(t *testing.T, stack *sandboxStack, agent *process, agentID string, adminPort, httpsPort int, serve func() error) {
	t.Helper()
	// Finding and killing the agent's Caddy child walks /proc, which only
	// Linux has; elsewhere (e.g. Homebrew caddy on macOS) skip just this part.
	if _, err := os.Stat("/proc/self/task"); err != nil {
		t.Logf("live sandbox: skipping the proxy restart checks, no Linux /proc on this host (%v)", err)
		return
	}
	agentPID := agent.cmd.Process.Pid
	type agentView struct {
		ID           string `json:"id"`
		CaddyRunning bool   `json:"caddy_running"`
		ProxyRetry   *struct {
			Attempts int `json:"attempts"`
		} `json:"proxy_retry"`
	}
	getAgent := func() agentView {
		var agents []agentView
		stack.api.get("/api/v1/agents", &agents)
		for _, a := range agents {
			if a.ID == agentID {
				return a
			}
		}
		t.Fatalf("agent %s not listed", agentID)
		return agentView{}
	}
	// back waits until a Caddy other than old is the agent's child, serves,
	// and the orchestrator reports the proxy as running without a retry.
	back := func(what string, old int) int {
		t.Helper()
		var pid int
		var lastErr error
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			pid = caddyChildPID(agentPID)
			if pid != 0 && pid != old {
				if lastErr = serve(); lastErr == nil {
					break
				}
			}
			time.Sleep(300 * time.Millisecond)
		}
		if pid == 0 || pid == old || lastErr != nil {
			t.Fatalf("%s: proxy not serving again on a new Caddy (child pid %d, old %d, last error %v)\nagent log:\n%s", what, pid, old, lastErr, agent.logTail(6000))
		}
		waitFor(t, 45*time.Second, func() bool {
			a := getAgent()
			return a.CaddyRunning && a.ProxyRetry == nil
		})
		return pid
	}

	first := caddyChildPID(agentPID)
	if first == 0 {
		t.Fatalf("no caddy child process of the agent (pid %d) found\nagent log:\n%s", agentPID, agent.logTail(6000))
	}
	if !getAgent().CaddyRunning {
		t.Fatal("orchestrator does not report the built-in proxy as running before the kill")
	}

	// Caddy dies behind the agent's back. Until the supervisor notices, nothing
	// listens on the HTTPS port any more.
	const upLine = "Proxy: the built-in proxy is running again"
	const exitLine = "Caddy process exited"
	upsBeforeKill := strings.Count(agent.logTail(1<<20), upLine)
	exitsBeforeKill := strings.Count(agent.logTail(1<<20), exitLine)
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatalf("kill caddy %d: %v", first, err)
	}
	// The agent has reaped it once it logs the exit; only then are all its
	// threads, and with them the listeners, gone.
	waitFor(t, 10*time.Second, func() bool { return strings.Count(agent.logTail(1<<20), exitLine) > exitsBeforeKill })
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", httpsPort), time.Second); err == nil {
		_ = conn.Close()
		if strings.Count(agent.logTail(1<<20), upLine) == upsBeforeKill {
			t.Fatalf("HTTPS port %d still accepts connections right after Caddy was killed", httpsPort)
		}
	}
	second := back("after kill", first)

	// "Restart proxy now" against a running real Caddy: the old process is
	// replaced by exactly one new one, which keeps running.
	ups := strings.Count(agent.logTail(1<<20), upLine)
	if code := stack.api.status(http.MethodPost, "/api/v1/agents/"+agentID+"/proxy/restart"); code != http.StatusAccepted {
		t.Fatalf("proxy restart = %d, want 202\nagent log:\n%s", code, agent.logTail(4000))
	}
	third := back("after restart", second)
	if procExists(second) {
		t.Errorf("Caddy %d still exists after the restart replaced it", second)
	}
	// One more supervisor round: a restart that the agent itself took for a
	// crash would start yet another Caddy here.
	time.Sleep(6 * time.Second)
	if got := caddyChildPID(agentPID); got != third {
		t.Fatalf("Caddy changed again after the restart settled: pid %d, want %d\nagent log:\n%s", got, third, agent.logTail(6000))
	}
	if n := strings.Count(agent.logTail(1<<20), upLine); n != ups+1 {
		t.Fatalf("supervisor brought the proxy up %d times for one restart, want 1\nagent log:\n%s", n-ups, agent.logTail(6000))
	}
	if err := serve(); err != nil {
		t.Fatalf("restarted proxy stopped serving: %v", err)
	}
	if !getAgent().CaddyRunning {
		t.Fatal("orchestrator reports the proxy as stopped after the restart settled")
	}
	t.Logf("live sandbox: Caddy %d killed, %d started by the supervisor, %d after the API restart (admin port %d)", first, second, third, adminPort)
}

// caddyChildPID returns the PID of the agent's Caddy, found among the agent's
// own children (not by process name, which could match another test's Caddy
// on a shared runner), or 0.
func caddyChildPID(agentPID int) int {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", agentPID))
	for _, f := range tasks {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, field := range strings.Fields(string(b)) {
			pid := atoiOrZero(field)
			if pid == 0 {
				continue
			}
			cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
			if err != nil {
				continue
			}
			argv := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
			if len(argv) >= 2 && filepath.Base(argv[0]) == "caddy" && argv[1] == "run" {
				return pid
			}
		}
	}
	return 0
}

// procExists reports whether pid still has a /proc entry, that is, has not
// been reaped yet.
func procExists(pid int) bool {
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

func atoiOrZero(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

// tlsHandshake connects to addr and returns the error of a TLS handshake for
// serverName against roots. It returns nil when the TCP connection itself
// fails, so an unreachable listener never counts as a refused handshake.
func tlsHandshake(addr, serverName string, roots *x509.CertPool) error {
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return nil // listener not reachable: not the signal we are waiting for
	}
	conn := tls.Client(raw, &tls.Config{ServerName: serverName, RootCAs: roots, MinVersion: tls.VersionTLS12})
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	return conn.Handshake()
}

// loopbackHTTPSClient returns a client that sends every request to addr with
// SNI serverName, trusts only roots, and records the leaf certificate of the
// last handshake.
func loopbackHTTPSClient(addr, serverName string, roots *x509.CertPool) (*http.Client, func() *x509.Certificate) {
	var leaf *x509.Certificate
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: serverName,
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) > 0 {
					leaf = cs.PeerCertificates[0]
				}
				return nil
			},
		},
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}, func() *x509.Certificate { return leaf }
}

// loopbackHTTPClient returns a client that sends every request to addr and
// does not follow redirects.
func loopbackHTTPClient(addr string) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
			DisableKeepAlives: true,
		},
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// get fetches url and returns the body of a 200 response; headers, when not
// nil, receives the response headers.
func get(cli *http.Client, url string, headers http.Header) (string, error) {
	resp, err := cli.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return string(b), fmt.Errorf("status %d", resp.StatusCode)
	}
	for k, v := range resp.Header {
		if headers != nil {
			headers[k] = v
		}
	}
	return string(b), nil
}

// stopCaddy asks a Caddy admin API on adminPort to stop; a no-op when nothing
// listens there.
func stopCaddy(adminPort int) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/stop", adminPort), nil)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

// findFile returns the first file named name below root, or "".
func findFile(root, name string) string {
	found := ""
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && info.Name() == name && found == "" {
			found = path
		}
		return nil
	})
	return found
}

// sameLeaf reports whether the first certificate in the PEM file at path is
// leaf.
func sameLeaf(t *testing.T, path string, leaf *x509.Certificate) bool {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatalf("%s holds no PEM block", path)
	}
	return string(block.Bytes) == string(leaf.Raw)
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		t.Fatalf("not a number: %q", s)
	}
	return n
}
