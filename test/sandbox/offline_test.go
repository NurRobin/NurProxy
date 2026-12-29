//go:build sandbox

package sandbox

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	nginxproxy "github.com/NurRobin/NurProxy/internal/agent/proxy/nginx"
)

// Offline start (REQ-770): an agent that applied a desired state keeps it in
// <data-dir>/state/last-applied.bin and serves it after a restart before it
// reaches the orchestrator. These tests stop the orchestrator, restart the
// agent and look at what it serves, then bring the orchestrator back.

// stateFile is the agent's stored state under its data dir.
func stateFile(dataDir string) string {
	return filepath.Join(dataDir, "state", "last-applied.bin")
}

// agentCaddyRoutes returns how many domain routes the agent's Caddy has, read
// through the agent API (the dry agent's in-memory Caddy, or a real one).
func agentCaddyRoutes(t *testing.T, apiPort int, dataDir string) int {
	t.Helper()
	token, err := os.ReadFile(filepath.Join(dataDir, "token"))
	if err != nil {
		t.Fatalf("read agent token: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/caddy/config", apiPort), nil)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	var mock mockCaddyConfig
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&mock) != nil {
		return -1
	}
	// The orchestrator's reachability check adds its own short-lived route.
	for key := range mock {
		if strings.HasPrefix(key, "route:nurproxy-reach-") {
			delete(mock, key)
		}
	}
	_, routes, err := fullCaddyConfig(mock)
	if err != nil {
		return -1
	}
	return routes
}

// assertNoKeyMaterial fails when the state file holds a private key or a
// host name in clear.
func assertNoKeyMaterial(t *testing.T, path string, hosts ...string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	for _, needle := range append([]string{"PRIVATE KEY", "CERTIFICATE"}, hosts...) {
		if bytes.Contains(data, []byte(needle)) {
			t.Fatalf("state file %s holds %q in clear", path, needle)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("state file mode = %o, want 600", perm)
	}
}

// TestSandboxOfflineStartBuiltin: the dry built-in agent restarted without
// its orchestrator serves its routes from the stored state; when the
// orchestrator comes back it resumes without a push and the dashboard learns
// about the offline start; an agent deleted meanwhile clears its routes.
func TestSandboxOfflineStartBuiltin(t *testing.T) {
	t.Parallel()
	r := newPushRig(t)
	api := r.stack.api
	env := []string{"NP_DRY_RUN_HEARTBEAT_INTERVAL=3s"}
	edge, args := r.dryAgent("edge1", env...)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("agent log tail:\n%s\norchestrator log tail:\n%s", edge.logTail(8000), r.orch.proc.logTail(4000))
		}
	})
	dataDir := filepath.Join(r.root, "edge1")
	apiPort := mustAtoi(t, args[slicesIndex(args, "-api-port")+1])
	edgeID := r.stack.adoptAgent(t, "edge1.sandbox.test", "edge1")
	r.domain(edgeID, "app1", nil)
	r.domain(edgeID, "app2", nil)

	// The clean apply is on disk, without key material. A domain is active
	// before its certificate reaches the agent, so wait for both certificates
	// and the end of their pushes: an agent stopped in between has a stored
	// state that is behind, and the orchestrator rightly pushes on resume.
	certs := filepath.Join(dataDir, "certs")
	waitFor(t, 30*time.Second, func() bool {
		return fileContent(filepath.Join(certs, "app1.sandbox.test.crt")) != "" &&
			fileContent(filepath.Join(certs, "app2.sandbox.test.crt")) != ""
	})
	r.idle(edgeID, 0, "before the offline start")
	assertNoKeyMaterial(t, stateFile(dataDir), "app1.sandbox.test", "app2.sandbox.test")
	if n := agentCaddyRoutes(t, apiPort, dataDir); n != 2 {
		t.Fatalf("routes before the restart = %d, want 2", n)
	}

	// Orchestrator off, agent restarted: the routes are back at once.
	r.orch.proc.terminate(10 * time.Second)
	edge.terminate(10 * time.Second)
	start := time.Now()
	edge = startProcess(t, r.bin.agent, args, env...)
	t.Cleanup(edge.stop)
	waitFor(t, 15*time.Second, func() bool { return agentCaddyRoutes(t, apiPort, dataDir) == 2 })
	t.Logf("offline start: 2 routes served %s after the agent started, orchestrator down", time.Since(start).Round(time.Millisecond))
	if !strings.Contains(edge.logTail(1<<20), "Offline start: serving the last applied state") {
		t.Fatalf("agent did not take the offline start:\n%s", edge.logTail(4000))
	}
	// It stays up while the orchestrator is away.
	time.Sleep(5 * time.Second)
	if n := agentCaddyRoutes(t, apiPort, dataDir); n != 2 {
		t.Fatalf("routes while the orchestrator is away = %d, want 2", n)
	}

	// Orchestrator on: the agent resumes with the stored revision, no push.
	r.orch.start()
	resumed := "stream: agent " + edgeID + " resumed in sync"
	waitFor(t, 45*time.Second, func() bool { return countLines([]string{r.orch.proc.logPath}, resumed) > 0 })
	time.Sleep(15 * time.Second)
	if got := countLines([]string{r.orch.proc.logPath}, ackLine(edgeID)); got != 0 {
		t.Fatalf("after the offline start: agent %s ACKed %d pushes, want 0\norchestrator log:\n%s", edgeID, got, r.orch.proc.logTail(3000))
	}

	// The first beat told the orchestrator: audited and shown on the agent.
	var audit struct {
		Entries []struct {
			EntityID string `json:"entity_id"`
			Action   string `json:"action"`
			Details  string `json:"details"`
		} `json:"entries"`
	}
	api.get("/api/v1/audit-log?limit=200", &audit)
	served := 0
	for _, e := range audit.Entries {
		if e.Action == "agent_served_offline" && e.EntityID == edgeID {
			served++
		}
	}
	if served != 1 {
		t.Fatalf("agent_served_offline audited %d times, want 1", served)
	}
	var agents []struct {
		ID           string `json:"id"`
		OfflineStart *struct {
			Since         time.Time `json:"since"`
			ServedSeconds int64     `json:"served_seconds"`
		} `json:"offline_start"`
	}
	api.get("/api/v1/agents", &agents)
	for _, a := range agents {
		if a.ID == edgeID && (a.OfflineStart == nil || a.OfflineStart.ServedSeconds < 5) {
			t.Fatalf("agent offline_start = %+v, want at least the 5 s it served alone", a.OfflineStart)
		}
	}

	// Deleted while the agent was down: at its next start it serves the
	// stored state only until the orchestrator says it is not adopted, then
	// deletes the file and clears its routes.
	edge.terminate(10 * time.Second)
	api.del("/api/v1/agents/" + edgeID + "?cascade=true")
	// The cascade removes the domains first and the agent row last.
	waitFor(t, 60*time.Second, func() bool {
		var list []struct {
			ID string `json:"id"`
		}
		api.get("/api/v1/agents", &list)
		for _, a := range list {
			if a.ID == edgeID {
				return false
			}
		}
		return true
	})
	if _, err := os.Stat(stateFile(dataDir)); err != nil {
		t.Fatalf("state file gone before the restart: %v", err)
	}
	edge = startProcess(t, r.bin.agent, args, env...)
	t.Cleanup(edge.stop)
	waitFor(t, 30*time.Second, func() bool {
		_, err := os.Stat(stateFile(dataDir))
		return os.IsNotExist(err) && agentCaddyRoutes(t, apiPort, dataDir) == 0
	})
	waitFor(t, 15*time.Second, func() bool {
		var list []struct {
			FQDN   string `json:"fqdn"`
			Status string `json:"status"`
		}
		api.get("/api/v1/agents", &list)
		for _, a := range list {
			if a.FQDN == "edge1.sandbox.test" && a.Status == "pending" {
				return true
			}
		}
		return false
	})
	// A proxy restart does not bring the revoked routes back.
	time.Sleep(3 * time.Second)
	if n := agentCaddyRoutes(t, apiPort, dataDir); n != 0 {
		t.Fatalf("revoked agent serves %d routes again", n)
	}
}

// TestSandboxOfflineStartExisting: an existing-mode (nginx) agent restarted
// without its orchestrator changes nothing in the host proxy's config, not
// even a NurProxy vhost the next push would remove. Once the orchestrator is
// back, the push does.
func TestSandboxOfflineStartExisting(t *testing.T) {
	t.Parallel()
	r := newPushRig(t)
	dataDir := filepath.Join(r.root, "nginx-edge")
	confDir := filepath.Join(r.root, "nginx", "conf.d")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "operator.conf"), []byte("# operator-owned\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"-orchestrator", r.stack.base,
		"-fqdn", "nginx-edge.sandbox.test",
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", dataDir,
		"-proxy-mode", "existing",
		"-proxy-type", "nginx",
		"-proxy-config-dir", confDir,
		"-proxy-binary", r.bin.proxy,
	}
	env := []string{"NURPROXY_NO_SUDO=1", "NP_DRY_RUN_HEARTBEAT_INTERVAL=3s", "PATH=" + filepath.Dir(r.bin.proxy) + string(os.PathListSeparator) + os.Getenv("PATH")}
	edge := startProcess(t, r.bin.agent, args, env...)
	t.Cleanup(func() { edge.stop() })
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("agent log tail:\n%s\norchestrator log tail:\n%s", edge.logTail(8000), r.orch.proc.logTail(4000))
		}
	})
	edgeID := r.stack.adoptAgent(t, "nginx-edge.sandbox.test", "nginx-edge")
	r.domain(edgeID, "web", nil)
	vhost := filepath.Join(confDir, nginxproxy.ManagedFileName("web.sandbox.test"))
	waitFor(t, 30*time.Second, func() bool {
		_, err := os.Stat(stateFile(dataDir))
		return err == nil && fileContent(vhost) != ""
	})
	assertNoKeyMaterial(t, stateFile(dataDir), "web.sandbox.test")

	r.orch.proc.terminate(10 * time.Second)
	edge.terminate(10 * time.Second)
	// A NurProxy vhost the orchestrator no longer wants (a copy of a
	// generated one, so it carries the managed marker): a normal apply
	// prunes it, an offline start must not.
	orphan := filepath.Join(confDir, nginxproxy.ManagedFileName("orphan.sandbox.test"))
	if err := os.WriteFile(orphan, []byte(fileContent(vhost)), 0o644); err != nil {
		t.Fatal(err)
	}
	before := dirSnapshot(t, confDir)

	edge = startProcess(t, r.bin.agent, args, env...)
	t.Cleanup(edge.stop)
	waitFor(t, 15*time.Second, func() bool {
		return strings.Contains(edge.logTail(1<<20), "Offline start: the host proxy keeps serving its config files")
	})
	time.Sleep(8 * time.Second)
	if after := dirSnapshot(t, confDir); after != before {
		t.Fatalf("existing-mode agent changed the host config offline:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	// With the orchestrator back the push prunes the orphan and keeps the
	// domain's vhost.
	r.orch.start()
	waitFor(t, 60*time.Second, func() bool { _, err := os.Stat(orphan); return os.IsNotExist(err) })
	if fileContent(vhost) == "" {
		t.Fatal("the domain's vhost is gone after the reconnect")
	}
}

// dirSnapshot lists every file of dir with its size, mode and content hash
// prefix, so any write, removal or addition shows.
func dirSnapshot(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		lines = append(lines, fmt.Sprintf("%s %d %s %s %q", rel, info.Size(), info.Mode(), info.ModTime().UTC().Format(time.RFC3339Nano), data))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// TestSandboxOfflineStartLive (AC-770.4): a real Caddy, orchestrator down,
// agent restarted: the domain answers over HTTPS with the certificate from
// the agent's cert store. Skips without a caddy binary.
func TestSandboxOfflineStartLive(t *testing.T) {
	caddyBin := sandboxCaddy()
	if caddyBin == "" {
		t.Skip("live offline start needs a real caddy binary (set NP_SANDBOX_CADDY or put caddy on PATH)")
	}
	t.Parallel()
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
	upstream := startProcess(t, bin.upstream, []string{"-listen", upstreamAddr, "-name", "offline-app"})
	t.Cleanup(upstream.stop)
	waitFor(t, 10*time.Second, func() bool { return httpOK("http://" + upstreamAddr + "/") })

	stack, orch := startDryOrchestratorEnv(t, bin, dataRoot)
	httpPort, httpsPort, adminPort := freePort(t), freePort(t), freePort(t)
	dataDir := filepath.Join(dataRoot, "agent-live")
	env := append([]string{"PATH=" + caddyDir + string(os.PathListSeparator) + os.Getenv("PATH")}, caddyStateEnv(filepath.Join(dataRoot, "caddy-state"))...)
	args := []string{
		"-orchestrator", stack.base,
		"-fqdn", "edge-offline.sandbox.test",
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", dataDir,
		"-caddy-admin-port", fmt.Sprint(adminPort),
		"-caddy-http-port", fmt.Sprint(httpPort),
		"-caddy-https-port", fmt.Sprint(httpsPort),
		"-caddy-listen-host", "127.0.0.1",
	}
	agent := startProcess(t, bin.agent, args, env...)
	t.Cleanup(func() {
		agent.terminate(15 * time.Second)
		stopCaddy(adminPort)
	})
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("agent log tail:\n%s", agent.logTail(6000))
		}
	})

	agentID := stack.adoptAgent(t, "edge-offline.sandbox.test", "edge-offline")
	var server struct {
		ID string `json:"id"`
	}
	host, port, _ := net.SplitHostPort(upstreamAddr)
	stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "offline-app", "address": host}, &server)
	stack.api.post("/api/v1/domains", map[string]any{
		"subdomain": "app", "zone_id": stack.zone.ID, "server_id": server.ID,
		"port": mustAtoi(t, port), "ssl_mode": "central",
	}, nil)

	const fqdn = "app.sandbox.test"
	var certPath string
	waitFor(t, 90*time.Second, func() bool {
		certPath = findFile(dataDir, fqdn+".crt")
		_, err := os.Stat(stateFile(dataDir))
		return certPath != "" && err == nil
	})
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatalf("installed cert %s is not PEM", certPath)
	}
	httpsClient, _ := loopbackHTTPSClient(fmt.Sprintf("127.0.0.1:%d", httpsPort), fqdn, roots)
	url := fmt.Sprintf("https://%s:%d/offline", fqdn, httpsPort)
	serves := func() bool {
		body, err := get(httpsClient, url, nil)
		return err == nil && strings.Contains(body, upstreamMarker) && strings.Contains(body, "name=offline-app")
	}
	waitFor(t, 90*time.Second, serves)
	// The apply that put the served state live stores it right after.
	time.Sleep(2 * time.Second)
	assertNoKeyMaterial(t, stateFile(dataDir), fqdn)

	// Orchestrator off, agent and its Caddy stopped, agent started again.
	orch.proc.terminate(10 * time.Second)
	agent.terminate(15 * time.Second)
	stopCaddy(adminPort)
	if serves() {
		t.Fatal("the old Caddy still serves after the agent stopped")
	}
	start := time.Now()
	agent = startProcess(t, bin.agent, args, env...)
	waitFor(t, 30*time.Second, serves)
	t.Logf("live offline start: %s answered over HTTPS %s after the agent started, orchestrator down", fqdn, time.Since(start).Round(time.Millisecond))
}

func slicesIndex(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}
