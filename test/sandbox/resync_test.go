//go:build sandbox

package sandbox

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Push on change (models.AgentFeatureDesiredRevision): an agent that reports
// its applied revision is pushed only when something changed. These tests
// walk the cases the old every-cycle push used to heal and show each one
// still heals: a lost push, an agent restart, an orchestrator restart (no
// push when the agent resumes with the desired revision), a certificate or
// config file removed on the host, drift, a restarted proxy, a domain waiting
// for its ACK, a time-based certificate switch, and the switch back to a push
// every cycle.

// countLines counts the lines containing substr in the given log files.
func countLines(paths []string, substr string) int {
	n := 0
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		n += bytes.Count(data, []byte(substr))
	}
	return n
}

func ackLine(agentID string) string {
	return "POST /api/v1/agents/" + agentID + "/routes/ack 200"
}

// applyLines counts what an agent did with the pushes it received.
func applyLines(p *process) int {
	return countLines([]string{p.logPath}, "Stream: applied ") + countLines([]string{p.logPath}, "suppressed re-apply")
}

type pushRig struct {
	t     *testing.T
	bin   binaries
	root  string
	stack *sandboxStack
	orch  *orchProcess
}

func newPushRig(t *testing.T, orchEnv ...string) *pushRig {
	t.Helper()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	stack, orch := startDryOrchestratorEnv(t, bin, root, append([]string{"NP_LOG_REQUESTS=all"}, orchEnv...)...)
	rig := &pushRig{t: t, bin: bin, root: root, stack: stack, orch: orch}
	// The loop reads a new interval only after its current wait; a restart
	// starts it with 5 s.
	rig.setting("reconciler_interval", "5")
	orch.restart()
	return rig
}

func (r *pushRig) setting(key, value string) {
	r.stack.api.put("/api/v1/settings/"+key, map[string]string{"value": value}, nil)
}

func (r *pushRig) acks(agentID string) int { return countLines(r.orch.logs, ackLine(agentID)) }

// dryAgent starts a dry-run built-in agent named name.
func (r *pushRig) dryAgent(name string, env ...string) (*process, []string) {
	args := []string{
		"-dry-run", "-orchestrator", r.stack.base,
		"-fqdn", name + ".sandbox.test",
		"-api-port", fmt.Sprint(freePort(r.t)),
		"-data-dir", filepath.Join(r.root, name),
	}
	p := startProcess(r.t, r.bin.agent, args, env...)
	r.t.Cleanup(p.stop)
	return p, args
}

// domain adds a server on agentID and a central-TLS domain sub on it, waits
// until it is active and returns its id.
func (r *pushRig) domain(agentID, sub string, extra map[string]any) int {
	r.t.Helper()
	var srv struct {
		ID string `json:"id"`
	}
	r.stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "app-" + sub, "address": "10.0.0.5"}, &srv)
	body := map[string]any{"subdomain": sub, "zone_id": r.stack.zone.ID, "server_id": srv.ID, "port": 8080, "ssl_mode": "central"}
	for k, v := range extra {
		body[k] = v
	}
	var d struct {
		ID int `json:"id"`
	}
	r.stack.api.post("/api/v1/domains", body, &d)
	r.stack.waitDomainActive(r.t, d.ID)
	return d.ID
}

// idle waits until agentID got no push for 10 s (its first revision report
// may take a heartbeat), then asserts it gets none for d.
func (r *pushRig) idle(agentID string, d time.Duration, step string) {
	r.t.Helper()
	last, since := r.acks(agentID), time.Now()
	waitFor(r.t, 75*time.Second, func() bool {
		if n := r.acks(agentID); n != last {
			last, since = n, time.Now()
		}
		return time.Since(since) >= 10*time.Second
	})
	before := r.acks(agentID)
	time.Sleep(d)
	if got := r.acks(agentID) - before; got != 0 {
		r.t.Fatalf("%s: agent %s ACKed %d pushes in %s of idle, want 0\norchestrator log:\n%s", step, agentID, got, d, r.orch.proc.logTail(3000))
	}
}

func fileContent(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// TestSandboxPushOnChangeBuiltin runs the built-in (Caddy) agent cases.
func TestSandboxPushOnChangeBuiltin(t *testing.T) {
	t.Parallel()
	r := newPushRig(t)
	api := r.stack.api
	dropFile := filepath.Join(r.root, "drop-push")
	edgeEnv := []string{"NP_DRY_RUN_HEARTBEAT_INTERVAL=3s", "NP_DRY_RUN_DROP_PUSH_FILE=" + dropFile}
	edge, edgeArgs := r.dryAgent("edge1", edgeEnv...)
	// An agent without the feature, as one that predates it.
	_, _ = r.dryAgent("legacy", "NP_DRY_RUN_HEARTBEAT_INTERVAL=3s", "NP_AGENT_FEATURES_DISABLE=desired_revision")
	edgeID := r.stack.adoptAgent(t, "edge1.sandbox.test", "edge1")
	legacyID := r.stack.adoptAgent(t, "legacy.sandbox.test", "legacy")

	appID := r.domain(edgeID, "app1", nil)
	wildID := r.domain(edgeID, "wild", map[string]any{"tls_wildcard": true})
	r.domain(legacyID, "old", nil)

	appCert := filepath.Join(r.root, "edge1", "certs", "app1.sandbox.test.crt")
	wildCert := filepath.Join(r.root, "edge1", "certs", "wild.sandbox.test.crt")
	waitFor(t, 30*time.Second, func() bool { return fileContent(appCert) != "" && fileContent(wildCert) != "" })
	zoneWildcard := fileContent(wildCert)

	// Row 10 setup: an imported certificate for the wildcard domain that
	// enters the renewal window in 100 s. Until then it is served; after that
	// the domain switches to the zone wildcard without any database change.
	const switchIn = 100 * time.Second
	importedCert, importedKey := sandboxServerCertUntil(t, "wild.sandbox.test", time.Now().Add(30*24*time.Hour+switchIn))
	switchAt := time.Now().Add(switchIn)
	api.put(fmt.Sprintf("/api/v1/domains/%d/certificate", wildID), map[string]any{"cert_pem": importedCert, "key_pem": importedKey, "keep": true}, nil)
	waitFor(t, 30*time.Second, func() bool { return fileContent(wildCert) == importedCert })

	// Idle: no push, while the agent without the feature is pushed every cycle.
	legacyBefore := r.acks(legacyID)
	r.idle(edgeID, 30*time.Second, "idle")
	if got := r.acks(legacyID) - legacyBefore; got < 4 {
		t.Fatalf("agent without desired_revision ACKed %d pushes in ~38 s, want one per 5 s cycle", got)
	}
	// "Last synced" stays current from the heartbeat (no ACK, no write).
	var app struct {
		LastSynced time.Time `json:"last_synced"`
	}
	api.get(fmt.Sprintf("/api/v1/domains/%d", appID), &app)
	if age := time.Since(app.LastSynced); age > 15*time.Second {
		t.Fatalf("last_synced is %s old while idle, want it kept current", age)
	}

	// Row 5 (built-in): a certificate file removed on the host comes back.
	appCertPEM := fileContent(appCert)
	acks := r.acks(edgeID)
	if err := os.Remove(appCert); err != nil {
		t.Fatal(err)
	}
	// The push puts the file back, then the agent ACKs it.
	waitFor(t, 30*time.Second, func() bool { return fileContent(appCert) == appCertPEM && r.acks(edgeID) > acks })
	if countLines([]string{r.orch.proc.logPath}, "certificate files missing or replaced: app1.sandbox.test") == 0 {
		t.Fatal("orchestrator did not log the agent's resync request")
	}

	// Row 7: the proxy restarts and the agent puts its routes back itself.
	applied, acks := applyLines(edge), r.acks(edgeID)
	if code := api.status(http.MethodPost, "/api/v1/agents/"+edgeID+"/proxy/restart"); code != http.StatusAccepted {
		t.Fatalf("proxy restart = %d", code)
	}
	waitFor(t, 30*time.Second, func() bool { return applyLines(edge) > applied && r.acks(edgeID) > acks })

	// Row 3: agent restart. The reconnect push converges it, then it idles.
	edge.terminate(10 * time.Second)
	edge = startProcess(t, r.bin.agent, edgeArgs, edgeEnv...)
	t.Cleanup(edge.stop)
	waitFor(t, 30*time.Second, func() bool { return applyLines(edge) > 0 })
	r.idle(edgeID, 15*time.Second, "after agent restart")

	// Row 10: the imported certificate entered its renewal window; the cycle
	// sees the changed desired state and the agent gets the zone wildcard.
	time.Sleep(time.Until(switchAt))
	waitFor(t, 30*time.Second, func() bool { return fileContent(wildCert) == zoneWildcard })

	// Row 1: a lost push. The change below is pushed, the agent drops it, and
	// its next heartbeat shows the old revision: the orchestrator pushes
	// again. The cycle is slowed down so only the heartbeat can heal it.
	r.setting("reconciler_interval", "3600")
	time.Sleep(6 * time.Second) // the cycle already waiting runs once more
	if err := os.WriteFile(dropFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	api.put(fmt.Sprintf("/api/v1/domains/%d", appID), map[string]any{"port": 8081}, nil)
	waitFor(t, 10*time.Second, func() bool { _, err := os.Stat(dropFile); return os.IsNotExist(err) })
	waitFor(t, 90*time.Second, func() bool {
		var art struct {
			Content string `json:"content"`
		}
		api.get(fmt.Sprintf("/api/v1/artifacts/dom-%d", appID), &art)
		return strings.Contains(art.Content, "8081")
	})
	r.stack.waitDomainActive(t, appID)
	// The loop waits an hour now; the restart below picks up 5 s again.
	r.setting("reconciler_interval", "5")

	// Row 4: orchestrator restart. The agent names its applied revision when
	// it reconnects, which is the desired one: no push at all. The agent
	// without the feature is pushed as before.
	r.orch.restart()
	up := time.Now()
	resumed := "stream: agent " + edgeID + " resumed in sync"
	waitFor(t, 10*time.Second, func() bool {
		return countLines([]string{r.orch.proc.logPath}, resumed) > 0
	})
	t.Logf("orchestrator restart: agent %s resumed in sync %s after the orchestrator was up", edgeID, time.Since(up).Round(time.Millisecond))
	waitFor(t, 30*time.Second, func() bool {
		return countLines([]string{r.orch.proc.logPath}, ackLine(legacyID)) > 0
	})
	time.Sleep(15 * time.Second)
	if got := countLines([]string{r.orch.proc.logPath}, ackLine(edgeID)); got != 0 {
		t.Fatalf("after orchestrator restart: agent %s ACKed %d pushes, want 0\norchestrator log:\n%s", edgeID, got, r.orch.proc.logTail(3000))
	}

	// Row 8: the periodic full sync covers what no revision shows (e.g. the
	// proxy's live config changed from outside).
	r.setting("route_resync_interval", "15")
	acks = r.acks(edgeID)
	time.Sleep(40 * time.Second)
	if got := r.acks(edgeID) - acks; got < 2 {
		t.Fatalf("route_resync_interval=15: %d pushes in 40 s, want at least 2", got)
	}

	// Switch: route_resync_interval=0 pushes every cycle again.
	r.setting("route_resync_interval", "0")
	time.Sleep(6 * time.Second)
	acks = r.acks(edgeID)
	time.Sleep(25 * time.Second)
	if got := r.acks(edgeID) - acks; got < 4 {
		t.Fatalf("route_resync_interval=0: %d pushes in 25 s, want one per 5 s cycle", got)
	}
}

// TestSandboxPushOnChangeExistingNginx runs the existing-nginx agent cases:
// a removed vhost or certificate comes back, and drift is overwritten when
// the agent auto-reconciles.
func TestSandboxPushOnChangeExistingNginx(t *testing.T) {
	t.Parallel()
	r := newPushRig(t)
	api := r.stack.api
	confDir := filepath.Join(r.root, "nginx", "conf.d")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	agentDir := filepath.Join(r.root, "edge-nginx")
	agent := startProcess(t, r.bin.agent, []string{
		"-orchestrator", r.stack.base,
		"-fqdn", "edge-nginx.sandbox.test",
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", agentDir,
		"-proxy-mode", "existing", "-proxy-type", "nginx",
		"-proxy-config-dir", confDir, "-proxy-binary", r.bin.proxy,
	}, "NURPROXY_NO_SUDO=1", "PATH="+filepath.Dir(r.bin.proxy)+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Cleanup(agent.stop)
	agentID := r.stack.adoptAgent(t, "edge-nginx.sandbox.test", "edge-nginx")
	// Until its detection arrives the agent counts as built-in; the switch to
	// nginx is a change of its desired state and is pushed.
	waitFor(t, 60*time.Second, func() bool {
		var agents []struct {
			ID             string `json:"id"`
			ProxyDetection *struct {
				Kind string `json:"kind"`
			} `json:"proxy_detection"`
		}
		api.get("/api/v1/agents", &agents)
		for _, a := range agents {
			if a.ID == agentID {
				return a.ProxyDetection != nil && a.ProxyDetection.Kind == "nginx"
			}
		}
		return false
	})
	r.domain(agentID, "web", nil)

	vhost := filepath.Join(confDir, "nurproxy-web.sandbox.test.conf")
	cert := filepath.Join(agentDir, "certs", "web.sandbox.test.crt")
	waitFor(t, 30*time.Second, func() bool { return fileContent(vhost) != "" && fileContent(cert) != "" })
	want, wantCert := fileContent(vhost), fileContent(cert)

	// The agent beats every 30 s here (no dry-run knob), so give it two.
	r.idle(agentID, 60*time.Second, "idle")

	// Row 5 (existing nginx): vhost and certificate removed on the host.
	if err := os.Remove(vhost); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 75*time.Second, func() bool { return fileContent(vhost) == want && fileContent(cert) == wantCert })

	// Row 6: drift. With auto-reconcile on, the next push overwrites it.
	api.put("/api/v1/agents/"+agentID+"/auto-reconcile", map[string]bool{"enabled": true}, nil)
	edited := strings.Replace(want, "8080", "9999", 1)
	if edited == want {
		t.Fatalf("vhost does not name the upstream port:\n%s", want)
	}
	if err := os.WriteFile(vhost, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 90*time.Second, func() bool { return fileContent(vhost) == want })
	r.idle(agentID, 40*time.Second, "after drift was overwritten")
}

// TestSandboxPushOnChangeUnhealthyDomain runs row 9: a domain that waits for
// its certificate (degraded) keeps its agent pushed every cycle, as before.
func TestSandboxPushOnChangeUnhealthyDomain(t *testing.T) {
	t.Parallel()
	r := newPushRig(t, "NP_DRY_RUN_FAIL=ratelimit")
	_, _ = r.dryAgent("edge-wait", "NP_DRY_RUN_HEARTBEAT_INTERVAL=3s")
	agentID := r.stack.adoptAgent(t, "edge-wait.sandbox.test", "edge-wait")
	var srv struct {
		ID string `json:"id"`
	}
	r.stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "app", "address": "10.0.0.5"}, &srv)
	var d struct {
		ID int `json:"id"`
	}
	r.stack.api.post("/api/v1/domains", map[string]any{"subdomain": "waits", "zone_id": r.stack.zone.ID, "server_id": srv.ID, "port": 8080, "ssl_mode": "central"}, &d)
	waitFor(t, 60*time.Second, func() bool {
		var dom struct {
			Status string `json:"status"`
		}
		r.stack.api.get(fmt.Sprintf("/api/v1/domains/%d", d.ID), &dom)
		return dom.Status != "" && dom.Status != "active" && r.acks(agentID) > 0
	})
	time.Sleep(8 * time.Second)
	acks := r.acks(agentID)
	time.Sleep(25 * time.Second)
	if got := r.acks(agentID) - acks; got < 4 {
		t.Fatalf("domain not active: %d pushes in 25 s, want one per 5 s cycle", got)
	}
}
