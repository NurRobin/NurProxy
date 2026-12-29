//go:build sandbox

package sandbox

import (
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestSandboxBackendChecksAndProxyRestart runs the two things an agent does
// on its own for the operator: it starts a built-in proxy that failed to come
// up again by itself, and it checks whether the backends its domains point at
// accept connections, reporting both through the orchestrator's API.
func TestSandboxBackendChecksAndProxyRestart(t *testing.T) {
	bin := buildBinaries(t, repoRoot(t))
	dataRoot := t.TempDir()
	stack := startDryOrchestrator(t, bin, dataRoot)

	// A real listener on loopback: the one backend a dry-run agent really dials.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	localPort := ln.Addr().(*net.TCPAddr).Port
	defer func() { ln.Close() }()

	agent := startProcess(t, bin.agent, []string{
		"-dry-run",
		"-orchestrator", stack.base,
		"-fqdn", "edge1.sandbox.test",
		"-api-port", fmt.Sprintf("%d", freePort(t)),
		"-data-dir", filepath.Join(dataRoot, "agent"),
	},
		"NP_DRY_RUN_PROXY_FAIL=2",             // the simulated proxy fails to start twice
		"NP_DRY_RUN_PROBE_DOWN=10.0.0.6:9000", // this backend is reported as refusing
		"NP_DRY_RUN_PROBE_INTERVAL=2s",
	)
	defer agent.stop()

	// Notifications go to a port nothing listens on, so every delivery fails.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	webhookURL := fmt.Sprintf("http://%s/hook-path-is-the-secret", closed.Addr())
	closed.Close()
	stack.api.put("/api/v1/settings/webhook_url", map[string]string{"value": webhookURL}, nil)

	agentID := stack.adoptAgent(t, "edge1.sandbox.test", "edge1")

	type agentView struct {
		ID           string    `json:"id"`
		CaddyRunning bool      `json:"caddy_running"`
		Features     []string  `json:"features"`
		LastSeen     time.Time `json:"last_seen"`
		// InstanceReported: the agent names its instance in every beat, so
		// its empty instance is the default one (the dashboard's permission
		// block relies on it).
		InstanceReported bool `json:"instance_reported"`
		ProxyRetry       *struct {
			Attempts  int    `json:"attempts"`
			NextAt    string `json:"next_at"`
			LastError string `json:"last_error"`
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

	// --- proxy: stopped, retried by the agent, back without anyone's help ----
	sawRetry := false
	waitFor(t, 30*time.Second, func() bool {
		a := getAgent()
		if !a.CaddyRunning && a.ProxyRetry != nil && a.ProxyRetry.Attempts >= 1 && a.ProxyRetry.NextAt != "" && a.ProxyRetry.LastError != "" {
			sawRetry = true
		}
		return sawRetry
	})
	waitFor(t, 75*time.Second, func() bool {
		a := getAgent()
		return a.CaddyRunning && a.ProxyRetry == nil
	})
	if got := getAgent().Features; len(got) == 0 {
		t.Fatalf("agent announced no features\nagent log:\n%s", agent.logTail(40))
	}
	if a := getAgent(); !a.InstanceReported || !slices.Contains(a.Features, "instance") {
		t.Fatalf("agent did not report its instance: instance_reported=%v features=%v", a.InstanceReported, a.Features)
	}

	// "Restart proxy now" reaches the agent and the proxy is up again after it.
	if code := stack.api.status(http.MethodPost, "/api/v1/agents/"+agentID+"/proxy/restart"); code != http.StatusAccepted {
		t.Fatalf("proxy restart = %d, want 202\nagent log:\n%s", code, agent.logTail(40))
	}
	waitFor(t, 20*time.Second, func() bool { return getAgent().CaddyRunning })

	// "detect_now" reaches the agent over its stream, and the agent answers
	// with a heartbeat (it refreshes last_seen) right away instead of at its
	// next 30 s tick.
	if !slices.Contains(getAgent().Features, "detect_now") {
		t.Fatalf("agent did not announce detect_now: %v", getAgent().Features)
	}
	time.Sleep(1100 * time.Millisecond) // last_seen may have second precision
	before := getAgent().LastSeen
	if code := stack.api.status(http.MethodPost, "/api/v1/agents/"+agentID+"/detect"); code != http.StatusAccepted {
		t.Fatalf("detect = %d, want 202\nagent log:\n%s", code, agent.logTail(40))
	}
	waitFor(t, 10*time.Second, func() bool { return getAgent().LastSeen.After(before) })

	// --- backends -------------------------------------------------------------
	addServer := func(name, address string) string {
		var s struct {
			ID string `json:"id"`
		}
		stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": name, "address": address}, &s)
		return s.ID
	}
	sandboxBackend := addServer("app", "10.0.0.5") // made-up address: counts as reachable
	refusing := addServer("refusing", "10.0.0.6")  // named in NP_DRY_RUN_PROBE_DOWN
	local := addServer("local", "127.0.0.1")       // really dialed
	idle := addServer("idle", "10.0.0.7")          // no domain, nothing to check
	for sub, target := range map[string]struct {
		server string
		port   int
	}{"probe-a": {sandboxBackend, 8080}, "probe-b": {refusing, 9000}, "probe-c": {local, localPort}} {
		var d struct {
			ID int `json:"id"`
		}
		stack.api.post("/api/v1/domains", map[string]any{"subdomain": sub, "zone_id": stack.zone.ID, "server_id": target.server, "port": target.port}, &d)
		stack.waitDomainActive(t, d.ID)
	}

	type probe struct {
		Port  int    `json:"port"`
		OK    bool   `json:"ok"`
		Since string `json:"since"`
		Error string `json:"error"`
	}
	probesOf := func(serverID string) *[]probe {
		var servers []struct {
			ID     string   `json:"id"`
			Probes *[]probe `json:"probes"`
		}
		stack.api.get("/api/v1/agents/"+agentID+"/servers", &servers)
		for _, s := range servers {
			if s.ID == serverID {
				return s.Probes
			}
		}
		t.Fatalf("server %s not listed", serverID)
		return nil
	}
	// state is "ok", "down", "unknown" (no result) or "unused" (checked, nothing to check).
	state := func(serverID string) string {
		p := probesOf(serverID)
		switch {
		case p == nil:
			return "unknown"
		case len(*p) == 0:
			return "unused"
		case (*p)[0].OK:
			return "ok"
		}
		return "down"
	}
	waitState := func(serverID, want string) {
		t.Helper()
		last := ""
		deadline := time.Now().Add(75 * time.Second)
		for time.Now().Before(deadline) {
			if last = state(serverID); last == want {
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
		t.Fatalf("server %s: backend state %q, want %q\nagent log:\n%s", serverID, last, want, agent.logTail(40))
	}

	waitState(sandboxBackend, "ok")
	waitState(refusing, "down")
	waitState(local, "ok")
	waitState(idle, "unused")
	if p := (*probesOf(refusing))[0]; p.Port != 9000 || p.Error == "" || p.Since == "" {
		t.Fatalf("refusing backend probe = %+v, want port 9000 with an error and a since", p)
	}

	// Stop the real backend: its server turns red by itself, and green again
	// once something listens on the port.
	ln.Close()
	waitState(local, "down")
	ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if err != nil {
		t.Skipf("could not listen on port %d again: %v", localPort, err)
	}
	waitState(local, "ok")

	// --- a backend that stays down is an event, on the server -----------------
	type auditEntry struct {
		Action   string `json:"action"`
		Severity string `json:"severity"`
		Source   string `json:"source"`
		Details  string `json:"details"`
	}
	auditOf := func(query string) []auditEntry {
		var page struct {
			Entries []auditEntry `json:"entries"`
		}
		stack.api.get("/api/v1/audit-log?"+query, &page)
		return page.Entries
	}
	backendEvents := func(serverID string) []auditEntry {
		var out []auditEntry
		for _, e := range auditOf("entity_type=server&entity_id=" + serverID) {
			if e.Action == "backend_down" || e.Action == "backend_recovered" {
				out = append(out, e)
			}
		}
		return out
	}
	var down []auditEntry
	waitFor(t, 120*time.Second, func() bool {
		down = backendEvents(refusing)
		return len(down) > 0
	})
	if len(down) != 1 || down[0].Action != "backend_down" || down[0].Severity != "error" || down[0].Source != "agent" ||
		!strings.HasPrefix(down[0].Details, "10.0.0.6:9000 unreachable from edge1: ") {
		t.Fatalf("audit of the refusing server = %+v, want one backend_down error from the agent", down)
	}
	// The loopback backend was down for seconds: no event.
	if got := backendEvents(local); len(got) != 0 {
		t.Fatalf("a backend that was down for a moment was audited: %+v", got)
	}

	// --- notifications that do not arrive are noticed --------------------------
	var hook struct {
		DefaultEvents []string `json:"default_events"`
		LastDelivery  *struct {
			OK           bool   `json:"ok"`
			Error        string `json:"error"`
			FailingSince string `json:"failing_since"`
			FailedCount  int    `json:"failed_count"`
		} `json:"last_delivery"`
	}
	waitFor(t, 60*time.Second, func() bool {
		stack.api.get("/api/v1/notifications/webhook", &hook)
		return hook.LastDelivery != nil
	})
	if d := hook.LastDelivery; d.OK || d.Error != "connection refused" || d.FailingSince == "" || d.FailedCount < 1 {
		t.Fatalf("last_delivery = %+v, want a failed delivery with its cause", *d)
	}
	var health struct {
		Status string            `json:"status"`
		Checks map[string]string `json:"checks"`
		Since  map[string]string `json:"since"`
	}
	mustGetJSON(t, &http.Client{}, stack.base+"/api/v1/health", &health)
	if health.Status != "ok" || health.Checks["notifications"] != "last delivery failed" || health.Since["notifications"] != hook.LastDelivery.FailingSince {
		t.Fatalf("health = %+v, want checks.notifications with the same since as last_delivery", health)
	}
	failed := auditOf("entity_type=system&entity_id=webhook")
	if len(failed) != 1 || failed[0].Action != "webhook_delivery_failed" || strings.Contains(failed[0].Details, "hook-path-is-the-secret") {
		t.Fatalf("webhook audit = %+v, want exactly one webhook_delivery_failed without the URL", failed)
	}
}
