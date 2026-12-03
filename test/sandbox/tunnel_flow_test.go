//go:build sandbox

package sandbox

import (
	"strings"
	"testing"
	"time"
)

// TestSandboxTunnelFlow (REQ-766, AC-766.4/.5): the whole tunnel edge flow
// with the real orchestrator and the real dry agent, no stand-in in between.
// A tunnel access with a dummy token, the agent switched to tunnel mode, the
// orchestrator sends the assignment over the stream, the agent starts its
// simulated connector and reports it in the heartbeat, and the API shows the
// tunnel as active. A connector that cannot connect
// (NP_DRY_RUN_TUNNEL_FAIL=down) is written as tunnel_down after the
// debounce, which the sandbox shortens to 2 s; once the connector is back,
// tunnel_recovered follows.
func TestSandboxTunnelFlow(t *testing.T) {
	t.Parallel()
	e := startTunnelEdgeStack(t, "NP_DRY_RUN_TUNNEL_EVENT_DELAY=2s")
	api := e.stack.api
	failf := func(format string, args ...any) {
		t.Helper()
		t.Fatalf(format+"\nagent:\n%s\norchestrator:\n%s", append(args, e.agent.logTail(4096), e.orch.proc.logTail(8192))...)
	}
	waitUntil := func(what string, d time.Duration, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(d)
		for !cond() {
			if time.Now().After(deadline) {
				failf("timed out waiting for %s", what)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	type auditEntry struct {
		Action   string `json:"action"`
		Details  string `json:"details"`
		Source   string `json:"source"`
		Severity string `json:"severity"`
	}
	tunnelEvents := func() []auditEntry {
		var audit struct {
			Entries []auditEntry `json:"entries"`
		}
		api.get("/api/v1/audit-log?entity_type=agent&entity_id="+e.agentID+"&limit=200", &audit)
		var out []auditEntry
		// Newest first in the API; oldest first here.
		for i := len(audit.Entries) - 1; i >= 0; i-- {
			if a := audit.Entries[i].Action; a == "tunnel_down" || a == "tunnel_recovered" {
				out = append(out, audit.Entries[i])
			}
		}
		return out
	}
	type tunnelView struct {
		ExternalID       string `json:"external_id"`
		Status           string `json:"status"`
		StatusDetail     string `json:"status_detail"`
		Connections      int    `json:"connections"`
		ConnectorMissing bool   `json:"connector_missing"`
		TerminatesTLS    bool   `json:"terminates_tls"`
		ClientIPHeader   string `json:"client_ip_header"`
		Report           *struct {
			State       string `json:"state"`
			TunnelID    string `json:"tunnel_id"`
			Connections int    `json:"connections"`
			Version     string `json:"version"`
			Error       string `json:"error"`
		} `json:"report"`
	}
	getTunnel := func() tunnelView {
		var tv tunnelView
		api.get("/api/v1/agents/"+e.agentID+"/tunnel", &tv)
		return tv
	}

	// 1. The dry agent announces the connector feature, so the assignment
	// says nothing is missing.
	var assigned struct {
		ConnectorMissing bool `json:"connector_missing"`
	}
	api.put("/api/v1/agents/"+e.agentID+"/tunnel", map[string]string{"tunnel_provider_id": e.accessID}, &assigned)
	if assigned.ConnectorMissing {
		failf("the dry agent should announce tunnel_cloudflared")
	}

	// 2. The orchestrator creates the tunnel, sends it to the agent, the
	// simulated connector connects and the heartbeat makes it active.
	var tv tunnelView
	waitUntil("the tunnel to be active", 60*time.Second, func() bool {
		tv = getTunnel()
		return tv.Status == "active" && tv.Report != nil && tv.Report.State == "connected"
	})
	if tv.Connections < 1 || tv.Report.TunnelID != tv.ExternalID || tv.ConnectorMissing || !tv.TerminatesTLS || tv.ClientIPHeader != "CF-Connecting-IP" {
		failf("active tunnel = %+v report=%+v", tv, *tv.Report)
	}
	if ev := tunnelEvents(); len(ev) != 0 {
		failf("tunnel events before any outage: %+v", ev)
	}

	// 3. The connector stops connecting: the state goes down at once, the
	// event after the (shortened) debounce.
	e.restartAgent(t, "NP_DRY_RUN_TUNNEL_FAIL=down")
	waitUntil("the tunnel to be down", 60*time.Second, func() bool {
		tv = getTunnel()
		return tv.Status == "down" && tv.Report != nil && tv.Report.State == "down"
	})
	if tv.StatusDetail == "" {
		failf("down tunnel without a reason: %+v", tv)
	}
	waitUntil("tunnel_down in the audit log", 30*time.Second, func() bool { return len(tunnelEvents()) == 1 })
	down := tunnelEvents()[0]
	if down.Action != "tunnel_down" || down.Source != "agent" || !strings.Contains(down.Details, "tunnel-edge") {
		failf("tunnel_down entry = %+v", down)
	}

	// 4. Back up: active again, and tunnel_recovered closes the outage.
	e.restartAgent(t)
	waitUntil("the tunnel to recover", 60*time.Second, func() bool { return getTunnel().Status == "active" })
	waitUntil("tunnel_recovered in the audit log", 30*time.Second, func() bool { return len(tunnelEvents()) == 2 })
	if ev := tunnelEvents(); ev[1].Action != "tunnel_recovered" {
		failf("events = %+v", ev)
	}
}
