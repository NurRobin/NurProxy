//go:build sandbox

package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tunnelEdgeStack is a dry stack with one dry agent (its anchor on a fixed
// IPv4), a server and an active domain on it, and a Cloudflare tunnel access
// with a dummy token.
type tunnelEdgeStack struct {
	stack    *sandboxStack
	orch     *orchProcess
	agent    *process
	agentID  string
	serverID string
	domainID int
	accessID string
	agentBin string
	// agentArgs and agentEnv start the agent again with the same identity.
	agentArgs []string
	agentEnv  []string
}

// restartAgent stops the agent and starts it again on the same data dir with
// extra environment.
func (e *tunnelEdgeStack) restartAgent(t *testing.T, env ...string) {
	t.Helper()
	e.agent.stop()
	e.agent = startProcess(t, e.agentBin, e.agentArgs, append(append([]string{}, e.agentEnv...), env...)...)
	t.Cleanup(e.agent.stop)
}

const tunnelEdgeFQDN = "tunnel-edge.sandbox.test"

func startTunnelEdgeStack(t *testing.T, env ...string) *tunnelEdgeStack {
	t.Helper()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	stack, orch := startDryOrchestratorEnv(t, bin, root, env...)

	ipFile := filepath.Join(root, "public-ip")
	if err := os.WriteFile(ipFile, []byte("v4=192.0.2.80\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentArgs := []string{
		"-dry-run", "-orchestrator", stack.base,
		"-fqdn", tunnelEdgeFQDN,
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", filepath.Join(root, "edge"),
	}
	agentEnv := []string{"NP_DRY_RUN_PUBLIC_IP_FILE=" + ipFile, "NP_DRY_RUN_HEARTBEAT_INTERVAL=1s"}
	agent := startProcess(t, bin.agent, agentArgs, agentEnv...)
	t.Cleanup(agent.stop)
	agentID := stack.adoptAgent(t, tunnelEdgeFQDN, "tunnel-edge")

	var srv struct {
		ID string `json:"id"`
	}
	stack.api.post("/api/v1/agents/"+agentID+"/servers", map[string]string{"name": "app", "address": "10.0.0.5"}, &srv)
	var dom struct {
		ID int `json:"id"`
	}
	stack.api.post("/api/v1/domains", map[string]any{
		"subdomain": "tunapp", "zone_id": stack.zone.ID, "server_id": srv.ID, "port": 8080,
	}, &dom)
	stack.waitDomainActive(t, dom.ID)

	var access struct {
		ID string `json:"id"`
	}
	stack.api.post("/api/v1/tunnel-providers", map[string]any{
		"type": "cloudflare", "name": "sandbox tunnel",
		"config": map[string]string{"account_id": "0123456789abcdef0123456789abcdef", "api_token": "sandbox-tunnel-token-dummy"},
	}, &access)
	return &tunnelEdgeStack{
		stack: stack, orch: orch, agent: agent, agentID: agentID, serverID: srv.ID, domainID: dom.ID, accessID: access.ID,
		agentBin: bin.agent, agentArgs: agentArgs, agentEnv: agentEnv,
	}
}

// rawCall sends a request and returns status and body, for calls that are
// expected to fail.
func rawCall(t *testing.T, c *apiClient, method, path string, body any) (int, []byte) {
	t.Helper()
	var rdr io.Reader = http.NoBody
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	return resp.StatusCode, out
}

func bodyCode(body []byte) string {
	var got struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &got)
	return got.Code
}

// TestSandboxTunnelEdge (REQ-766, AC-766.5/.9): an agent becomes a tunnel
// edge; its tunnel is created in the dry tunnel provider with an ingress
// route to the local proxy, the domain's CNAME moves to the tunnel target and
// is proxied in the dry DNS store, the domain stays active and the anchor A
// record is released. A DNS-only domain is refused on the edge. Switching
// back points the domain at the anchor again and deletes the tunnel.
func TestSandboxTunnelEdge(t *testing.T) {
	t.Parallel()
	e := startTunnelEdgeStack(t)
	api := e.stack.api
	failf := func(format string, args ...any) {
		t.Helper()
		t.Fatalf(format+"\nagent:\n%s\norchestrator:\n%s", append(args, e.agent.logTail(20), e.orch.proc.logTail(80))...)
	}
	auditSeen := func(action, want string) bool {
		var audit struct {
			Entries []struct {
				Action  string `json:"action"`
				Details string `json:"details"`
			} `json:"entries"`
		}
		api.get("/api/v1/audit-log?entity_type=agent&entity_id="+e.agentID+"&limit=200", &audit)
		for _, en := range audit.Entries {
			if en.Action == action && strings.Contains(en.Details, want) {
				return true
			}
		}
		return false
	}
	waitUntil := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(75 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				failf("timed out waiting for %s", what)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	waitUntil("the anchor A record", func() bool {
		return logHasLine(e.orch.logs, "would create record", "type=A ", "name="+tunnelEdgeFQDN, "content=192.0.2.80")
	})
	const host = "tunapp.sandbox.test"

	// 1. Assign the tunnel.
	var assigned struct {
		ConnectorMissing bool `json:"connector_missing"`
		Tunnel           struct {
			AgentID string `json:"agent_id"`
		} `json:"tunnel"`
		Warnings []any `json:"warnings"`
	}
	api.put("/api/v1/agents/"+e.agentID+"/tunnel", map[string]string{"tunnel_provider_id": e.accessID}, &assigned)
	if assigned.Tunnel.AgentID != e.agentID {
		failf("assignment answer = %+v", assigned)
	}

	type tunnelView struct {
		ExternalID   string `json:"external_id"`
		Target       string `json:"target"`
		Status       string `json:"status"`
		StatusDetail string `json:"status_detail"`
		TunnelType   string `json:"tunnel_type"`
	}
	var tv tunnelView
	waitUntil("the tunnel to be created", func() bool {
		api.get("/api/v1/agents/"+e.agentID+"/tunnel", &tv)
		return tv.Target != ""
	})
	if !strings.HasSuffix(tv.Target, ".cfargotunnel.com") || tv.TunnelType != "cloudflare" || tv.Status != "down" {
		failf("tunnel = %+v", tv)
	}
	if !logHasLine(e.orch.logs, "dry-run tunnel: would set routes of "+tv.ExternalID, host+"→https://localhost:443") {
		failf("no ingress route for %s", host)
	}

	// 2. The domain's CNAME points at the tunnel, proxied, and the domain is
	// active on it.
	waitUntil("the CNAME on the tunnel target", func() bool {
		return logHasLine(e.orch.logs, "dryrun DNS: would", "name="+host, "content="+tv.Target, "proxied=true")
	})
	e.stack.waitDomainActive(t, e.domainID)
	var dom struct {
		DNSError string `json:"dns_error"`
	}
	api.get(fmt.Sprintf("/api/v1/domains/%d", e.domainID), &dom)
	if dom.DNSError != "" {
		failf("domain dns error: %s", dom.DNSError)
	}

	// 3. No anchor for a tunnel edge: the A record is released.
	waitUntil("the anchor release", func() bool { return auditSeen("a_record_released", "tunnel edge") })
	var agents []struct {
		ID          string `json:"id"`
		DNSMode     string `json:"dns_mode"`
		DNSRecordID string `json:"dns_record_id"`
	}
	api.get("/api/v1/agents", &agents)
	for _, a := range agents {
		if a.ID == e.agentID && (a.DNSMode != "tunnel" || a.DNSRecordID != "") {
			failf("agent = %+v", a)
		}
	}

	// 4. A DNS-only domain cannot run through the tunnel.
	code, body := rawCall(t, api, http.MethodPost, "/api/v1/domains", map[string]any{
		"subdomain": "greyapp", "zone_id": e.stack.zone.ID, "server_id": e.serverID, "port": 8080, "proxied": false,
	})
	if code != http.StatusConflict || bodyCode(body) != "tunnel_proxied_required" {
		failf("DNS-only domain on the tunnel edge: %d %s", code, body)
	}

	// 5. Back to an anchor: the domain points at it again, then the tunnel
	// is deleted.
	api.del("/api/v1/agents/" + e.agentID + "/tunnel")
	waitUntil("the tunnel deletion", func() bool { return auditSeen("tunnel_deleted", tv.ExternalID) })
	if !logHasLine(e.orch.logs, "dryrun DNS: would", "name="+host, "content="+tunnelEdgeFQDN) {
		failf("the domain does not point at the anchor again")
	}
	if code, _ := rawCall(t, api, http.MethodGet, "/api/v1/agents/"+e.agentID+"/tunnel", nil); code != http.StatusNotFound {
		failf("tunnel still shown: %d", code)
	}
	e.stack.waitDomainActive(t, e.domainID)
}

// TestSandboxTunnelWrongAccount (AC-766.9): with NP_DRY_RUN_FAIL=tunnel_account
// every zone belongs to another account, so the agent cannot become a tunnel
// edge for its domain; the refusal carries the reason code and nothing
// changes.
func TestSandboxTunnelWrongAccount(t *testing.T) {
	t.Parallel()
	e := startTunnelEdgeStack(t, "NP_DRY_RUN_FAIL=tunnel_account")
	code, body := rawCall(t, e.stack.api, http.MethodPut, "/api/v1/agents/"+e.agentID+"/tunnel", map[string]string{"tunnel_provider_id": e.accessID})
	if code != http.StatusConflict || bodyCode(body) != "tunnel_zone_not_in_account" || !strings.Contains(string(body), "tunapp.sandbox.test") {
		t.Fatalf("assignment: %d %s", code, body)
	}
	var agents []struct {
		ID      string `json:"id"`
		DNSMode string `json:"dns_mode"`
	}
	e.stack.api.get("/api/v1/agents", &agents)
	for _, a := range agents {
		if a.ID == e.agentID && a.DNSMode == "tunnel" {
			t.Fatal("agent switched to tunnel mode despite the refusal")
		}
	}
	if code, _ := rawCall(t, e.stack.api, http.MethodGet, "/api/v1/agents/"+e.agentID+"/tunnel", nil); code != http.StatusNotFound {
		t.Fatalf("tunnel row created: %d", code)
	}
}
