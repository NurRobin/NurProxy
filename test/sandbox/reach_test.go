//go:build sandbox

package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/reachprobe"
	"github.com/NurRobin/NurProxy/internal/orchestrator/reach"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

type reachView struct {
	Checking bool `json:"checking"`
	Results  []struct {
		Family  string `json:"family"`
		Port    int    `json:"port"`
		State   string `json:"state"`
		Cause   string `json:"cause"`
		Vantage string `json:"vantage"`
		Detail  string `json:"detail"`
	} `json:"results"`
}

// verdicts maps "v4/80" to "state/cause".
func (v reachView) verdicts() map[string]string {
	out := map[string]string{}
	for _, r := range v.Results {
		if r.Vantage == models.ReachVantageOrchestrator {
			out[fmt.Sprintf("%s/%d", r.Family, r.Port)] = r.State + "/" + r.Cause
		}
	}
	return out
}

// TestSandboxReachability (REQ-769): the orchestrator checks each agent from
// outside on 80 and 443 per family, without any network beyond loopback.
//
//   - A dry agent with documentation addresses and NP_DRY_RUN_REACH=v4:down,
//     v6:up is not dialed; its simulation reads as DS-Lite on IPv4 and
//     reachable on IPv6, and its domain stays active.
//   - A dry agent whose reported address is 127.0.0.1 is really dialed on
//     the ports it reports: a foreign web server on its HTTP port is a
//     foreign answer, a closed HTTPS port is refused.
func TestSandboxReachability(t *testing.T) {
	t.Parallel()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	stack, orch := startDryOrchestratorEnv(t, bin, root)

	startAgent := func(fqdn, ipContent string, extraArgs []string, env ...string) *process {
		t.Helper()
		ipFile := filepath.Join(root, fqdn+".ip")
		if err := os.WriteFile(ipFile, []byte(ipContent), 0o600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{
			"-dry-run", "-orchestrator", stack.base, "-fqdn", fqdn,
			"-api-port", fmt.Sprint(freePort(t)), "-data-dir", filepath.Join(root, fqdn),
		}, extraArgs...)
		p := startProcess(t, bin.agent, args, append([]string{"NP_DRY_RUN_PUBLIC_IP_FILE=" + ipFile, "NP_DRY_RUN_HEARTBEAT_INTERVAL=1s"}, env...)...)
		t.Cleanup(p.stop)
		return p
	}
	waitVerdicts := func(agentID string, agent *process, want map[string]string) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		var got map[string]string
		for {
			var view reachView
			stack.api.get("/api/v1/agents/"+agentID+"/reachability", &view)
			got = view.verdicts()
			match := len(got) == len(want)
			for k, v := range want {
				match = match && got[k] == v
			}
			if match {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("reachability = %v, want %v\nagent:\n%s\norchestrator:\n%s", got, want, agent.logTail(30), orch.proc.logTail(60))
			}
			time.Sleep(300 * time.Millisecond)
		}
	}

	// 1. Simulated: DS-Lite. The agent is adopted with a domain; the
	// adoption and the first address report schedule the check.
	const dsFQDN = "dslite.sandbox.test"
	dsAgent := startAgent(dsFQDN, "v4=192.0.2.44\nv6=2001:db8::66\n", nil, "NP_DRY_RUN_REACH=v4:down,v6:up")
	dsID := stack.adoptAgent(t, dsFQDN, "dslite")
	var srv struct {
		ID string `json:"id"`
	}
	stack.api.post("/api/v1/agents/"+dsID+"/servers", map[string]string{"name": "app", "address": "10.0.0.5"}, &srv)
	var dom struct {
		ID int `json:"id"`
	}
	stack.api.post("/api/v1/domains", map[string]any{
		"subdomain": "reachapp", "zone_id": stack.zone.ID, "server_id": srv.ID, "port": 8080, "ssl_mode": "central",
	}, &dom)
	waitVerdicts(dsID, dsAgent, map[string]string{
		"v4/80": "unreachable/ds_lite", "v4/443": "unreachable/ds_lite",
		"v6/80": "reachable/ok", "v6/443": "reachable/ok",
	})
	stack.waitDomainActive(t, dom.ID)
	// On request it runs again; the domain is still active after it.
	stack.api.post("/api/v1/agents/"+dsID+"/reachability/check", nil, nil)
	waitVerdicts(dsID, dsAgent, map[string]string{
		"v4/80": "unreachable/ds_lite", "v4/443": "unreachable/ds_lite",
		"v6/80": "reachable/ok", "v6/443": "reachable/ok",
	})
	stack.waitDomainActive(t, dom.ID)

	// 2. Loopback stands in for a public address and is really dialed.
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html>router login</html>")
	}))
	t.Cleanup(router.Close)
	routerPort := router.Listener.Addr().(*net.TCPAddr).Port
	closedPort := freePort(t)
	const lbFQDN = "loopback.sandbox.test"
	lbAgent := startAgent(lbFQDN, "v4=127.0.0.1\n", []string{
		"-caddy-http-port", fmt.Sprint(routerPort), "-caddy-https-port", fmt.Sprint(closedPort),
		"-caddy-listen-host", "127.0.0.1",
	})
	lbID := stack.adoptAgent(t, lbFQDN, "loopback")
	waitVerdicts(lbID, lbAgent, map[string]string{
		"v4/80": "unreachable/foreign_answer", "v4/443": "unreachable/refused",
	})
}

// TestSandboxReachProbeRealCaddy: the probe route goes into a real Caddy in
// front of a domain route on the same host, and the orchestrator's check
// reads the one-time answer through it. Skipped without a caddy binary.
func TestSandboxReachProbeRealCaddy(t *testing.T) {
	caddyBin := sandboxCaddy()
	if caddyBin == "" {
		t.Skip("needs a real caddy binary (set NP_SANDBOX_CADDY or put caddy on PATH)")
	}
	t.Parallel()
	dir := t.TempDir()
	adminPort, httpPort, httpsPort := freePort(t), freePort(t), freePort(t)
	cfg := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`{"admin":{"listen":"127.0.0.1:%d"}}`, adminPort)), 0o600); err != nil {
		t.Fatal(err)
	}
	proc := startProcess(t, caddyBin, []string{"run", "--config", cfg}, caddyStateEnv(dir)...)
	t.Cleanup(func() {
		stopCaddy(adminPort)
		proc.stop()
	})
	waitFor(t, 15*time.Second, func() bool { return httpOK(fmt.Sprintf("http://127.0.0.1:%d/config/", adminPort)) })

	ctx := context.Background()
	client := caddy.NewClient(adminPort).WithListen("127.0.0.1", httpPort, httpsPort)
	if err := client.EnsureServer(ctx); err != nil {
		t.Fatalf("ensure server: %v", err)
	}
	// A domain route that ends matching for its host, as caddygen renders.
	domainRoute, _ := json.Marshal(map[string]any{
		"@id":      "dom-1",
		"match":    []any{map[string]any{"host": []string{"app.sandbox.test"}}},
		"handle":   []any{map[string]any{"handler": "static_response", "body": "app"}},
		"terminal": true,
	})
	if err := client.AddRoute(ctx, domainRoute); err != nil {
		t.Fatalf("add domain route: %v", err)
	}

	ready := make(chan models.ReachProbeReady, 1)
	responder := reachprobe.New(ctx, builtinRoutes{client}, func(_ context.Context, m models.ReachProbeReady) error {
		ready <- m
		return nil
	}, nil)
	req := models.ReachProbeRequest{Nonce: "0123456789abcdef0123456789abcdef", Answer: "fedcba9876543210fedcba9876543210", TTL: 30}
	responder.Handle(req)
	select {
	case m := <-ready:
		if !m.Installed {
			t.Fatalf("probe route not installed: %+v", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no ready message")
	}

	check := reach.Check{
		Addr: netip.MustParseAddr("127.0.0.1"), Port: 80, DialPort: httpPort,
		Nonce: req.Nonce, Answer: req.Answer, SNI: "app.sandbox.test",
	}
	if res := reach.Run(ctx, check, (&net.Dialer{}).DialContext); res.State != models.ReachReachable {
		t.Fatalf("probe through Caddy = %+v", res)
	}
	// A wrong answer does not pass.
	check.Answer = "00000000000000000000000000000000"
	if res := reach.Run(ctx, check, (&net.Dialer{}).DialContext); res.Cause != models.ReachCauseForeign {
		t.Fatalf("wrong answer = %+v, want foreign_answer", res)
	}
}

// builtinRoutes adapts the Caddy admin client to the responder.
type builtinRoutes struct{ c *caddy.Client }

func (b builtinRoutes) InsertRouteFirst(ctx context.Context, route json.RawMessage) error {
	return b.c.InsertRouteFirst(ctx, route)
}
func (b builtinRoutes) RemoveRoute(ctx context.Context, id string) error {
	return b.c.RemoveRoute(ctx, id)
}
func (builtinRoutes) Mode() string { return "built-in" }
