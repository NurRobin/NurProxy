//go:build sandbox

package sandbox

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// Tunnel edge, agent side (REQ-766, PR 19a): the dry agent runs the
// simulated connector for the assignment it gets over the stream, reports
// it in the heartbeat, keeps it for an offline start and drops it on
// withdrawal.
//
// The orchestrator half (sending the "tunnel" event, storing the reported
// state, tunnel_down) is PR 18. Until then tunnelGate stands in for it: a
// proxy in front of the dry orchestrator that forwards the stream event by
// event, drops any "tunnel" event of the orchestrator's own and injects the
// assignment the test sets, and that records the "tunnel" field and the
// features of every heartbeat.

// sandboxConnectorToken is a made-up connector token for the dry run.
const sandboxConnectorToken = "dryrun-connector-sandbox-not-a-real-token"

type beat struct {
	at       time.Time
	features []string
	tunnel   *models.TunnelReport
}

type tunnelGate struct {
	t      *testing.T
	target *url.URL
	proxy  *httputil.ReverseProxy

	mu      sync.Mutex
	assign  *models.TunnelAssignment
	streams map[*sseWriter]bool
	beats   []beat
}

func newTunnelGate(t *testing.T, target string) (*tunnelGate, *httptest.Server) {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	g := &tunnelGate{t: t, target: u, streams: map[*sseWriter]bool{}}
	g.proxy = &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(u) }}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return g, srv
}

func (g *tunnelGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/stream"):
		g.stream(w, r)
	case strings.HasSuffix(r.URL.Path, "/heartbeat"):
		body, _ := io.ReadAll(r.Body)
		var hb struct {
			Features []string             `json:"features"`
			Tunnel   *models.TunnelReport `json:"tunnel"`
		}
		if json.Unmarshal(body, &hb) == nil {
			g.mu.Lock()
			g.beats = append(g.beats, beat{at: time.Now(), features: hb.Features, tunnel: hb.Tunnel})
			g.mu.Unlock()
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		g.proxy.ServeHTTP(w, r)
	default:
		g.proxy.ServeHTTP(w, r)
	}
}

// sseWriter writes whole events to one agent stream.
type sseWriter struct {
	mu sync.Mutex
	w  http.ResponseWriter
	f  http.Flusher
}

func (s *sseWriter) event(raw []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.w.Write(raw)
	s.f.Flush()
}

func tunnelEvent(a models.TunnelAssignment) []byte {
	data, _ := json.Marshal(a)
	return []byte("event: tunnel\ndata: " + string(data) + "\n\n")
}

// stream relays the orchestrator's stream to the agent event by event,
// without its "tunnel" events, and sends the test's assignment first.
func (g *tunnelGate) stream(w http.ResponseWriter, r *http.Request) {
	up := g.target.ResolveReference(&url.URL{Path: r.URL.Path, RawQuery: r.URL.RawQuery})
	req, _ := http.NewRequestWithContext(r.Context(), r.Method, up.String(), nil)
	req.Header = r.Header.Clone()
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	f, _ := w.(http.Flusher)
	if resp.StatusCode != http.StatusOK || f == nil {
		_, _ = io.Copy(w, resp.Body)
		return
	}
	f.Flush()
	s := &sseWriter{w: w, f: f}
	g.mu.Lock()
	g.streams[s] = true
	if g.assign != nil {
		s.event(tunnelEvent(*g.assign))
	}
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.streams, s); g.mu.Unlock() }()

	br := bufio.NewReader(resp.Body)
	var ev bytes.Buffer
	for {
		line, err := br.ReadBytes('\n')
		ev.Write(line)
		if err != nil {
			return
		}
		if len(bytes.TrimRight(line, "\r\n")) > 0 {
			continue
		}
		if !bytes.HasPrefix(ev.Bytes(), []byte("event: tunnel\n")) {
			s.event(ev.Bytes())
		}
		ev.Reset()
	}
}

// send sets the assignment new streams get and pushes it down the open ones.
// nil sends nothing (the orchestrator stays silent about tunnels).
func (g *tunnelGate) send(a *models.TunnelAssignment) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.assign = a
	if a == nil {
		return
	}
	for s := range g.streams {
		s.event(tunnelEvent(*a))
	}
}

func (g *tunnelGate) beatsSince(t time.Time) []beat {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []beat
	for _, b := range g.beats {
		if !b.at.Before(t) {
			out = append(out, b)
		}
	}
	return out
}

// waitTunnel waits for a beat after since whose tunnel report satisfies ok.
func (g *tunnelGate) waitTunnel(t *testing.T, step string, since time.Time, ok func(*models.TunnelReport) bool) *models.TunnelReport {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		for _, b := range g.beatsSince(since) {
			if ok(b.tunnel) {
				return b.tunnel
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	var last *models.TunnelReport
	if bs := g.beatsSince(since); len(bs) > 0 {
		last = bs[len(bs)-1].tunnel
	}
	t.Fatalf("%s: no matching tunnel report; last %+v", step, last)
	return nil
}

func tunnelFile(dataDir string) string { return filepath.Join(dataDir, "state", "tunnel.bin") }

// TestSandboxTunnelAgent: the dry agent announces tunnel_cloudflared, runs
// the assigned connector through two failed starts to a connection,
// reports each state, keeps the assignment encrypted, starts the connector
// again from it after a restart without the orchestrator, and stops it and
// deletes the file when the assignment is withdrawn.
func TestSandboxTunnelAgent(t *testing.T) {
	t.Parallel()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	stack, orch := startDryOrchestratorEnv(t, bin, root)
	gate, gateSrv := newTunnelGate(t, stack.base)
	rig := &pushRig{t: t, bin: bin, root: root, stack: stack, orch: orch}

	dataDir := filepath.Join(root, "tedge")
	args := []string{
		"-dry-run", "-orchestrator", gateSrv.URL,
		"-fqdn", "tedge.sandbox.test",
		"-api-port", fmt.Sprint(freePort(t)),
		"-data-dir", dataDir,
	}
	env := []string{"NP_DRY_RUN_HEARTBEAT_INTERVAL=1s", "NP_DRY_RUN_TUNNEL_FAIL=2"}
	edge := startProcess(t, bin.agent, args, env...)
	t.Cleanup(edge.stop)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("agent log tail:\n%s", edge.logTail(8000))
		}
	})
	edgeID := stack.adoptAgent(t, "tedge.sandbox.test", "tedge")

	// The dry agent can run the simulated connector and says so.
	start := time.Now()
	waitFor(t, 30*time.Second, func() bool {
		for _, b := range gate.beatsSince(start) {
			for _, f := range b.features {
				if f == models.AgentFeatureTunnelCloudflared {
					return true
				}
			}
		}
		return false
	})
	for _, b := range gate.beatsSince(start) {
		if b.tunnel != nil {
			t.Fatalf("tunnel reported before any assignment: %+v", b.tunnel)
		}
	}

	// A domain, so the agent has a cleanly applied state for the offline start.
	rig.domain(edgeID, "tapp", nil)
	waitFor(t, 30*time.Second, func() bool { _, err := os.Stat(stateFile(dataDir)); return err == nil })

	// Assigned: two simulated start failures are reported as down with the
	// reason, then the connector connects.
	assigned := time.Now()
	gate.send(&models.TunnelAssignment{Type: "cloudflare", TunnelID: "tun-sandbox", Token: sandboxConnectorToken})
	down := gate.waitTunnel(t, "failed start", assigned, func(r *models.TunnelReport) bool {
		return r != nil && r.State == models.TunnelConnectorDown
	})
	if down.Error == "" || down.TunnelID != "tun-sandbox" || down.Type != "cloudflare" {
		t.Fatalf("down report %+v", down)
	}
	up := gate.waitTunnel(t, "recovery", assigned, func(r *models.TunnelReport) bool {
		return r != nil && r.State == models.TunnelConnectorConnected
	})
	if up.Connections != 4 || up.Version != "dry-run" || up.Error != "" {
		t.Fatalf("connected report %+v", up)
	}

	// Kept encrypted, the token nowhere in clear: not in the file, not in the log.
	waitFor(t, 10*time.Second, func() bool { _, err := os.Stat(tunnelFile(dataDir)); return err == nil })
	assertNoKeyMaterial(t, tunnelFile(dataDir), sandboxConnectorToken, "tun-sandbox")
	if strings.Contains(edge.logTail(1<<22), sandboxConnectorToken) {
		t.Fatal("connector token in the agent log")
	}

	// Offline start: orchestrator off, agent restarted (no failures this
	// time). The connector starts from the stored assignment.
	orch.proc.terminate(10 * time.Second)
	edge.terminate(10 * time.Second)
	gate.send(nil)
	edge = startProcess(t, bin.agent, args, "NP_DRY_RUN_HEARTBEAT_INTERVAL=1s")
	t.Cleanup(edge.stop)
	waitFor(t, 20*time.Second, func() bool {
		log := edge.logTail(1 << 20)
		return strings.Contains(log, "Tunnel: starting the stored connector") && strings.Contains(log, "Tunnel: connector started")
	})
	if !strings.Contains(edge.logTail(1<<20), "Offline start: serving the last applied state") {
		t.Fatalf("agent did not take the offline start:\n%s", edge.logTail(4000))
	}

	// Orchestrator back, still no assignment sent: the first beats report the
	// connector the agent started on its own.
	back := time.Now()
	orch.start()
	gate.waitTunnel(t, "offline-started connector", back, func(r *models.TunnelReport) bool {
		return r != nil && r.State == models.TunnelConnectorConnected && r.TunnelID == "tun-sandbox"
	})

	// Withdrawn: the connector stops, the report goes away and so does the file.
	withdrawn := time.Now()
	gate.send(&models.TunnelAssignment{})
	waitFor(t, 30*time.Second, func() bool {
		bs := gate.beatsSince(withdrawn)
		_, err := os.Stat(tunnelFile(dataDir))
		return len(bs) > 0 && bs[len(bs)-1].tunnel == nil && os.IsNotExist(err)
	})
	if !strings.Contains(edge.logTail(1<<20), "Tunnel: connector stopped") {
		t.Fatalf("connector not stopped:\n%s", edge.logTail(4000))
	}
	if strings.Contains(edge.logTail(1<<22), sandboxConnectorToken) {
		t.Fatal("connector token in the agent log")
	}

	// Deleted while the agent was down: after its restart it runs the stored
	// connector only until the orchestrator answers that it is not adopted,
	// then stops it and deletes the stored assignment.
	reassigned := time.Now()
	gate.send(&models.TunnelAssignment{Type: "cloudflare", TunnelID: "tun-sandbox", Token: sandboxConnectorToken})
	gate.waitTunnel(t, "reassigned", reassigned, func(r *models.TunnelReport) bool {
		return r != nil && r.State == models.TunnelConnectorConnected
	})
	waitFor(t, 10*time.Second, func() bool { _, err := os.Stat(tunnelFile(dataDir)); return err == nil })
	edge.terminate(10 * time.Second)
	gate.send(nil)
	stack.api.del("/api/v1/agents/" + edgeID + "?cascade=true")
	waitFor(t, 60*time.Second, func() bool {
		var list []struct {
			ID string `json:"id"`
		}
		stack.api.get("/api/v1/agents", &list)
		for _, a := range list {
			if a.ID == edgeID {
				return false
			}
		}
		return true
	})
	edge = startProcess(t, bin.agent, args, "NP_DRY_RUN_HEARTBEAT_INTERVAL=1s")
	t.Cleanup(edge.stop)
	waitFor(t, 30*time.Second, func() bool {
		_, err := os.Stat(tunnelFile(dataDir))
		return os.IsNotExist(err)
	})
	waitFor(t, 10*time.Second, func() bool {
		return strings.Contains(edge.logTail(1<<20), "Tunnel: assignment withdrawn")
	})
}

// TestSandboxTunnelAgentDown: NP_DRY_RUN_TUNNEL_FAIL=down runs a connector
// that never connects; the agent reports it as down (after the start grace)
// and does not hide it as connected. The feature can be switched off.
func TestSandboxTunnelAgentDown(t *testing.T) {
	t.Parallel()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	stack, _ := startDryOrchestratorEnv(t, bin, root)
	gate, gateSrv := newTunnelGate(t, stack.base)

	agent := func(name string, env ...string) *process {
		args := []string{
			"-dry-run", "-orchestrator", gateSrv.URL,
			"-fqdn", name + ".sandbox.test",
			"-api-port", fmt.Sprint(freePort(t)),
			"-data-dir", filepath.Join(root, name),
		}
		p := startProcess(t, bin.agent, args, append([]string{"NP_DRY_RUN_HEARTBEAT_INTERVAL=1s"}, env...)...)
		t.Cleanup(p.stop)
		return p
	}
	edge := agent("tdown", "NP_DRY_RUN_TUNNEL_FAIL=down")
	agent("tnone", "NP_AGENT_FEATURES_DISABLE=tunnel_cloudflared")
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("agent log tail:\n%s", edge.logTail(8000))
		}
	})
	stack.adoptAgent(t, "tdown.sandbox.test", "tdown")
	stack.adoptAgent(t, "tnone.sandbox.test", "tnone")

	assigned := time.Now()
	gate.send(&models.TunnelAssignment{Type: "cloudflare", TunnelID: "tun-down", Token: sandboxConnectorToken})
	rep := gate.waitTunnel(t, "down", assigned, func(r *models.TunnelReport) bool {
		return r != nil && r.State == models.TunnelConnectorDown
	})
	if rep.Connections != 0 || rep.Error == "" {
		t.Fatalf("down report %+v", rep)
	}
	for _, b := range gate.beatsSince(assigned) {
		if b.tunnel != nil && b.tunnel.State == models.TunnelConnectorConnected {
			t.Fatalf("a connector that never connects reported %+v", b.tunnel)
		}
	}

	// The agent with the feature switched off announces none and ignores
	// the assignment (only tdown reports a tunnel).
	time.Sleep(3 * time.Second)
	reporting := 0
	withFeature := 0
	for _, b := range gate.beatsSince(assigned) {
		has := false
		for _, f := range b.features {
			has = has || f == models.AgentFeatureTunnelCloudflared
		}
		if has {
			withFeature++
		}
		if b.tunnel != nil {
			reporting++
		}
		if b.tunnel != nil && !has {
			t.Fatalf("an agent without the feature reported a tunnel: %+v", b.tunnel)
		}
	}
	if reporting == 0 || withFeature == 0 {
		t.Fatalf("beats with a tunnel %d, with the feature %d", reporting, withFeature)
	}
}
