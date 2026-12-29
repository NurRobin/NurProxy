//go:build sandbox

package sandbox

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// streamGate is a reverse proxy in front of the orchestrator, like an
// operator's nginx: it sets X-Forwarded-For and can refuse and cut the agent
// stream while every other request (heartbeats) still passes.
type streamGate struct {
	proxy *httputil.ReverseProxy
	mu    sync.Mutex
	block bool
	open  map[*http.Request]context.CancelFunc
}

func newStreamGate(t *testing.T, target string) (*streamGate, *httptest.Server) {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	g := &streamGate{open: map[*http.Request]context.CancelFunc{}}
	g.proxy = &httputil.ReverseProxy{
		Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(u); pr.SetXForwarded() },
		FlushInterval: -1,
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return g, srv
}

func (g *streamGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/stream") {
		g.proxy.ServeHTTP(w, r)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	g.mu.Lock()
	if g.block {
		g.mu.Unlock()
		http.Error(w, "stream blocked", http.StatusBadGateway)
		return
	}
	r = r.WithContext(ctx)
	g.open[r] = cancel
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.open, r); g.mu.Unlock() }()
	g.proxy.ServeHTTP(w, r)
}

// setBlocked refuses new streams and cuts the open ones (true), or lets them through again.
func (g *streamGate) setBlocked(b bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.block = b
	if b {
		for _, cancel := range g.open {
			cancel()
		}
	}
}

type listedAgentConn struct {
	ID         string    `json:"id"`
	LastSeen   time.Time `json:"last_seen"`
	Connection *struct {
		StreamConnected bool      `json:"stream_connected"`
		Since           time.Time `json:"since"`
		Reconnects24h   int       `json:"reconnects_24h"`
		Family          string    `json:"family"`
		ViaProxy        bool      `json:"via_proxy"`
	} `json:"connection"`
}

// TestSandboxAgentConnectionState: GET /agents reports each agent's stream
// (family, proxy, reconnects) and lets the dashboard see an agent whose
// heartbeats arrive while its stream does not.
func TestSandboxAgentConnectionState(t *testing.T) {
	t.Parallel()
	bin := buildBinaries(t, repoRoot(t))
	root := t.TempDir()
	stack, _ := startDryOrchestratorEnv(t, bin, root)
	g, gate := newStreamGate(t, stack.base)

	agent := func(name, orchestrator string) (*process, []string, []string) {
		args := []string{
			"-dry-run", "-orchestrator", orchestrator,
			"-fqdn", name + ".sandbox.test",
			"-api-port", fmt.Sprint(freePort(t)),
			"-data-dir", filepath.Join(root, name),
		}
		env := []string{"NP_DRY_RUN_HEARTBEAT_INTERVAL=2s"}
		p := startProcess(t, bin.agent, args, env...)
		t.Cleanup(p.stop)
		return p, args, env
	}
	direct, directArgs, directEnv := agent("direct", stack.base)
	_, _, _ = agent("proxied", gate.URL)
	directID := stack.adoptAgent(t, "direct.sandbox.test", "direct")
	proxiedID := stack.adoptAgent(t, "proxied.sandbox.test", "proxied")

	conn := func(id string) listedAgentConn {
		var list []listedAgentConn
		stack.api.get("/api/v1/agents", &list)
		for _, a := range list {
			if a.ID == id {
				return a
			}
		}
		t.Fatalf("agent %s not listed", id)
		return listedAgentConn{}
	}
	waitConn := func(step, id string, ok func(a listedAgentConn) bool) listedAgentConn {
		t.Helper()
		var last listedAgentConn
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			if last = conn(id); last.Connection != nil && ok(last) {
				return last
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("%s: agent %s connection = %+v", step, id, last.Connection)
		return last
	}

	waitConn("direct", directID, func(a listedAgentConn) bool {
		c := a.Connection
		return c.StreamConnected && c.Family == "ipv4" && !c.ViaProxy
	})
	waitConn("proxied", proxiedID, func(a listedAgentConn) bool {
		c := a.Connection
		return c.StreamConnected && c.Family == "ipv4" && c.ViaProxy
	})

	// An agent restart is a reconnect; the first stream was not.
	if c := conn(directID).Connection; c.Reconnects24h != 0 {
		t.Fatalf("reconnects before any reconnect = %d", c.Reconnects24h)
	}
	direct.terminate(10 * time.Second)
	direct = startProcess(t, bin.agent, directArgs, directEnv...)
	t.Cleanup(direct.stop)
	waitConn("after restart", directID, func(a listedAgentConn) bool {
		return a.Connection.StreamConnected && a.Connection.Reconnects24h == 1
	})

	// The proxy cuts the stream but passes heartbeats: the stream is down
	// and last_seen keeps moving past the time it went down.
	g.setBlocked(true)
	down := waitConn("stream cut", proxiedID, func(a listedAgentConn) bool {
		return !a.Connection.StreamConnected && a.LastSeen.Sub(a.Connection.Since) >= 3*time.Second
	})
	if down.Connection.Family != "" || down.Connection.ViaProxy {
		t.Fatalf("a closed stream keeps no origin: %+v", down.Connection)
	}

	g.setBlocked(false)
	waitConn("stream back", proxiedID, func(a listedAgentConn) bool {
		return a.Connection.StreamConnected && a.Connection.ViaProxy && a.Connection.Reconnects24h >= 1
	})
}
