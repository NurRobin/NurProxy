package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// reachAgent plays the agent side of a probe: it answers each reach_probe
// event on the stream with ready, and serves the answer when answer is true.
type reachAgent struct {
	t       *testing.T
	h       http.Handler
	answer  bool
	ready   func(req models.ReachProbeRequest) models.ReachProbeReady
	serving chan models.ReachProbeRequest
}

func (a *reachAgent) run(ctx context.Context, events <-chan agenthub.Event) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-events:
			if ev.Type != agenthub.EventReachProbe {
				continue
			}
			var req models.ReachProbeRequest
			if err := json.Unmarshal(ev.Data, &req); err != nil || !req.Valid() {
				a.t.Errorf("bad reach_probe payload %s", ev.Data)
				return
			}
			if a.answer {
				a.serving <- req
			}
			ready := models.ReachProbeReady{Nonce: req.Nonce, Installed: a.answer, Mode: "built-in"}
			if a.ready != nil {
				ready = a.ready(req)
			}
			w := doRequestWithAuth(a.t, a.h, "POST", "/api/v1/agents/agent-1/reach/ready", ready, liveTestToken)
			if w.Code != http.StatusOK {
				a.t.Errorf("ready: %d %s", w.Code, w.Body.String())
			}
		}
	}
}

// edge is a fake public edge: port 80 serves the probe answer the agent
// announced, every other port is closed.
type edge struct {
	srv     *httptest.Server
	current chan models.ReachProbeRequest
	mu      sync.Mutex
	req     models.ReachProbeRequest
}

func newEdge(t *testing.T) *edge {
	e := &edge{current: make(chan models.ReachProbeRequest, 4)}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		select {
		case e.req = <-e.current:
		default:
		}
		if e.req.Nonce != "" && r.URL.Path == models.ReachProbePath+e.req.Nonce {
			fmt.Fprint(w, e.req.Answer)
			return
		}
		fmt.Fprint(w, "router login")
	}))
	t.Cleanup(e.srv.Close)
	return e
}

// dialer sends port 80 of any address to the edge and refuses the rest. It
// records what was dialed; the families of one check dial side by side.
func (e *edge) dialer(dialed *[]string) func(ctx context.Context, network, address string) (net.Conn, error) {
	var mu sync.Mutex
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		*dialed = append(*dialed, address)
		mu.Unlock()
		if strings.HasSuffix(address, ":80") {
			return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(e.srv.URL, "http://"))
		}
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
	}
}

func reachTestServer(t *testing.T, publicIP, publicIP6 string) (*Server, http.Handler, *agenthub.Hub) {
	t.Helper()
	srv, _ := testServer(t)
	hub := agenthub.New()
	srv.SetAgentHub(hub, nil)
	h := srv.Handler()
	seedLiveTopology(t, srv)
	a, _ := srv.db.GetAgent("agent-1")
	a.PublicIP, a.PublicIP6 = publicIP, publicIP6
	if err := srv.db.UpdateAgent(a); err != nil {
		t.Fatal(err)
	}
	srv.reach.readyWait = 3 * time.Second
	srv.reach.retryAfter = 10 * time.Millisecond
	srv.reach.confirmAfter = time.Millisecond
	return srv, h, hub
}

func reachRows(t *testing.T, srv *Server) map[string]models.AgentReachability {
	t.Helper()
	rows, err := srv.db.ListAgentReachability("agent-1")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]models.AgentReachability{}
	for _, r := range rows {
		out[fmt.Sprintf("%s/%d", r.Family, r.Port)] = r
	}
	return out
}

func expectRow(t *testing.T, rows map[string]models.AgentReachability, key string, state models.ReachState, cause string) {
	t.Helper()
	r, ok := rows[key]
	if !ok || r.State != state || r.Cause != cause || r.Vantage != models.ReachVantageOrchestrator {
		t.Errorf("%s = %+v, want %s/%s from the orchestrator", key, r, state, cause)
	}
}

// TestReachCheckBuiltIn: the orchestrator sends reach_probe to an agent that
// announced the feature, waits for its ready message and dials only the
// reported address on 80 and 443. Port 80 answers with the one-time answer,
// 443 is closed.
func TestReachCheckBuiltIn(t *testing.T) {
	srv, h, hub := reachTestServer(t, "203.0.113.10", "")
	e := newEdge(t)
	var dialed []string
	srv.reach.dial = e.dialer(&dialed)
	beatFrom(t, h, "198.51.100.7:4000", map[string]any{"features": []string{models.AgentFeatureReachProbe}})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, unsubscribe := hub.SubscribeStream("agent-1", "s1")
	defer unsubscribe()
	agent := &reachAgent{t: t, h: h, answer: true, serving: e.current}
	go agent.run(ctx, events)

	srv.runReachCheck(ctx, "agent-1")
	rows := reachRows(t, srv)
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want v4 80 and 443", rows)
	}
	expectRow(t, rows, "v4/80", models.ReachReachable, models.ReachCauseOK)
	expectRow(t, rows, "v4/443", models.ReachUnreachable, models.ReachCauseRefused)
	for _, d := range dialed {
		if d != "203.0.113.10:80" && d != "203.0.113.10:443" {
			t.Errorf("dialed %s, only the reported address on 80/443 is allowed", d)
		}
	}

	// The API returns them.
	cookie := setupAdmin(t, h)
	w := doRequest(t, h, "GET", "/api/v1/agents/agent-1/reachability", nil, cookie)
	var resp reachabilityResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &resp) != nil || len(resp.Results) != 2 || resp.Hairpin {
		t.Fatalf("GET reachability: %d %s", w.Code, w.Body.String())
	}
}

// TestReachCheckWithoutFeature: an older agent gets no event; port 80 is
// open but nothing proves who answered.
func TestReachCheckWithoutFeature(t *testing.T) {
	srv, h, hub := reachTestServer(t, "203.0.113.10", "")
	e := newEdge(t)
	var dialed []string
	srv.reach.dial = e.dialer(&dialed)
	beatFrom(t, h, "198.51.100.7:4000", map[string]any{"features": []string{}})
	events, unsubscribe := hub.SubscribeStream("agent-1", "s1")
	defer unsubscribe()

	srv.runReachCheck(context.Background(), "agent-1")
	if got := drain(events); len(got) != 0 {
		t.Fatalf("events to an agent without the feature: %v", got)
	}
	expectRow(t, reachRows(t, srv), "v4/80", models.ReachUnknown, models.ReachCauseIdentityUnknown)
}

// TestReachCheckHairpin: the agent's heartbeat comes from a private address,
// so the orchestrator sits in its network. A success is only probable, a
// failure says nothing.
func TestReachCheckHairpin(t *testing.T) {
	srv, h, hub := reachTestServer(t, "203.0.113.10", "")
	e := newEdge(t)
	var dialed []string
	srv.reach.dial = e.dialer(&dialed)
	beatFrom(t, h, "192.168.1.20:4000", map[string]any{"features": []string{models.AgentFeatureReachProbe}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, unsubscribe := hub.SubscribeStream("agent-1", "s1")
	defer unsubscribe()
	go (&reachAgent{t: t, h: h, answer: true, serving: e.current}).run(ctx, events)

	srv.runReachCheck(ctx, "agent-1")
	rows := reachRows(t, srv)
	expectRow(t, rows, "v4/80", models.ReachReachable, models.ReachCauseHairpin)
	expectRow(t, rows, "v4/443", models.ReachUnknown, models.ReachCauseHairpinInconclusive)
	if !strings.Contains(rows["v4/443"].Detail, "refused") {
		t.Errorf("hairpin detail lost the underlying cause: %q", rows["v4/443"].Detail)
	}
}

// TestReachCheckNeverProbesPrivateOrCGNAT: such addresses are classified
// without a single dial.
func TestReachCheckNeverProbesPrivateOrCGNAT(t *testing.T) {
	srv, _, _ := reachTestServer(t, "100.64.3.4", "fd00::1")
	srv.reach.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		t.Errorf("dialed %s", address)
		return nil, fmt.Errorf("no")
	}
	srv.runReachCheck(context.Background(), "agent-1")
	rows := reachRows(t, srv)
	expectRow(t, rows, "v4/80", models.ReachUnreachable, models.ReachCauseCGNAT)
	expectRow(t, rows, "v6/443", models.ReachUnknown, models.ReachCauseNotPublic)
}

// TestReachCheckDryRunSimulation: a dry-run orchestrator dials nothing
// outside loopback; the dry-run agent's simulation decides, and v4 down with
// v6 up reads as DS-Lite. Domains stay active.
func TestReachCheckDryRunSimulation(t *testing.T) {
	srv, h, hub := reachTestServer(t, "192.0.2.44", "2001:db8::66")
	srv.SetDryRun(true, true)
	srv.reach.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		t.Errorf("a dry-run orchestrator dialed %s", address)
		return nil, fmt.Errorf("no")
	}
	beatFrom(t, h, "127.0.0.1:4000", map[string]any{"features": []string{models.AgentFeatureReachProbe}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, unsubscribe := hub.SubscribeStream("agent-1", "s1")
	defer unsubscribe()
	agent := &reachAgent{t: t, h: h, serving: make(chan models.ReachProbeRequest, 4),
		ready: func(req models.ReachProbeRequest) models.ReachProbeReady {
			return models.ReachProbeReady{Nonce: req.Nonce, Installed: true, Simulated: map[string]string{"v4": "down", "v6": "up"}}
		}}
	go agent.run(ctx, events)

	srv.runReachCheck(ctx, "agent-1")
	rows := reachRows(t, srv)
	expectRow(t, rows, "v4/80", models.ReachUnreachable, models.ReachCauseDSLite)
	expectRow(t, rows, "v4/443", models.ReachUnreachable, models.ReachCauseDSLite)
	expectRow(t, rows, "v6/80", models.ReachReachable, models.ReachCauseOK)
	expectRow(t, rows, "v6/443", models.ReachReachable, models.ReachCauseOK)
	if d, _ := srv.db.ListDomainsByAgent("agent-1"); len(d) != 1 || d[0].Status != models.DomainStatusActive {
		t.Fatalf("domain after the check = %+v, want it active", d)
	}
}

// TestReachAlertDebounced: edge_unreachable is written only when a second
// check confirms the first, and not again while the outage lasts.
func TestReachAlertDebounced(t *testing.T) {
	srv, _, _ := reachTestServer(t, "203.0.113.10", "")
	srv.reach.dial = func(_ context.Context, network, _ string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
	}
	alerts := func() int {
		entries, _, err := srv.db.QueryAuditLog(db.AuditFilter{EntityTypes: []string{"agent"}, EntityID: "agent-1", Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range entries {
			if e.Action == "edge_unreachable" {
				n++
			}
		}
		return n
	}
	ctx := context.Background()
	srv.runReachCheck(ctx, "agent-1")
	if alerts() != 0 {
		t.Fatal("alert after a single check")
	}
	if !srv.reachRunning("agent-1") {
		t.Fatal("no confirmation check scheduled")
	}
	srv.runReachCheck(ctx, "agent-1")
	srv.runReachCheck(ctx, "agent-1")
	srv.runReachCheck(ctx, "agent-1")
	if n := alerts(); n != 1 {
		t.Fatalf("edge_unreachable written %d times, want once", n)
	}
}

// TestReachCheckingOnlyWhenSoon: a check minutes away (the confirmation after
// a failure) is not shown as running; one requested now is.
func TestReachCheckingOnlyWhenSoon(t *testing.T) {
	var srv Server
	srv.requestReachCheck("agent-1", 2*time.Minute)
	if !srv.reachRunning("agent-1") {
		t.Fatal("check not scheduled")
	}
	if srv.reachChecking("agent-1") {
		t.Fatal("check two minutes away reported as checking")
	}
	srv.requestReachCheck("agent-1", 0)
	if !srv.reachChecking("agent-1") {
		t.Fatal("check requested now not reported as checking")
	}
}

// TestReachReadyOnlyForOwnNonce: a ready message for a nonce the
// orchestrator did not send to this agent is refused.
func TestReachReadyOnlyForOwnNonce(t *testing.T) {
	srv, h, _ := reachTestServer(t, "203.0.113.10", "")
	w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/reach/ready",
		models.ReachProbeReady{Nonce: "0123456789abcdef0123456789abcdef", Installed: true}, liveTestToken)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown nonce: %d", w.Code)
	}
	srv.reach.mu.Lock()
	srv.reach.init()
	srv.reach.waiting["0123456789abcdef0123456789abcdef"] = reachWait{agentID: "agent-2", ch: make(chan models.ReachProbeReady, 1)}
	srv.reach.mu.Unlock()
	w = doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/reach/ready",
		models.ReachProbeReady{Nonce: "0123456789abcdef0123456789abcdef", Installed: true}, liveTestToken)
	if w.Code != http.StatusNotFound {
		t.Fatalf("another agent's nonce: %d", w.Code)
	}
}

// TestReachCheckEndpoint: POST .../reachability/check schedules a check;
// the heartbeat that changes the address does too.
func TestReachCheckEndpoint(t *testing.T) {
	srv, h, _ := reachTestServer(t, "", "")
	cookie := setupAdmin(t, h)
	if w := doRequest(t, h, "POST", "/api/v1/agents/agent-1/reachability/check", nil, cookie); w.Code != http.StatusAccepted {
		t.Fatalf("check: %d %s", w.Code, w.Body.String())
	}
	if ids := srv.takeDueReach(); len(ids) != 1 || ids[0] != "agent-1" {
		t.Fatalf("due after the request = %v", ids)
	}
	srv.runReachCheck(context.Background(), "agent-1")

	beatFrom(t, h, "198.51.100.7:4000", map[string]any{"public_ip": "203.0.113.99"})
	srv.reach.mu.Lock()
	_, due := srv.reach.due["agent-1"]
	srv.reach.mu.Unlock()
	if !due {
		t.Fatal("no check scheduled after an address change")
	}
	if w := doRequest(t, h, "POST", "/api/v1/agents/nope/reachability/check", nil, cookie); w.Code != http.StatusNotFound {
		t.Fatalf("unknown agent: %d", w.Code)
	}
}
