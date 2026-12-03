package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/reachprobe"
	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/reach"
)

const peerToken = "peer-token-0123456789"

// addPeer adds agent-2 ("edge2") with the given addresses, connected and
// announcing reach_prober. It returns its stream.
func addPeer(t *testing.T, srv *Server, hub *agenthub.Hub, ip4, ip6 string, features ...string) <-chan agenthub.Event {
	t.Helper()
	if err := srv.db.CreateAgent(&models.Agent{
		ID: "agent-2", Name: "edge2", FQDN: "edge2.example.com", TokenHash: auth.HashToken(peerToken),
		DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted, PublicIP: ip4, PublicIP6: ip6,
	}); err != nil {
		t.Fatal(err)
	}
	if features == nil {
		features = []string{models.AgentFeatureReachProber}
	}
	srv.live.record("agent-2", time.Now(), nil, nil, features)
	events, unsubscribe := hub.SubscribeStream("agent-2", "peer")
	t.Cleanup(unsubscribe)
	return events
}

// runPeer hands every reach_probe_run event to handle.
func runPeer(ctx context.Context, events <-chan agenthub.Event, handle func(models.ReachProbeRun)) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-events:
			if ev.Type != agenthub.EventReachProbeRun {
				continue
			}
			var run models.ReachProbeRun
			if err := json.Unmarshal(ev.Data, &run); err == nil {
				handle(run)
			}
		}
	}
}

func postReport(t *testing.T, h http.Handler, agentID, token string, report models.ReachProbeReport) int {
	return doRequestWithAuth(t, h, "POST", "/api/v1/agents/"+agentID+"/reach/report", report, token).Code
}

// TestReachPeerPreferred: a peer in another network checks the agent with the
// real prober code, and its view wins over the orchestrator's. The
// orchestrator would be a hairpin here (the agent's heartbeat comes from a
// private address), the peer is not: a refused port stays refused instead of
// "inconclusive". The rows name the peer as vantage.
func TestReachPeerPreferred(t *testing.T) {
	srv, h, hub := reachTestServer(t, "203.0.113.10", "")
	e := newEdge(t)
	var orchDialed []string
	srv.reach.dial = e.dialer(&orchDialed)
	beatFrom(t, h, "192.168.1.20:4000", map[string]any{"features": []string{models.AgentFeatureReachProbe}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, unsubscribe := hub.SubscribeStream("agent-1", "s1")
	defer unsubscribe()
	go (&reachAgent{t: t, h: h, answer: true, serving: e.current}).run(ctx, events)

	peerEvents := addPeer(t, srv, hub, "198.51.100.20", "")
	var peerDialed []string
	prober := reachprobe.NewProber(ctx, func(_ context.Context, rep models.ReachProbeReport) error {
		if code := postReport(t, h, "agent-2", peerToken, rep); code != http.StatusOK {
			return fmt.Errorf("report: %d", code)
		}
		return nil
	}, false).WithDialer(e.dialer(&peerDialed))
	var runs []models.ReachProbeRun
	go runPeer(ctx, peerEvents, func(run models.ReachProbeRun) {
		runs = append(runs, run)
		prober.Handle(run)
	})

	srv.runReachCheck(ctx, "agent-1")
	rows := reachRows(t, srv)
	for key, want := range map[string]string{"v4/80": "reachable/ok", "v4/443": "unreachable/refused"} {
		r := rows[key]
		if got := string(r.State) + "/" + r.Cause; got != want || r.Vantage != "agent-2" {
			t.Errorf("%s = %+v, want %s from agent-2", key, r, want)
		}
	}
	if len(orchDialed) != 0 {
		t.Errorf("the orchestrator dialed %v although a peer checked", orchDialed)
	}
	if len(runs) != 1 || runs[0].Target != "203.0.113.10" || runs[0].Nonce == "" || runs[0].AnswerSHA256 == "" || runs[0].Host != "app.example.com" {
		t.Fatalf("runs = %+v", runs)
	}
	for _, d := range peerDialed {
		if d != "203.0.113.10:80" && d != "203.0.113.10:443" {
			t.Errorf("the peer dialed %s", d)
		}
	}

	// The API names the peer.
	cookie := setupAdmin(t, h)
	w := doRequest(t, h, "GET", "/api/v1/agents/agent-1/reachability", nil, cookie)
	var resp reachabilityResponse
	if json.Unmarshal(w.Body.Bytes(), &resp) != nil || len(resp.Results) != 2 || resp.Results[0].VantageName != "edge2" {
		t.Fatalf("GET reachability: %d %s", w.Code, w.Body.String())
	}
}

// TestReachPeerSameNetworkNotChosen: a peer with the agent's own IPv4 address
// (behind the same NAT) or in its IPv6 /64 is no outside view; the
// orchestrator checks instead and the peer gets no event.
func TestReachPeerSameNetworkNotChosen(t *testing.T) {
	srv, _, hub := reachTestServer(t, "203.0.113.10", "2001:db8:1:2::10")
	e := newEdge(t)
	var dialed []string
	srv.reach.dial = e.dialer(&dialed)
	peerEvents := addPeer(t, srv, hub, "203.0.113.10", "2001:db8:1:2::99")
	srv.runReachCheck(context.Background(), "agent-1")
	if got := drain(peerEvents); len(got) != 0 {
		t.Fatalf("events to a peer in the same network: %v", got)
	}
	rows := reachRows(t, srv)
	if len(rows) != 4 {
		t.Fatalf("rows = %+v", rows)
	}
	for k, r := range rows {
		if r.Vantage != models.ReachVantageOrchestrator {
			t.Errorf("%s from %s, want the orchestrator", k, r.Vantage)
		}
	}
}

// TestReachPeerWithoutFeature: an agent that did not announce reach_prober
// (older, or NP_NO_REACH_PROBER) is never asked.
func TestReachPeerWithoutFeature(t *testing.T) {
	srv, _, hub := reachTestServer(t, "203.0.113.10", "")
	srv.reach.dial = newEdge(t).dialer(new([]string))
	peerEvents := addPeer(t, srv, hub, "198.51.100.20", "", models.AgentFeatureReachProbe)
	srv.runReachCheck(context.Background(), "agent-1")
	if got := drain(peerEvents); len(got) != 0 {
		t.Fatalf("events to an agent without reach_prober: %v", got)
	}
	if r := reachRows(t, srv)["v4/80"]; r.Vantage != models.ReachVantageOrchestrator {
		t.Fatalf("v4/80 = %+v", r)
	}
}

// TestReachPeerSilentFallsBack: a peer that never reports leaves the check to
// the orchestrator.
func TestReachPeerSilentFallsBack(t *testing.T) {
	srv, _, hub := reachTestServer(t, "203.0.113.10", "")
	srv.reach.reportWait = 100 * time.Millisecond
	var dialed []string
	srv.reach.dial = newEdge(t).dialer(&dialed)
	peerEvents := addPeer(t, srv, hub, "198.51.100.20", "")
	srv.runReachCheck(context.Background(), "agent-1")
	if got := drain(peerEvents); len(got) != 1 || got[0] != agenthub.EventReachProbeRun {
		t.Fatalf("peer events = %v", got)
	}
	rows := reachRows(t, srv)
	if rows["v4/80"].Vantage != models.ReachVantageOrchestrator || len(dialed) == 0 {
		t.Fatalf("rows = %+v, orchestrator dialed %v", rows, dialed)
	}
}

// TestReachPeerCannotFakeSuccess: a peer that claims "probe answered" without
// the answer, or success without any proof, gets "identity unknown"; the
// orchestrator then checks those ports itself and its verdict stands.
func TestReachPeerCannotFakeSuccess(t *testing.T) {
	srv, h, hub := reachTestServer(t, "203.0.113.10", "")
	srv.reach.dial = newEdge(t).dialer(new([]string))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, unsubscribe := hub.SubscribeStream("agent-1", "s1")
	defer unsubscribe()
	beatFrom(t, h, "198.51.100.7:4000", map[string]any{"features": []string{models.AgentFeatureReachProbe}})
	go (&reachAgent{t: t, h: h, answer: true, serving: make(chan models.ReachProbeRequest, 4)}).run(ctx, events)
	peerEvents := addPeer(t, srv, hub, "198.51.100.20", "")
	go runPeer(ctx, peerEvents, func(run models.ReachProbeRun) {
		postReport(t, h, "agent-2", peerToken, models.ReachProbeReport{Run: run.Run, Results: []models.ReachRunResult{
			{Port: 80, State: models.ReachReachable, Cause: models.ReachCauseOK, Body: "00000000000000000000000000000000"},
			{Port: 443, State: models.ReachReachable, Cause: models.ReachCauseOK},
		}})
	})
	srv.runReachCheck(ctx, "agent-1")
	rows := reachRows(t, srv)
	// The orchestrator's edge serves "router login" on 80 (the fake agent
	// does not feed it the answer) and refuses 443.
	expectRow(t, rows, "v4/80", models.ReachUnreachable, models.ReachCauseForeign)
	expectRow(t, rows, "v4/443", models.ReachUnreachable, models.ReachCauseRefused)
}

func TestJudgePeerResult(t *testing.T) {
	const answer = "fedcba9876543210fedcba9876543210"
	withRoute := models.ReachProbeRun{Nonce: "0123456789abcdef0123456789abcdef", AnswerSHA256: reach.AnswerDigest(answer),
		Fingerprints: []string{reach.AnswerDigest("cert")}}
	noRoute := models.ReachProbeRun{Fingerprints: []string{reach.AnswerDigest("cert")}}
	bare := models.ReachProbeRun{}
	up := func(body string) models.ReachProbeReport {
		return models.ReachProbeReport{Results: []models.ReachRunResult{{Port: 80, State: models.ReachReachable, Cause: models.ReachCauseOK, Body: body}}}
	}
	cases := []struct {
		name   string
		report models.ReachProbeReport
		run    models.ReachProbeRun
		want   models.ReachState
	}{
		{"answer matches", up(answer), withRoute, models.ReachReachable},
		{"wrong answer", up("00000000000000000000000000000000"), withRoute, models.ReachUnknown},
		{"route but no body (certificate claim)", up(""), withRoute, models.ReachUnknown},
		{"existing mode, certificate", up(""), noRoute, models.ReachReachable},
		{"no proof at all", up(""), bare, models.ReachUnknown},
		{"failure taken as is", models.ReachProbeReport{Results: []models.ReachRunResult{{Port: 80, State: models.ReachUnreachable, Cause: models.ReachCauseTimeout}}}, withRoute, models.ReachUnreachable},
		{"port missing", models.ReachProbeReport{}, withRoute, models.ReachUnknown},
	}
	for _, tc := range cases {
		if got := judgePeerResult(tc.report, 80, tc.run, answer); got.State != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, got, tc.want)
		}
	}
}

// TestReachReportOnlyFromProber: only the agent the run went to may report
// it, once, and only for the ports it named.
func TestReachReportOnlyFromProber(t *testing.T) {
	srv, h, hub := reachTestServer(t, "203.0.113.10", "")
	addPeer(t, srv, hub, "198.51.100.20", "")
	const run = "00112233445566778899aabbccddeeff"
	ch := make(chan models.ReachProbeReport, 1)
	srv.reach.mu.Lock()
	srv.reach.init()
	srv.reach.runs[run] = reachRunWait{proberID: "agent-2", ports: []int{80, 443}, ch: ch}
	srv.reach.mu.Unlock()
	ok := models.ReachRunResult{Port: 80, State: models.ReachUnreachable, Cause: models.ReachCauseRefused}

	if code := postReport(t, h, "agent-1", liveTestToken, models.ReachProbeReport{Run: run, Results: []models.ReachRunResult{ok}}); code != http.StatusNotFound {
		t.Fatalf("report from another agent: %d", code)
	}
	if code := postReport(t, h, "agent-2", peerToken, models.ReachProbeReport{Run: "ffffffffffffffffffffffffffffffff"}); code != http.StatusNotFound {
		t.Fatalf("unknown run: %d", code)
	}
	if code := postReport(t, h, "agent-2", liveTestToken, models.ReachProbeReport{Run: run}); code != http.StatusForbidden {
		t.Fatalf("agent-1's token for agent-2: %d", code)
	}
	if code := postReport(t, h, "agent-2", peerToken, models.ReachProbeReport{Run: run, Results: []models.ReachRunResult{ok}}); code != http.StatusOK {
		t.Fatalf("report: %d", code)
	}
	if got := <-ch; len(got.Results) != 1 || got.Results[0].Cause != models.ReachCauseRefused {
		t.Fatalf("delivered %+v", got)
	}
	if code := postReport(t, h, "agent-2", peerToken, models.ReachProbeReport{Run: run, Results: []models.ReachRunResult{ok}}); code != http.StatusNotFound {
		t.Fatalf("second report: %d", code)
	}
}

func TestCheckReachReport(t *testing.T) {
	ports := []int{80, 443}
	cases := map[string][]models.ReachRunResult{
		"port 22":            {{Port: 22, State: models.ReachUnknown, Cause: models.ReachCauseNotDialed}},
		"duplicate":          {{Port: 80, State: models.ReachUnknown, Cause: models.ReachCauseNotDialed}, {Port: 80, State: models.ReachUnknown, Cause: models.ReachCauseNotDialed}},
		"hairpin cause":      {{Port: 80, State: models.ReachReachable, Cause: models.ReachCauseHairpin}},
		"ds_lite cause":      {{Port: 80, State: models.ReachUnreachable, Cause: models.ReachCauseDSLite}},
		"bad state":          {{Port: 80, State: "maybe", Cause: models.ReachCauseOK}},
		"ok but unreachable": {{Port: 80, State: models.ReachUnreachable, Cause: models.ReachCauseOK}},
		"reachable refused":  {{Port: 80, State: models.ReachReachable, Cause: models.ReachCauseRefused}},
		"body too long":      {{Port: 80, State: models.ReachReachable, Cause: models.ReachCauseOK, Body: string(make([]byte, models.ReachProbeMaxBody+1))}},
		"three results":      {{Port: 80}, {Port: 443}, {Port: 8080}},
	}
	for name, results := range cases {
		rep := models.ReachProbeReport{Results: results}
		if msg := checkReachReport(&rep, ports); msg == "" {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestReachPeerOutside(t *testing.T) {
	cases := []struct {
		family, target, peer string
		dry, want            bool
	}{
		{"v4", "203.0.113.10", "198.51.100.20", false, true},
		{"v4", "203.0.113.10", "203.0.113.10", false, false},
		{"v4", "203.0.113.10", "10.0.0.2", false, false},
		{"v4", "203.0.113.10", "100.64.0.9", false, true}, // CGNAT can still dial out
		{"v4", "127.0.0.1", "127.0.0.2", true, true},
		{"v4", "127.0.0.1", "127.0.0.2", false, false},
		{"v4", "127.0.0.1", "127.0.0.1", true, false},
		{"v4", "203.0.113.10", "2001:db8::1", false, false},
		{"v6", "2001:db8:1:2::10", "2001:db8:1:3::10", false, true},
		{"v6", "2001:db8:1:2::10", "2001:db8:1:2:ffff::1", false, false},
		{"v6", "2001:db8:1:2::10", "fd00::1", false, false},
		{"v6", "2001:db8:1:2::10", "::ffff:198.51.100.20", false, false},
	}
	for _, tc := range cases {
		got := reachPeerOutside(tc.family, netip.MustParseAddr(tc.target), netip.MustParseAddr(tc.peer), tc.dry)
		if got != tc.want {
			t.Errorf("%s %s seen from %s (dry %v) = %v, want %v", tc.family, tc.target, tc.peer, tc.dry, got, tc.want)
		}
	}
}

// TestReachPeerRunDryRun: a dry-run orchestrator hands a peer a loopback
// target with the agent's ports, or the simulated outcome for any other
// address, and sends no run when it has neither.
func TestReachPeerRunDryRun(t *testing.T) {
	ready := &models.ReachProbeReady{Nonce: "0123456789abcdef0123456789abcdef", HTTPPort: 18080, HTTPSPort: 18443,
		Simulated: map[string]string{"v4": models.ReachSimRefused}}
	tgt := reachTarget{ready: ready, nonce: ready.Nonce, answer: "fedcba9876543210fedcba9876543210", sni: "app.sandbox.test"}

	run, ok := reachPeerRun("v4", netip.MustParseAddr("127.0.0.1"), true, tgt)
	if !ok || run.Ports[0].DialPort != 18080 || run.Ports[1].DialPort != 18443 || run.Simulated != "" ||
		run.AnswerSHA256 != reach.AnswerDigest(tgt.answer) {
		t.Fatalf("loopback run = %+v, %v", run, ok)
	}
	run, ok = reachPeerRun("v4", netip.MustParseAddr("192.0.2.44"), true, tgt)
	if !ok || run.Simulated != models.ReachSimRefused || run.Ports[0].DialPort != 0 {
		t.Fatalf("simulated run = %+v, %v", run, ok)
	}
	if _, ok := reachPeerRun("v6", netip.MustParseAddr("2001:db8::66"), true, tgt); ok {
		t.Fatal("a run without simulation for a non-loopback address in dry-run")
	}
	if _, ok := reachPeerRun("v4", netip.MustParseAddr("127.0.0.1"), false, tgt); ok {
		t.Fatal("a run for loopback outside dry-run")
	}
	if _, ok := reachPeerRun("v4", netip.MustParseAddr("100.64.0.1"), false, tgt); ok {
		t.Fatal("a run for a CGNAT address")
	}
	tgt.sni = "bücher.example"
	if run, ok := reachPeerRun("v4", netip.MustParseAddr("203.0.113.1"), false, tgt); !ok || run.Host != "" {
		t.Fatalf("unicode host: %+v, %v", run, ok)
	}
}
