package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/reach"
)

// fakeExternal is an external check service that records what it was asked
// and reports every port as open. Calls block while gate is open.
type fakeExternal struct {
	mu    sync.Mutex
	calls []string
	gate  chan struct{}
}

func (f *fakeExternal) Name() string                { return "Fake Check" }
func (f *fakeExternal) Vantage() string             { return models.ReachVantageExternalPrefix + "fake" }
func (f *fakeExternal) Supports(family string) bool { return family == "v4" }
func (f *fakeExternal) CheckTCP(ctx context.Context, addr netip.Addr, port int) reach.Result {
	f.mu.Lock()
	f.calls = append(f.calls, netip.AddrPortFrom(addr, uint16(port)).String())
	gate := f.gate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
		}
	}
	return reach.Result{State: models.ReachReachable, Cause: models.ReachCauseTCPOpen, Detail: "2 of 3 nodes connected"}
}

func (f *fakeExternal) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func externalTestServer(t *testing.T, ip4, ip6 string) (*Server, http.Handler, *http.Cookie) {
	t.Helper()
	srv, _ := testServer(t)
	h := srv.Handler()
	seedLiveTopology(t, srv)
	a, _ := srv.db.GetAgent("agent-1")
	a.PublicIP, a.PublicIP6 = ip4, ip6
	if err := srv.db.UpdateAgent(a); err != nil {
		t.Fatal(err)
	}
	return srv, h, setupAdmin(t, h)
}

func waitExternal(t *testing.T, srv *Server, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for srv.reachExt.isRunning(id) {
		if time.Now().After(deadline) {
			t.Fatal("external check did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func getReachReport(t *testing.T, h http.Handler, cookie *http.Cookie) reachabilityResponse {
	t.Helper()
	w := doRequest(t, h, "GET", "/api/v1/agents/agent-1/reachability", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	var rep reachabilityResponse
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestExternalReachSwitchedOff(t *testing.T) {
	_, h, cookie := externalTestServer(t, "203.0.113.7", "")
	w := doRequest(t, h, "POST", "/api/v1/agents/agent-1/reachability/external", nil, cookie)
	if w.Code != http.StatusNotFound {
		t.Fatalf("switched off: %d %s", w.Code, w.Body.String())
	}
	if rep := getReachReport(t, h, cookie); rep.External != nil {
		t.Fatalf("external info while switched off: %+v", rep.External)
	}
}

func TestExternalReachCheck(t *testing.T) {
	srv, h, cookie := externalTestServer(t, "203.0.113.7", "2001:db8::7")
	fake := &fakeExternal{gate: make(chan struct{})}
	srv.SetExternalReach(fake)
	// A regular check stored earlier stays next to the external rows.
	at := time.Now().UTC().Add(-time.Hour)
	if err := srv.db.ReplaceAgentReachability("agent-1", []models.AgentReachability{
		{Family: "v4", Port: 80, State: models.ReachUnknown, Cause: models.ReachCauseHairpinInconclusive, Vantage: models.ReachVantageOrchestrator, CheckedAt: at},
	}); err != nil {
		t.Fatal(err)
	}

	w := doRequest(t, h, "POST", "/api/v1/agents/agent-1/reachability/external", nil, cookie)
	if w.Code != http.StatusAccepted {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	if rep := getReachReport(t, h, cookie); !rep.ExternalChecking || rep.External == nil || rep.External.Name != "Fake Check" ||
		len(rep.External.Families) != 1 || rep.External.Families[0] != "v4" {
		t.Fatalf("while running: %+v", rep)
	}
	// A second request while the first runs is refused.
	if w := doRequest(t, h, "POST", "/api/v1/agents/agent-1/reachability/external", nil, cookie); w.Code != http.StatusConflict {
		t.Fatalf("second while running: %d %s", w.Code, w.Body.String())
	}
	close(fake.gate)
	waitExternal(t, srv, "agent-1")

	// Only the IPv4 address went to the service, on 80 and 443.
	calls := fake.called()
	if len(calls) != 2 {
		t.Fatalf("calls = %v", calls)
	}
	for _, c := range calls {
		if c != "203.0.113.7:80" && c != "203.0.113.7:443" {
			t.Errorf("unexpected call %s", c)
		}
	}
	rep := getReachReport(t, h, cookie)
	if rep.ExternalChecking {
		t.Error("still checking")
	}
	byKey := map[string]models.AgentReachability{}
	for _, r := range rep.Results {
		byKey[r.Vantage+"/"+r.Family+"/"+strconv.Itoa(r.Port)] = r
	}
	if len(rep.Results) != 5 {
		t.Fatalf("results = %+v", rep.Results)
	}
	ext := models.ReachVantageExternalPrefix + "fake"
	if r := byKey[ext+"/v4/443"]; r.State != models.ReachReachable || r.Cause != models.ReachCauseTCPOpen || r.VantageName != "Fake Check" {
		t.Errorf("v4/443 = %+v", r)
	}
	if r := byKey[ext+"/v6/80"]; r.State != models.ReachUnknown || r.Cause != models.ReachCauseExternalUnsupported {
		t.Errorf("v6/80 = %+v", r)
	}
	if _, ok := byKey[models.ReachVantageOrchestrator+"/v4/80"]; !ok {
		t.Error("the regular check's row is gone")
	}

	// Right after, the per-agent limit asks to wait.
	w = doRequest(t, h, "POST", "/api/v1/agents/agent-1/reachability/external", nil, cookie)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("rate limit: %d %q %s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
}

func TestExternalReachNeverSendsNonPublic(t *testing.T) {
	tests := []struct {
		name  string
		ip4   string
		state models.ReachState
		cause string
	}{
		{"cgnat", "100.64.3.4", models.ReachUnreachable, models.ReachCauseCGNAT},
		{"private", "192.168.1.10", models.ReachUnknown, models.ReachCauseNotPublic},
		{"loopback", "127.0.0.1", models.ReachUnknown, models.ReachCauseNotPublic},
		{"garbage", "not-an-ip", models.ReachUnknown, models.ReachCauseNotPublic},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, h, cookie := externalTestServer(t, tt.ip4, "")
			fake := &fakeExternal{}
			srv.SetExternalReach(fake)
			if w := doRequest(t, h, "POST", "/api/v1/agents/agent-1/reachability/external", nil, cookie); w.Code != http.StatusAccepted {
				t.Fatalf("start: %d %s", w.Code, w.Body.String())
			}
			waitExternal(t, srv, "agent-1")
			if calls := fake.called(); len(calls) != 0 {
				t.Fatalf("service was asked about %v", calls)
			}
			rows := getReachReport(t, h, cookie).Results
			if len(rows) != 2 {
				t.Fatalf("rows = %+v", rows)
			}
			for _, r := range rows {
				if r.State != tt.state || r.Cause != tt.cause {
					t.Errorf("row %+v, want %s/%s", r, tt.state, tt.cause)
				}
			}
		})
	}
}

func TestExternalReachDryRunNeverCalls(t *testing.T) {
	srv, h, cookie := externalTestServer(t, "203.0.113.7", "")
	srv.SetDryRun(true, true)
	fake := &fakeExternal{}
	srv.SetExternalReach(fake)
	if w := doRequest(t, h, "POST", "/api/v1/agents/agent-1/reachability/external", nil, cookie); w.Code != http.StatusAccepted {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	waitExternal(t, srv, "agent-1")
	if calls := fake.called(); len(calls) != 0 {
		t.Fatalf("dry-run called the service: %v", calls)
	}
	for _, r := range getReachReport(t, h, cookie).Results {
		if r.State != models.ReachReachable || r.Cause != models.ReachCauseTCPOpen {
			t.Errorf("dry-run row %+v", r)
		}
	}
}

func TestExternalReachRefusals(t *testing.T) {
	srv, h, cookie := externalTestServer(t, "", "")
	srv.SetExternalReach(&fakeExternal{})
	if w := doRequest(t, h, "POST", "/api/v1/agents/agent-1/reachability/external", nil, cookie); w.Code != http.StatusConflict {
		t.Fatalf("no address: %d %s", w.Code, w.Body.String())
	}
	if w := doRequest(t, h, "POST", "/api/v1/agents/nope/reachability/external", nil, cookie); w.Code != http.StatusNotFound {
		t.Fatalf("unknown agent: %d %s", w.Code, w.Body.String())
	}
}

func TestExternalReachGlobalLimit(t *testing.T) {
	var re reachExternal
	now := time.Now()
	for i := range reachExtMaxInWindow {
		id := "a" + strconv.Itoa(i)
		if wait := re.admit(id, now); wait != 0 {
			t.Fatalf("check %d refused: %v", i, wait)
		}
		re.done(id)
	}
	if wait := re.admit("another", now); wait <= 0 {
		t.Fatalf("check over the limit admitted: %v", wait)
	}
	if wait := re.admit("another", now.Add(reachExtWindow)); wait != 0 {
		t.Fatalf("check after the window refused: %v", wait)
	}
}
