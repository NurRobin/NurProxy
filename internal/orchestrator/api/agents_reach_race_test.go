package api

import (
	"context"
	"net"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestReachCheckDroppedAfterTunnelSwitch: the agent becomes a tunnel edge
// while its check runs. The PUT clears the rows; the finished check must not
// write them back, and the failure it found must not leave a confirmation
// (and so a later alert) pending.
func TestReachCheckDroppedAfterTunnelSwitch(t *testing.T) {
	srv, _, _ := reachTestServer(t, "203.0.113.10", "")
	var once sync.Once
	srv.reach.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		once.Do(func() {
			a, err := srv.db.GetAgent("agent-1")
			if err != nil {
				t.Error(err)
				return
			}
			a.DNSMode = models.DNSModeTunnel
			if err := srv.db.UpdateAgent(a); err != nil {
				t.Error(err)
			}
			if err := srv.db.ReplaceAgentReachability("agent-1", nil); err != nil {
				t.Error(err)
			}
		})
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
	}
	srv.runReachCheck(context.Background(), "agent-1")
	if rows := reachRows(t, srv); len(rows) != 0 {
		t.Fatalf("rows written after the switch to tunnel: %+v", rows)
	}
	srv.reach.mu.Lock()
	confirm, due := srv.reach.confirm["agent-1"], srv.reach.due["agent-1"]
	srv.reach.mu.Unlock()
	if confirm || !due.IsZero() {
		t.Fatalf("confirm = %v, due = %v after the switch to tunnel", confirm, due)
	}
}

// TestReachCheckClearsConfirmAfterTunnelSwitch: a confirmation left by an
// earlier failed check is dropped when the agent turned tunnel mid-check.
func TestReachCheckClearsConfirmAfterTunnelSwitch(t *testing.T) {
	srv, _, _ := reachTestServer(t, "203.0.113.10", "")
	srv.reach.mu.Lock()
	srv.reach.init()
	srv.reach.confirm["agent-1"] = true
	srv.reach.mu.Unlock()
	var once sync.Once
	srv.reach.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		once.Do(func() {
			a, _ := srv.db.GetAgent("agent-1")
			a.DNSMode = models.DNSModeTunnel
			if err := srv.db.UpdateAgent(a); err != nil {
				t.Error(err)
			}
		})
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
	}
	srv.runReachCheck(context.Background(), "agent-1")
	srv.reach.mu.Lock()
	confirm := srv.reach.confirm["agent-1"]
	srv.reach.mu.Unlock()
	if confirm {
		t.Fatal("confirmation still pending after the switch to tunnel")
	}
	logs, _, err := srv.db.ListAuditLog(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range logs {
		if l.Action == "edge_unreachable" {
			t.Fatalf("alert written for a tunnel edge: %+v", l)
		}
	}
}

// TestReachCheckSkippedClearsConfirm: a confirmation still pending when the
// agent turned tunnel (or was unadopted) before the follow-up check is dropped
// by that follow-up, so a later check after leaving tunnel mode starts the
// debounce over instead of alerting on its first failure.
func TestReachCheckSkippedClearsConfirm(t *testing.T) {
	for _, tc := range []struct {
		name        string
		change      func(a *models.Agent)
		keepAlerted bool
	}{
		{"tunnel", func(a *models.Agent) { a.DNSMode = models.DNSModeTunnel }, false},
		{"unadopted", func(a *models.Agent) { a.Status = models.AgentStatusPending }, false},
		// Offline keeps the quiet window of the last alert.
		{"offline", func(a *models.Agent) { a.Status = models.AgentStatusOffline }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := reachTestServer(t, "203.0.113.10", "")
			srv.reach.mu.Lock()
			srv.reach.init()
			srv.reach.confirm["agent-1"] = true
			srv.reach.alerted["agent-1"] = time.Now()
			srv.reach.mu.Unlock()
			a, err := srv.db.GetAgent("agent-1")
			if err != nil {
				t.Fatal(err)
			}
			tc.change(a)
			if err := srv.db.UpdateAgent(a); err != nil {
				t.Fatal(err)
			}
			srv.reach.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				t.Error("skipped agent was probed")
				return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
			}
			srv.runReachCheck(context.Background(), "agent-1")
			srv.reach.mu.Lock()
			confirm := srv.reach.confirm["agent-1"]
			_, alerted := srv.reach.alerted["agent-1"]
			srv.reach.mu.Unlock()
			if confirm || alerted != tc.keepAlerted {
				t.Fatalf("confirm = %v, alerted = %v after a skipped check, want false, %v", confirm, alerted, tc.keepAlerted)
			}
		})
	}
}

// TestReachPeerInvalidReportFallsBackAtOnce: a peer whose report is refused
// gets 400, and the orchestrator checks itself right away instead of waiting
// out reportWait.
func TestReachPeerInvalidReportFallsBackAtOnce(t *testing.T) {
	srv, h, hub := reachTestServer(t, "203.0.113.10", "")
	srv.reach.reportWait = 20 * time.Second
	var dialed []string
	srv.reach.dial = newEdge(t).dialer(&dialed)
	peerEvents := addPeer(t, srv, hub, "198.51.100.20", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	codes := make(chan int, 1)
	go runPeer(ctx, peerEvents, func(run models.ReachProbeRun) {
		codes <- postReport(t, h, "agent-2", peerToken, models.ReachProbeReport{Run: run.Run, Results: []models.ReachRunResult{
			{Port: 22, State: models.ReachUnknown, Cause: models.ReachCauseNotDialed},
		}})
	})
	start := time.Now()
	srv.runReachCheck(ctx, "agent-1")
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("check took %v: the refused report did not end the wait", took)
	}
	if code := <-codes; code != http.StatusBadRequest {
		t.Fatalf("invalid report: %d, want 400", code)
	}
	rows := reachRows(t, srv)
	if rows["v4/80"].Vantage != models.ReachVantageOrchestrator || len(dialed) == 0 {
		t.Fatalf("rows = %+v, orchestrator dialed %v", rows, dialed)
	}
}
