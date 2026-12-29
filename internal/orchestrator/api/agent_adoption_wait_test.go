package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestStatusWait(t *testing.T) {
	tests := []struct {
		query string
		want  time.Duration
	}{
		{"", 0},
		{"wait=0", 0},
		{"wait=-3", 0},
		{"wait=abc", 0},
		{"wait=5", 5 * time.Second},
		{"wait=25", 25 * time.Second},
		{"wait=3600", maxStatusWait},
	}
	for _, tc := range tests {
		r := httptest.NewRequest(http.MethodGet, "/x?"+tc.query, nil)
		if got := statusWait(r); got != tc.want {
			t.Errorf("statusWait(%q) = %s, want %s", tc.query, got, tc.want)
		}
	}
}

// TestAdoptionWaker_release: the entry of an agent goes once the last
// long-poll leaves, and a wake reaches every long-poll of that agent only.
func TestAdoptionWaker_release(t *testing.T) {
	var w adoptionWaker
	a1, rel1 := w.subscribe("a")
	a2, rel2 := w.subscribe("a")
	b, relB := w.subscribe("b")
	defer relB()
	rel1()
	if !w.waiting("a") {
		t.Fatal("entry dropped while a second long-poll still waits")
	}
	w.wake("a")
	for i, ch := range []<-chan struct{}{a1, a2} {
		select {
		case <-ch:
		default:
			t.Errorf("long-poll %d of agent a not woken", i)
		}
	}
	select {
	case <-b:
		t.Error("waking agent a woke agent b")
	default:
	}
	rel2()
	rel2() // a second release is harmless
	if w.waiting("a") {
		t.Error("entry of agent a left behind")
	}
}

// longPollStatus starts GET status?wait=<wait> for agentID in the background
// and, with untilWaiting, returns once the request waits.
func longPollStatus(ctx context.Context, t *testing.T, srv *Server, agentID, token, wait string, untilWaiting bool) <-chan *httptest.ResponseRecorder {
	t.Helper()
	out := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agents/"+agentID+"/status?wait="+wait, nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		out <- rec
	}()
	deadline := time.Now().Add(2 * time.Second)
	for untilWaiting && !srv.adoptionWaits.waiting(agentID) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	return out
}

func statusOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decoding status: %v (%d %s)", err, rec.Code, rec.Body.String())
	}
	return body.Status
}

// TestAgentStatus_longPoll: a pending agent's ?wait request returns the moment
// the operator adopts, rejects or deletes it; otherwise when the wait runs out
// or the agent hangs up. An adopted agent is answered at once.
func TestAgentStatus_longPoll(t *testing.T) {
	tests := []struct {
		name       string
		status     models.AgentStatus
		action     string // adopt, reject, delete, cancel or "" (let it time out)
		wait       string
		wantCode   int
		wantStatus string
		maxTook    time.Duration
		minTook    time.Duration
	}{
		{name: "adopt wakes it", status: models.AgentStatusPending, action: "adopt", wait: "25",
			wantCode: http.StatusOK, wantStatus: "adopted", maxTook: time.Second},
		{name: "reject wakes it", status: models.AgentStatusPending, action: "reject", wait: "25",
			wantCode: http.StatusNotFound, maxTook: time.Second},
		{name: "delete wakes it", status: models.AgentStatusPending, action: "delete", wait: "25",
			wantCode: http.StatusNotFound, maxTook: time.Second},
		{name: "wait runs out", status: models.AgentStatusPending, wait: "1",
			wantCode: http.StatusOK, wantStatus: "pending", minTook: 900 * time.Millisecond, maxTook: 3 * time.Second},
		{name: "agent hangs up", status: models.AgentStatusPending, action: "cancel", wait: "25", maxTook: time.Second},
		{name: "adopted answers at once", status: models.AgentStatusAdopted, wait: "25",
			wantCode: http.StatusOK, wantStatus: "adopted", maxTook: 500 * time.Millisecond},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			cookie := setupAdmin(t, srv.Handler())
			token := makeAgent(t, database, "agent-1", "edge1.example.com", tc.status, nil)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			start := time.Now()
			pending := tc.status == models.AgentStatusPending
			out := longPollStatus(ctx, t, srv, "agent-1", token, tc.wait, pending)
			if pending && !srv.adoptionWaits.waiting("agent-1") {
				t.Fatal("long-poll of a pending agent is not waiting")
			}
			switch tc.action {
			case "adopt":
				if w := doRequest(t, srv.Handler(), "PUT", "/api/v1/agents/agent-1/adopt", map[string]any{"name": "edge1"}, cookie); w.Code != http.StatusOK {
					t.Fatalf("adopt: %d %s", w.Code, w.Body.String())
				}
			case "reject":
				if w := doRequest(t, srv.Handler(), "PUT", "/api/v1/agents/agent-1/reject", nil, cookie); w.Code != http.StatusOK {
					t.Fatalf("reject: %d %s", w.Code, w.Body.String())
				}
			case "delete":
				if w := doRequest(t, srv.Handler(), "DELETE", "/api/v1/agents/agent-1", nil, cookie); w.Code != http.StatusOK {
					t.Fatalf("delete: %d %s", w.Code, w.Body.String())
				}
			case "cancel":
				cancel()
			}

			var rec *httptest.ResponseRecorder
			select {
			case rec = <-out:
			case <-time.After(5 * time.Second):
				t.Fatal("long-poll did not return")
			}
			took := time.Since(start)
			if took > tc.maxTook || took < tc.minTook {
				t.Errorf("long-poll took %s, want between %s and %s", took, tc.minTook, tc.maxTook)
			}
			if srv.adoptionWaits.waiting("agent-1") {
				t.Error("long-poll left its waker entry behind")
			}
			if tc.action == "cancel" {
				return
			}
			if rec.Code != tc.wantCode {
				t.Fatalf("code = %d, want %d (%s)", rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantStatus != "" {
				if got := statusOf(t, rec); got != tc.wantStatus {
					t.Errorf("status = %q, want %q", got, tc.wantStatus)
				}
			}
		})
	}
}

// TestAgentHeartbeat_pendingKeepsStatus: the one heartbeat a pending agent
// sends after registering (adoption.reportLateIPs) stores the addresses it
// found late and leaves the agent pending: adoption stays the operator's
// decision.
func TestAgentHeartbeat_pendingKeepsStatus(t *testing.T) {
	srv, database := testServer(t)
	token := makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusPending, nil)

	w := doRequestWithAuth(t, srv.Handler(), "POST", "/api/v1/agents/agent-1/heartbeat",
		map[string]string{"public_ip": "203.0.113.9", "public_ip6": "2001:db8::9", "version": "0.8.0"}, token)
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	if got := statusOf(t, w); got != string(models.AgentStatusPending) {
		t.Errorf("heartbeat answer status = %q, want pending", got)
	}
	agent, err := database.GetAgent("agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if agent.Status != models.AgentStatusPending {
		t.Errorf("stored status = %q, want pending", agent.Status)
	}
	if agent.PublicIP != "203.0.113.9" || agent.PublicIP6 != "2001:db8::9" {
		t.Errorf("stored addresses = %q / %q, want the reported ones", agent.PublicIP, agent.PublicIP6)
	}
}
