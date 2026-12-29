package api

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/orchestrator/recoveryauth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// The heartbeat answer announces the stream events this orchestrator sends,
// so a new agent stops polling only against an orchestrator that wakes it.
func TestHeartbeatAnnouncesOrchestratorFeatures(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	seedLiveTopology(t, srv)
	w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", map[string]any{"public_ip": "1.2.3.4"}, liveTestToken)
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	var answer struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	if want := []string{models.AgentFeatureRecoveryWake, models.AgentFeatureDetectNow}; !reflect.DeepEqual(answer.Features, want) {
		t.Fatalf("features = %v, want %v", answer.Features, want)
	}
}

func TestAgentDetectNow(t *testing.T) {
	tests := []struct {
		name       string
		agent      string
		connected  bool
		features   []string
		wantCode   int
		wantReason string
	}{
		{name: "sent down the stream", agent: "agent-1", connected: true, features: []string{models.AgentFeatureDetectNow}, wantCode: http.StatusAccepted},
		{name: "no stream", agent: "agent-1", features: []string{models.AgentFeatureDetectNow}, wantCode: http.StatusConflict, wantReason: detectDisconnected},
		// An older agent would only log the unknown event; it is not sent.
		{name: "older agent", agent: "agent-1", connected: true, wantCode: http.StatusConflict, wantReason: detectUnsupported},
		{name: "unknown agent", agent: "agent-9", wantCode: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := testServer(t)
			hub := agenthub.New()
			srv.SetAgentHub(hub, nil)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			seedLiveTopology(t, srv)
			srv.live.record("agent-1", time.Now(), nil, nil, tc.features)
			var events <-chan agenthub.Event
			if tc.connected {
				ch, unsubscribe := hub.Subscribe("agent-1")
				defer unsubscribe()
				events = ch
			}

			w := doRequest(t, h, "POST", "/api/v1/agents/"+tc.agent+"/detect", nil, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("detect: %d %s, want %d", w.Code, w.Body.String(), tc.wantCode)
			}
			var body struct {
				Reason string `json:"reason"`
			}
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			if body.Reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", body.Reason, tc.wantReason)
			}
			if events == nil {
				return
			}
			select {
			case ev := <-events:
				if tc.wantCode != http.StatusAccepted || ev.Type != agenthub.EventDetectNow {
					t.Fatalf("unexpected event %q", ev.Type)
				}
			default:
				if tc.wantCode == http.StatusAccepted {
					t.Fatal("no detect_now event reached the agent's stream")
				}
			}
		})
	}
}

// Issuing a grant wakes an agent that announced recovery_wake, so it fetches
// the grant at once instead of on its next poll. An agent without the feature
// keeps polling and is sent nothing.
func TestHardRecoveryGrantWakesAgent(t *testing.T) {
	tests := []struct {
		name     string
		features []string
		wantWake bool
	}{
		{"agent with recovery_wake", []string{models.AgentFeatureRecoveryWake}, true},
		{"older agent", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database, handler, cookie := recoveryFixture(t)
			authority, err := recoveryauth.New(make([]byte, ed25519.SeedSize))
			if err != nil {
				t.Fatal(err)
			}
			srv.SetRecoveryAuthority(authority)
			diagnostic := hardRecoveryDiagnostic("agent-1")
			if err := database.UpsertDiagnostic("agent-1", diagnostic); err != nil {
				t.Fatal(err)
			}
			signedPlan, _ := enrollAndSignRecoveryPlan(t, database, diagnostic)
			basePath := "/api/v1/agents/agent-1/recovery/plans"
			if w := doRequestWithAuth(t, handler, http.MethodPost, basePath, signedPlan, recoveryAgentToken); w.Code != http.StatusCreated {
				t.Fatalf("plan = %d: %s", w.Code, w.Body.String())
			}
			srv.live.record("agent-1", time.Now(), nil, nil, tc.features)
			events, unsubscribe := srv.hub.Subscribe("agent-1")
			defer unsubscribe()

			hash := signedPlan.Envelope.Payload.DisplayPlanHash
			for phase, id := range []string{"confirmation-1", "confirmation-2"} {
				body := map[string]any{"phase": phase + 1, "confirmation_event_id": id, "display_plan_hash": hash}
				if w := doRequest(t, handler, http.MethodPost, basePath+"/helper-plan-1/confirm", body, cookie); w.Code != http.StatusOK {
					t.Fatalf("confirmation %d = %d: %s", phase+1, w.Code, w.Body.String())
				}
			}
			woke := false
			for done := false; !done; {
				select {
				case ev := <-events:
					woke = woke || ev.Type == agenthub.EventRecoveryWake
				default:
					done = true
				}
			}
			if woke != tc.wantWake {
				t.Fatalf("recovery_wake sent = %t, want %t", woke, tc.wantWake)
			}
		})
	}
}
