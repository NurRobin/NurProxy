package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// The heartbeat's stream report closes a hub stream the agent does not read
// and tells an agent about a stream the hub does not hold. A beat without the
// field (older agent) leaves the hub alone, and unknown fields in the beat
// are ignored, so both directions stay compatible.
func TestHeartbeatStreamReport(t *testing.T) {
	tests := []struct {
		name          string
		body          map[string]any
		wantOpen      bool
		wantReconnect bool
	}{
		{name: "older agent, no report", body: map[string]any{"public_ip": "1.2.3.4"}, wantOpen: true},
		{name: "newer agent, unknown fields", body: map[string]any{"public_ip": "1.2.3.4", "some_future_field": map[string]any{"x": 1}}, wantOpen: true},
		{name: "agent reads this stream", body: map[string]any{"stream": map[string]any{"connected": true, "id": "s1"}}, wantOpen: true},
		{name: "agent has no stream", body: map[string]any{"stream": map[string]any{"connected": false}}, wantOpen: false},
		{name: "agent reads another stream", body: map[string]any{"stream": map[string]any{"connected": true, "id": "gone"}}, wantOpen: false, wantReconnect: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			old := streamReportGrace
			streamReportGrace = 0
			defer func() { streamReportGrace = old }()

			srv, _ := testServer(t)
			hub := agenthub.New()
			srv.SetAgentHub(hub, nil)
			h := srv.Handler()
			seedLiveTopology(t, srv)
			events, unsubscribe := hub.SubscribeStream("agent-1", "s1")
			defer unsubscribe()

			w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", tc.body, liveTestToken)
			if w.Code != http.StatusOK {
				t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
			}
			var answer map[string]json.RawMessage
			if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
				t.Fatal(err)
			}
			_, reconnect := answer["stream_reconnect"]
			if reconnect != tc.wantReconnect {
				t.Errorf("stream_reconnect in answer = %t, want %t (%s)", reconnect, tc.wantReconnect, w.Body.String())
			}
			open := true
			select {
			case _, ok := <-events:
				open = ok
			default:
			}
			if open != tc.wantOpen || hub.Connected("agent-1") != tc.wantOpen {
				t.Errorf("stream open = %t, hub connected = %t, want %t", open, hub.Connected("agent-1"), tc.wantOpen)
			}
		})
	}
}

// The stream handler registers the connection before the headers go out and
// names it in models.StreamIDHeader, so the agent can report it.
func TestAgentStreamSendsStreamID(t *testing.T) {
	srv, _ := testServer(t)
	hub := agenthub.New()
	srv.SetAgentHub(hub, nil)
	seedLiveTopology(t, srv)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/agents/agent-1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+liveTestToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	id := resp.Header.Get(models.StreamIDHeader)
	if resp.StatusCode != http.StatusOK || len(id) != 24 {
		t.Fatalf("status %d, stream ID %q", resp.StatusCode, id)
	}
	if !hub.Connected("agent-1") {
		t.Fatal("hub does not hold the stream once the headers arrived")
	}
	if _, stale := hub.CheckReport("agent-1", true, id, time.Now(), 0); stale {
		t.Fatal("hub does not know the stream ID it sent")
	}
}
