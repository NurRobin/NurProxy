package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// agentDNSFake is fakeTakeover that also records on-demand anchor passes.
type agentDNSFake struct {
	*fakeTakeover
	agents chan string
}

func (f *agentDNSFake) ReconcileAgentDNSNow(id string) { f.agents <- id }

// beatFrom sends a heartbeat for agent-1 from the transport peer remote.
func beatFrom(t *testing.T, h http.Handler, remote string, body map[string]any) map[string]json.RawMessage {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/agent-1/heartbeat", bytes.NewReader(b))
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+liveTestToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	var answer map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	return answer
}

// drain returns the types of the events queued on ch.
func drain(ch <-chan agenthub.Event) []string {
	var out []string
	for {
		select {
		case ev := <-ch:
			out = append(out, ev.Type)
		default:
			return out
		}
	}
}

// TestHeartbeatDDNSAddressCheck: a DDNS agent that announced ip_refresh is
// told to look its address up when the orchestrator sees it from another
// public address, and gets the short lookup interval when the orchestrator
// cannot see its public address. A static agent and an agent without the
// feature (older agent) get neither.
func TestHeartbeatDDNSAddressCheck(t *testing.T) {
	feat := []string{models.AgentFeatureIPRefresh}
	tests := []struct {
		name        string
		mode        models.DNSMode
		features    []string
		stored      string
		remote      string
		wantEvent   bool
		wantSeconds bool
	}{
		{"public peer differs", models.DNSModeDDNS, feat, "203.0.113.10", "198.51.100.7:5000", true, false},
		{"public peer matches", models.DNSModeDDNS, feat, "203.0.113.10", "203.0.113.10:5000", false, false},
		{"public v6 peer, no stored v6", models.DNSModeDDNS, feat, "203.0.113.10", "[2001:db8::7]:5000", false, false},
		{"private peer", models.DNSModeDDNS, feat, "203.0.113.10", "192.168.1.20:5000", false, true},
		{"loopback peer", models.DNSModeDDNS, feat, "203.0.113.10", "127.0.0.1:5000", false, true},
		{"cgnat peer", models.DNSModeDDNS, feat, "203.0.113.10", "100.72.1.1:5000", false, true},
		{"static agent", models.DNSModeStatic, feat, "203.0.113.10", "198.51.100.7:5000", false, false},
		{"static agent, private peer", models.DNSModeStatic, feat, "203.0.113.10", "10.0.0.9:5000", false, false},
		{"older agent", models.DNSModeDDNS, nil, "203.0.113.10", "198.51.100.7:5000", false, false},
		{"older agent, private peer", models.DNSModeDDNS, nil, "203.0.113.10", "10.0.0.9:5000", false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := testServer(t)
			hub := agenthub.New()
			srv.SetAgentHub(hub, nil)
			h := srv.Handler()
			seedLiveTopology(t, srv)
			a, _ := srv.db.GetAgent("agent-1")
			a.DNSMode, a.PublicIP = tc.mode, tc.stored
			if err := srv.db.UpdateAgent(a); err != nil {
				t.Fatal(err)
			}
			events, unsubscribe := hub.SubscribeStream("agent-1", "s1")
			defer unsubscribe()

			// The beat leaves the address out, as a beat with a cached
			// address that has not been looked up again would not change it.
			answer := beatFrom(t, h, tc.remote, map[string]any{"features": tc.features})
			got := drain(events)
			sent := len(got) == 1 && got[0] == agenthub.EventIPRefresh
			if sent != tc.wantEvent || (!tc.wantEvent && len(got) > 0) {
				t.Errorf("events = %v, want ip_refresh %t", got, tc.wantEvent)
			}
			raw, has := answer["ip_refresh_seconds"]
			if has != tc.wantSeconds {
				t.Fatalf("ip_refresh_seconds present = %t, want %t (%v)", has, tc.wantSeconds, answer)
			}
			if has && string(raw) != "60" {
				t.Errorf("ip_refresh_seconds = %s, want 60", raw)
			}
		})
	}
}

// TestHeartbeatIPRefreshOncePerPeer: an agent whose lookup keeps disagreeing
// with the peer address is asked once, not on every beat; a new peer address
// asks again.
func TestHeartbeatIPRefreshOncePerPeer(t *testing.T) {
	srv, _ := testServer(t)
	hub := agenthub.New()
	srv.SetAgentHub(hub, nil)
	h := srv.Handler()
	seedLiveTopology(t, srv)
	a, _ := srv.db.GetAgent("agent-1")
	a.DNSMode, a.PublicIP = models.DNSModeDDNS, "203.0.113.10"
	if err := srv.db.UpdateAgent(a); err != nil {
		t.Fatal(err)
	}
	events, unsubscribe := hub.SubscribeStream("agent-1", "s1")
	defer unsubscribe()
	body := map[string]any{"features": []string{models.AgentFeatureIPRefresh}}

	counts := []int{}
	for _, remote := range []string{"198.51.100.7:1", "198.51.100.7:2", "198.51.100.7:3", "198.51.100.8:1", "198.51.100.8:2"} {
		beatFrom(t, h, remote, body)
		counts = append(counts, len(drain(events)))
	}
	want := []int{1, 0, 0, 1, 0}
	for i := range want {
		if counts[i] != want[i] {
			t.Fatalf("ip_refresh per beat = %v, want %v", counts, want)
		}
	}
}

// TestHeartbeatAddressChangeUpdatesAnchorNow: a beat that changes the stored
// address runs the anchor pass at once; an unchanged one does not.
func TestHeartbeatAddressChangeUpdatesAnchorNow(t *testing.T) {
	srv, _ := testServer(t)
	fake := &agentDNSFake{fakeTakeover: &fakeTakeover{}, agents: make(chan string, 4)}
	srv.SetDNSTakeover(fake)
	h := srv.Handler()
	seedLiveTopology(t, srv)

	expect := func(want bool) {
		t.Helper()
		select {
		case id := <-fake.agents:
			if !want || id != "agent-1" {
				t.Fatalf("anchor pass for %q, want none=%t", id, !want)
			}
		case <-time.After(200 * time.Millisecond):
			if want {
				t.Fatal("no anchor pass after an address change")
			}
		}
	}
	beatFrom(t, h, "10.0.0.9:1", map[string]any{"public_ip": "203.0.113.10"})
	expect(true)
	beatFrom(t, h, "10.0.0.9:1", map[string]any{"public_ip": "203.0.113.10"})
	expect(false)
	beatFrom(t, h, "10.0.0.9:1", map[string]any{"public_ip": "203.0.113.10", "public_ip6": "2001:db8::1"})
	expect(true)
	// A blank address keeps the stored one: no change.
	beatFrom(t, h, "10.0.0.9:1", map[string]any{})
	expect(false)
}
