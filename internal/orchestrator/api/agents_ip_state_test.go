package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestIPGoneCounter: an address is forgotten after ipGoneBeats "none" reports
// in a row. "ok", "error" and a missing state reset the count; an agent that
// sends no ip_state (older agent) never forgets anything.
func TestIPGoneCounter(t *testing.T) {
	none := &models.PublicIPState{V4: "ok", V6: "none"}
	tests := []struct {
		name  string
		beats []*models.PublicIPState
		want6 bool
	}{
		{"three none", []*models.PublicIPState{none, none, none}, true},
		{"two none", []*models.PublicIPState{none, none}, false},
		{"error in between", []*models.PublicIPState{none, none, {V4: "ok", V6: "error"}, none}, false},
		{"ok resets", []*models.PublicIPState{none, none, {V4: "ok", V6: "ok"}, none, none}, false},
		{"older agent", []*models.PublicIPState{nil, nil, nil, nil}, false},
		{"stays cleared", []*models.PublicIPState{none, none, none, none}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var c ipGoneCounter
			var clear4, clear6 bool
			for _, st := range tc.beats {
				clear4, clear6 = c.observe("a", st)
			}
			if clear4 || clear6 != tc.want6 {
				t.Fatalf("clear = %t/%t, want false/%t", clear4, clear6, tc.want6)
			}
		})
	}
}

// TestHeartbeatForgetsGoneAddress: three beats that report IPv6 as gone clear
// the stored address and run the anchor pass; "error" never does.
func TestHeartbeatForgetsGoneAddress(t *testing.T) {
	for _, state := range []string{models.IPStateNone, models.IPStateError} {
		t.Run(state, func(t *testing.T) {
			srv, database := testServer(t)
			fake := &agentDNSFake{fakeTakeover: &fakeTakeover{}, agents: make(chan string, 8)}
			srv.SetDNSTakeover(fake)
			h := srv.Handler()
			seedLiveTopology(t, srv)
			beatFrom(t, h, "10.0.0.9:1", map[string]any{"public_ip": "203.0.113.10", "public_ip6": "2001:db8::1"})
			<-fake.agents

			for range ipGoneBeats {
				beatFrom(t, h, "10.0.0.9:1", map[string]any{
					"public_ip": "203.0.113.10",
					"ip_state":  map[string]string{"v4": "ok", "v6": state},
				})
			}
			a, err := database.GetAgent("agent-1")
			if err != nil {
				t.Fatal(err)
			}
			wantGone := state == models.IPStateNone
			if (a.PublicIP6 == "") != wantGone || a.PublicIP != "203.0.113.10" {
				t.Fatalf("addresses = %q / %q, want IPv6 gone: %t", a.PublicIP, a.PublicIP6, wantGone)
			}
			select {
			case <-fake.agents:
				if !wantGone {
					t.Fatal("anchor pass without an address change")
				}
			case <-time.After(200 * time.Millisecond):
				if wantGone {
					t.Fatal("no anchor pass after the address was forgotten")
				}
			}
		})
	}
}

// TestUpdateAgentAnchorFamilies: the families are set on update and adopt,
// an unknown value is refused, and a change runs the anchor pass at once.
func TestUpdateAgentAnchorFamilies(t *testing.T) {
	srv, database := testServer(t)
	fake := &agentDNSFake{fakeTakeover: &fakeTakeover{}, agents: make(chan string, 4)}
	srv.SetDNSTakeover(fake)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedLiveTopology(t, srv)

	if w := doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-1", map[string]any{"anchor_families": "v5"}, cookie); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown families: %d %s", w.Code, w.Body.String())
	}
	w := doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-1", map[string]any{"anchor_families": "v6"}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	select {
	case <-fake.agents:
	case <-time.After(time.Second):
		t.Fatal("no anchor pass after a families change")
	}
	a, _ := database.GetAgent("agent-1")
	if a.AnchorFamilies != models.AnchorFamiliesV6 {
		t.Fatalf("families = %q, want v6", a.AnchorFamilies)
	}
	// Leaving the field out keeps it.
	if w := doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-1", map[string]any{"name": "edge"}, cookie); w.Code != http.StatusOK {
		t.Fatalf("update name: %d", w.Code)
	}
	if a, _ := database.GetAgent("agent-1"); a.AnchorFamilies != models.AnchorFamiliesV6 {
		t.Fatalf("families after a name change = %q", a.AnchorFamilies)
	}

	if err := database.CreateAgent(&models.Agent{ID: "agent-2", Name: "p", FQDN: "edge2.example.com", Status: models.AgentStatusPending}); err != nil {
		t.Fatal(err)
	}
	if w := doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-2/adopt", map[string]any{"anchor_families": "both6"}, cookie); w.Code != http.StatusBadRequest {
		t.Fatalf("adopt with unknown families: %d", w.Code)
	}
	if w := doRequest(t, h, http.MethodPut, "/api/v1/agents/agent-2/adopt", map[string]any{"anchor_families": "v4"}, cookie); w.Code != http.StatusOK {
		t.Fatalf("adopt: %d %s", w.Code, w.Body.String())
	}
	if a, _ := database.GetAgent("agent-2"); a.AnchorFamilies != models.AnchorFamiliesV4 || a.Status != models.AgentStatusAdopted {
		t.Fatalf("adopted agent = %q %q", a.AnchorFamilies, a.Status)
	}
}
