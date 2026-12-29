package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestIPGoneCounter: an address is forgotten after ipGoneBeats checked "none"
// reports in a row that span ipGoneAfter. "ok", "error", a missing state and a
// long silence start over; an agent that sends no ip_state never forgets
// anything. An agent that does not say its "none" was checked repeats an IPv6
// one for 30 minutes, so that takes three such periods; its IPv4 is looked up
// on every beat.
func TestIPGoneCounter(t *testing.T) {
	beat := func(at time.Duration, v4, v6 string) ipBeat {
		return ipBeat{at, &models.PublicIPState{V4: v4, V6: v6, Checked: true}}
	}
	// An older agent: one failed lookup, repeated every 30 s.
	old := func(d time.Duration, v4, v6 string) (out []ipBeat) {
		for at := time.Duration(0); at <= d; at += 30 * time.Second {
			out = append(out, ipBeat{at, &models.PublicIPState{V4: v4, V6: v6}})
		}
		return out
	}
	const s = time.Second
	tests := []struct {
		name         string
		beats        []ipBeat
		want4, want6 bool
	}{
		{"three none", []ipBeat{beat(0, "ok", "none"), beat(30*s, "ok", "none"), beat(60*s, "ok", "none")}, false, true},
		{"three none within seconds", []ipBeat{beat(0, "ok", "none"), beat(s, "ok", "none"), beat(2*s, "ok", "none")}, false, false},
		{"two none", []ipBeat{beat(0, "ok", "none"), beat(60*s, "ok", "none")}, false, false},
		{"error in between", []ipBeat{beat(0, "ok", "none"), beat(30*s, "ok", "none"), beat(60*s, "ok", "error"), beat(90*s, "ok", "none")}, false, false},
		{"ok resets", []ipBeat{beat(0, "ok", "none"), beat(30*s, "ok", "none"), beat(60*s, "ok", "ok"), beat(90*s, "ok", "none"), beat(120*s, "ok", "none")}, false, false},
		{"silence resets", []ipBeat{beat(0, "ok", "none"), beat(30*s, "ok", "none"), beat(time.Hour, "ok", "none")}, false, false},
		{"no state", []ipBeat{{0, nil}, {30 * s, nil}, {60 * s, nil}, {90 * s, nil}}, false, false},
		{"stays cleared", []ipBeat{beat(0, "ok", "none"), beat(30*s, "ok", "none"), beat(60*s, "ok", "none"), beat(90*s, "ok", "none")}, false, true},
		{"older agent, one check", old(29*time.Minute, "ok", "none"), false, false},
		{"older agent, three checks", old(66*time.Minute, "ok", "none"), false, true},
		{"older agent without IPv4", old(60*s, "none", "ok"), true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
			var now time.Time
			c := ipGoneCounter{now: func() time.Time { return now }}
			var clear4, clear6 bool
			for _, b := range tc.beats {
				now = start.Add(b.at)
				clear4, clear6 = c.observe("a", b.state)
			}
			if clear4 != tc.want4 || clear6 != tc.want6 {
				t.Fatalf("clear = %t/%t, want %t/%t", clear4, clear6, tc.want4, tc.want6)
			}
		})
	}
}

// ipBeat is one heartbeat's ip_state, at a time after the first.
type ipBeat struct {
	at    time.Duration
	state *models.PublicIPState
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
			now := time.Now()
			srv.ipGone.now = func() time.Time { now = now.Add(30 * time.Second); return now }
			beatFrom(t, h, "10.0.0.9:1", map[string]any{"public_ip": "203.0.113.10", "public_ip6": "2001:db8::1"})
			<-fake.agents

			for range ipGoneBeats {
				beatFrom(t, h, "10.0.0.9:1", map[string]any{
					"public_ip": "203.0.113.10",
					"ip_state":  map[string]any{"v4": "ok", "v6": state, "checked": true},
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
