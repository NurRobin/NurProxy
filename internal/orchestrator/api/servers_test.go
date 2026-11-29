package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

type serverDeleteConflict struct {
	Error      string            `json:"error"`
	Reason     string            `json:"reason"`
	Cascade    bool              `json:"cascade"`
	Domains    []string          `json:"domains"`
	Refs       []serverDeleteRef `json:"refs"`
	BackupRefs []serverDeleteRef `json:"backup_refs"`
}

// TestDeleteServer_conflictReasons checks that each kind of server use is
// refused with its own reason, and that only the one a cascade can resolve
// says so. The dashboard offers "delete with domains" only for cascade:true.
func TestDeleteServer_conflictReasons(t *testing.T) {
	tests := []struct {
		name        string
		setup       func(t *testing.T, srv *Server, cookie *http.Cookie, domainID int64)
		server      string
		wantReason  string
		wantCascade bool
		wantRefs    []string
		wantBackups []string
	}{
		{
			name:        "upstream of a domain",
			setup:       func(*testing.T, *Server, *http.Cookie, int64) {},
			server:      "srv-1",
			wantReason:  serverInUse,
			wantCascade: true,
			wantRefs:    []string{"health.example.com"},
		},
		{
			name: "path route target only",
			setup: func(t *testing.T, srv *Server, cookie *http.Cookie, domainID int64) {
				seedRouteServers(t, srv)
				path := fmt.Sprintf("/api/v1/domains/%d", domainID)
				route := map[string]any{"match": "prefix", "path": "/api", "server_id": "srv-api", "port": 80}
				if w := doRequest(t, srv.Handler(), http.MethodPut, path, routesBody(route), cookie); w.Code != http.StatusOK {
					t.Fatalf("add route: %d %s", w.Code, w.Body.String())
				}
			},
			server:      "srv-api",
			wantReason:  serverPathRoutes,
			wantCascade: false,
			wantRefs:    []string{"health.example.com"},
		},
		{
			name: "failover backup only",
			setup: func(t *testing.T, srv *Server, _ *http.Cookie, domainID int64) {
				seedMoveTargets(t, srv)
				if err := srv.db.AddAgentZone("agent-2", "zone-1"); err != nil {
					t.Fatal(err)
				}
				if _, err := srv.db.SetDomainBackups(domainID, []string{"srv-2"}, time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
			},
			server:      "srv-2",
			wantReason:  serverInUse,
			wantCascade: true,
			wantBackups: []string{"health.example.com"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := testServer(t)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			domainID, _ := seedDomainTopology(t, srv, cookie)
			tc.setup(t, srv, cookie, domainID)

			w := doRequest(t, handler, http.MethodDelete, "/api/v1/servers/"+tc.server, nil, cookie)
			if w.Code != http.StatusConflict {
				t.Fatalf("DELETE = %d %s, want 409", w.Code, w.Body.String())
			}
			var body serverDeleteConflict
			if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body.Reason != tc.wantReason || body.Cascade != tc.wantCascade {
				t.Errorf("reason=%q cascade=%v, want %q %v (%s)", body.Reason, body.Cascade, tc.wantReason, tc.wantCascade, body.Error)
			}
			if got := refNames(body.Refs); fmt.Sprint(got) != fmt.Sprint(tc.wantRefs) {
				t.Errorf("refs = %v, want %v", got, tc.wantRefs)
			}
			if got := refNames(body.BackupRefs); fmt.Sprint(got) != fmt.Sprint(tc.wantBackups) {
				t.Errorf("backup_refs = %v, want %v", got, tc.wantBackups)
			}
			for _, r := range append(body.Refs, body.BackupRefs...) {
				if r.ID != domainID {
					t.Errorf("ref %q id = %d, want %d", r.Name, r.ID, domainID)
				}
			}
		})
	}
}

func refNames(refs []serverDeleteRef) []string {
	var out []string
	for _, r := range refs {
		out = append(out, r.Name)
	}
	return out
}

// recordingPusher remembers which agents a handler asked to push.
type recordingPusher struct{ agents []string }

func (p *recordingPusher) PushAgentRoutes(agentID string) error {
	p.agents = append(p.agents, agentID)
	return nil
}

// TestUpdateServer_pushesOnAddressChange checks that editing a server's
// address reaches its agent right away, while a rename or note change does
// not cause a push, and that an empty name is refused.
func TestUpdateServer_pushesOnAddressChange(t *testing.T) {
	tests := []struct {
		name     string
		body     map[string]any
		wantCode int
		wantPush bool
	}{
		{"new address", map[string]any{"address": "10.0.0.6"}, http.StatusOK, true},
		{"same address", map[string]any{"address": "10.0.0.1"}, http.StatusOK, false},
		{"rename only", map[string]any{"name": "Renamed", "notes": "moved"}, http.StatusOK, false},
		{"empty name", map[string]any{"name": "  "}, http.StatusBadRequest, false},
		{"address with port", map[string]any{"address": "10.0.0.6:8080"}, http.StatusBadRequest, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			seedDomainTopology(t, srv, cookie)
			pusher := &recordingPusher{}
			srv.pusher = pusher

			w := doRequest(t, handler, http.MethodPut, "/api/v1/servers/srv-1", tc.body, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("PUT = %d %s, want %d", w.Code, w.Body.String(), tc.wantCode)
			}
			if pushed := len(pusher.agents) > 0; pushed != tc.wantPush {
				t.Errorf("pushed = %v (%v), want %v", pushed, pusher.agents, tc.wantPush)
			}
			if tc.wantPush && pusher.agents[0] != "agent-1" {
				t.Errorf("pushed agent %q, want agent-1", pusher.agents[0])
			}
			got, err := database.GetServer("srv-1")
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantCode != http.StatusOK && (got.Name != "Backend" || got.Address != "10.0.0.1") {
				t.Errorf("refused update changed the server: %+v", got)
			}
		})
	}
}

// TestListServers_removingSurvivesReload checks that a cascade delete in
// progress is part of the list response, so a reloaded dashboard still shows
// the server as being removed.
func TestListServers_removingSurvivesReload(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedDomainTopology(t, srv, cookie)

	list := func() map[string]bool {
		t.Helper()
		w := doRequest(t, h, http.MethodGet, "/api/v1/agents/agent-1/servers", nil, cookie)
		if w.Code != http.StatusOK {
			t.Fatalf("list: %d %s", w.Code, w.Body.String())
		}
		var got []struct {
			ID       string `json:"id"`
			Removing bool   `json:"removing"`
		}
		if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, s := range got {
			out[s.ID] = s.Removing
		}
		return out
	}

	if got := list(); got["srv-1"] {
		t.Fatalf("removing before any delete: %v", got)
	}
	if w := doRequest(t, h, http.MethodDelete, "/api/v1/servers/srv-1?cascade=true", nil, cookie); w.Code != http.StatusAccepted {
		t.Fatalf("cascade delete: %d %s", w.Code, w.Body.String())
	}
	if got := list(); !got["srv-1"] {
		t.Errorf("removing = false after cascade delete, want true: %v", got)
	}
}
