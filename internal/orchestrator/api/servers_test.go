package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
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

// TestServerName_uniquePerAgent checks that a second server with the same name
// (any case) on the same agent is refused with 409 name_taken, on create and on
// rename, while the same name on another agent is fine.
func TestServerName_uniquePerAgent(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		path     string
		body     map[string]any
		wantCode int
	}{
		{"create same name", http.MethodPost, "/api/v1/agents/agent-1/servers", map[string]any{"name": "backend ", "address": "10.0.0.9"}, http.StatusConflict},
		{"create other name", http.MethodPost, "/api/v1/agents/agent-1/servers", map[string]any{"name": "Backend2", "address": "10.0.0.9"}, http.StatusCreated},
		{"create same name on other agent", http.MethodPost, "/api/v1/agents/agent-2/servers", map[string]any{"name": "Backend", "address": "10.0.0.9"}, http.StatusCreated},
		{"rename onto taken name", http.MethodPut, "/api/v1/servers/srv-x", map[string]any{"name": "BACKEND"}, http.StatusConflict},
		{"rename keeps own name", http.MethodPut, "/api/v1/servers/srv-1", map[string]any{"name": "Backend", "notes": "n"}, http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			seedDomainTopology(t, srv, cookie)
			seedMoveTargets(t, srv)
			if err := database.CreateServer(&models.Server{ID: "srv-x", AgentID: "agent-1", Name: "Other", Address: "10.0.0.7"}); err != nil {
				t.Fatal(err)
			}
			w := doRequest(t, h, tc.method, tc.path, tc.body, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("%s %s = %d %s, want %d", tc.method, tc.path, w.Code, w.Body.String(), tc.wantCode)
			}
			if tc.wantCode == http.StatusConflict {
				var got struct {
					Reason   string `json:"reason"`
					ServerID string `json:"server_id"`
				}
				if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
					t.Fatal(err)
				}
				if got.Reason != serverNameTaken || got.ServerID != "srv-1" {
					t.Errorf("409 body = %+v, want reason %q and server srv-1", got, serverNameTaken)
				}
			}
		})
	}
}

// TestServerAudit_namesAgent checks that server audit entries carry the agent,
// and that a deleted server is still named by its plain name.
func TestServerAudit_namesAgent(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedDomainTopology(t, srv, cookie)

	w := doRequest(t, h, http.MethodPost, "/api/v1/agents/agent-1/servers", map[string]any{"name": "web", "address": "10.0.0.9"}, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var created models.Server
	if err := json.NewDecoder(w.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if w := doRequest(t, h, http.MethodDelete, "/api/v1/servers/"+created.ID, nil, cookie); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	entries, _, err := database.ListAuditLog(50, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"create": "web (on Agent)", "delete": "web (on Agent)"}
	var serverEntries []models.AuditLogEntry
	for _, e := range entries {
		if e.EntityType == "server" && e.EntityID == created.ID {
			serverEntries = append(serverEntries, e)
			if d, ok := want[e.Action]; ok && e.Details != d {
				t.Errorf("%s details = %q, want %q", e.Action, e.Details, d)
			}
		}
	}
	if len(serverEntries) != 2 {
		t.Fatalf("got %d server audit entries, want 2", len(serverEntries))
	}
	database.ResolveAuditEntities(serverEntries)
	for _, e := range serverEntries {
		if e.EntityName != "web" || !e.EntityGone {
			t.Errorf("%s resolves to %q gone=%v, want \"web\" gone", e.Action, e.EntityName, e.EntityGone)
		}
	}
}

// A duplicate name left over from before names were unique (or from an old
// import) must not block editing either server: only a changed name is checked.
func TestUpdateServer_unchangedNameIsNotChecked(t *testing.T) {
	tests := []struct {
		name     string
		body     map[string]any
		wantCode int
	}{
		{"new address, name sent unchanged", map[string]any{"name": "Backend", "address": "10.0.0.99"}, http.StatusOK},
		{"new address, only the case of the name differs", map[string]any{"name": "backend", "address": "10.0.0.99"}, http.StatusOK},
		{"new address, no name", map[string]any{"address": "10.0.0.99"}, http.StatusOK},
		{"rename onto another taken name is still refused", map[string]any{"name": "Same agent"}, http.StatusConflict},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			seedDomainTopology(t, srv, cookie)
			seedMoveTargets(t, srv)
			// The duplicate of srv-1 ("Backend") on the same agent.
			if err := database.CreateServer(&models.Server{ID: "srv-dup", AgentID: "agent-1", Name: "Backend", Address: "192.168.10.21"}); err != nil {
				t.Fatal(err)
			}
			w := doRequest(t, h, http.MethodPut, "/api/v1/servers/srv-1", tc.body, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("PUT = %d %s, want %d", w.Code, w.Body.String(), tc.wantCode)
			}
		})
	}
}
