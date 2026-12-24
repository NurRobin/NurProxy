package api

import (
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const pendingTestToken = "np_ag_pending"

func registerPending(t *testing.T, h http.Handler) {
	t.Helper()
	w := doRequest(t, h, http.MethodPost, "/api/v1/agents/register", map[string]any{
		"id": "agent-p", "fqdn": "edge9.example.com", "token": pendingTestToken, "version": "0.6.0",
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
}

// TestPendingAgentRoutes: registration is open and the caller picks the
// token, so a pending agent only reaches what an agent uses before its
// approval. Every other agent route answers 403, also ones added later.
func TestPendingAgentRoutes(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	registerPending(t, h)

	allowed := map[string]bool{
		"GET status": true, "POST heartbeat": true, "GET recovery/authority": true,
		"POST admin-ops/claim": true, "POST admin-ops/{opId}/ack": true,
	}
	placeholder := regexp.MustCompile(`\{[^}]+\}`)
	routes := agentRoutes(t)
	if len(routes) < 15 {
		t.Fatalf("found %d agent routes in server.go", len(routes))
	}
	for _, route := range routes {
		method, path, _ := strings.Cut(route, " ")
		tail := strings.TrimPrefix(path, "/api/v1/agents/{id}/")
		url := "/api/v1/agents/agent-p/" + placeholder.ReplaceAllString(tail, "x")
		w := doRequestWithAuth(t, h, method, url, map[string]any{}, pendingTestToken)
		refused := w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), "not approved")
		if refused == allowed[method+" "+tail] {
			t.Errorf("%s: %d %s, allowed = %t", route, w.Code, w.Body.String(), allowed[method+" "+tail])
		}
	}

	if err := database.UpdateAgentStatus("agent-p", models.AgentStatusAdopted); err != nil {
		t.Fatal(err)
	}
	if w := doRequestWithAuth(t, h, http.MethodPost, "/api/v1/agents/agent-p/routes/ack", map[string]any{}, pendingTestToken); w.Code != http.StatusOK {
		t.Errorf("ack after the approval: %d %s", w.Code, w.Body.String())
	}
}

// TestPendingAgentHeartbeat: the address an agent looked up too late for its
// registration is stored, everything else a stranger could send is not, and
// nothing reaches the activity log.
func TestPendingAgentHeartbeat(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	registerPending(t, h)
	before := auditCount(t, h, cookie)

	for i := range 4 {
		w := doRequestWithAuth(t, h, http.MethodPost, "/api/v1/agents/agent-p/heartbeat", map[string]any{
			"public_ip": "203.0.113.7", "version": "0.8.0", "caddy_running": i%2 == 1, "last_error": "spam", "proxy_mode": "existing",
			"offline_start": map[string]any{"since": "2026-12-01T00:00:00Z", "served_seconds": 5},
		}, pendingTestToken)
		if w.Code != http.StatusOK {
			t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
		}
		var got struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Status != "pending" {
			t.Fatalf("answer = %s (%v)", w.Body.String(), err)
		}
	}
	a, err := database.GetAgent("agent-p")
	if err != nil {
		t.Fatal(err)
	}
	if a.PublicIP != "203.0.113.7" || a.Version != "0.8.0" || a.LastSeen == nil {
		t.Errorf("address, version and last seen not stored: %+v", a)
	}
	if a.LastError != "" || !a.CaddyRunning || a.ProxyMode == "existing" || a.Status != models.AgentStatusPending {
		t.Errorf("pending agent stored more than its address: %+v", a)
	}
	if after := auditCount(t, h, cookie); after != before {
		t.Errorf("pending heartbeats wrote %d audit entries", after-before)
	}
}

func auditCount(t *testing.T, h http.Handler, cookie *http.Cookie) int {
	t.Helper()
	w := doRequest(t, h, http.MethodGet, "/api/v1/audit-log?limit=200", nil, cookie)
	return strings.Count(w.Body.String(), `"action"`)
}

// TestAgentTextsAreBounded: error texts of an approved agent are cut before
// they are stored, audited and sent with every list.
func TestAgentTextsAreBounded(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	seedLiveTopology(t, srv)
	long := strings.Repeat("ä", 100_000)
	if w := doRequestWithAuth(t, h, http.MethodPost, "/api/v1/agents/agent-1/heartbeat", map[string]any{"last_error": long}, liveTestToken); w.Code != http.StatusOK {
		t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
	}
	a, err := database.GetAgent("agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if n := len([]rune(a.LastError)); n != maxAgentText {
		t.Errorf("last_error has %d characters, want %d", n, maxAgentText)
	}
	if w := doRequestWithAuth(t, h, http.MethodPost, "/api/v1/agents/agent-1/routes/ack", map[string]any{
		"reports": []map[string]any{{"artifact_id": "dom-1", "host": "app.example.com", "error": long}},
	}, liveTestToken); w.Code != http.StatusOK {
		t.Fatalf("ack: %d %s", w.Code, w.Body.String())
	}
	dom, err := database.GetDomain(1)
	if err != nil {
		t.Fatal(err)
	}
	if n := len([]rune(dom.ErrorMsg)); n != maxAgentText {
		t.Errorf("domain error has %d characters, want %d", n, maxAgentText)
	}
}

// agentRoutes lists the routes of server.go that take an agent token.
func agentRoutes(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range regexp.MustCompile(`HandleFunc\("([^"]+)", s\.require(?:Any)?AgentAuth\(`).FindAllSubmatch(src, -1) {
		out = append(out, string(m[1]))
	}
	return out
}
