package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestStreamOrigin(t *testing.T) {
	tests := []struct {
		name   string
		remote string
		xff    string
		want   agenthub.Origin
	}{
		{name: "public v4", remote: "203.0.113.7:5000", want: agenthub.Origin{Family: "ipv4"}},
		{name: "public v6", remote: "[2001:db8::7]:5000", want: agenthub.Origin{Family: "ipv6"}},
		{name: "v4-mapped v6 is v4", remote: "[::ffff:203.0.113.7]:5000", want: agenthub.Origin{Family: "ipv4"}},
		{name: "loopback without header is direct", remote: "127.0.0.1:5000", want: agenthub.Origin{Family: "ipv4"}},
		{name: "loopback with header is proxied", remote: "127.0.0.1:5000", xff: "2001:db8::9", want: agenthub.Origin{Family: "ipv6", ViaProxy: true}},
		{name: "private v4 with header", remote: "10.0.0.2:5000", xff: "198.51.100.1", want: agenthub.Origin{Family: "ipv4", ViaProxy: true}},
		{name: "private v6 (ULA) with header", remote: "[fd00::2]:5000", xff: "198.51.100.1", want: agenthub.Origin{Family: "ipv4", ViaProxy: true}},
		{name: "last hop decides the family", remote: "127.0.0.1:5000", xff: "198.51.100.1, 2001:db8::9", want: agenthub.Origin{Family: "ipv6", ViaProxy: true}},
		{name: "unparsable header keeps the peer family", remote: "[::1]:5000", xff: "unknown", want: agenthub.Origin{Family: "ipv6", ViaProxy: true}},
		// A public peer cannot be our proxy: the header is the client's claim.
		{name: "public peer with header is not proxied", remote: "203.0.113.7:5000", xff: "2001:db8::9", want: agenthub.Origin{Family: "ipv4"}},
		{name: "unknown peer", remote: "@", want: agenthub.Origin{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.remote
			if tc.xff != "" {
				r.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := streamOrigin(r); got != tc.want {
				t.Fatalf("streamOrigin = %+v, want %+v", got, tc.want)
			}
		})
	}
}

type listedConnection struct {
	ID         string           `json:"id"`
	Connection *agentConnection `json:"connection"`
}

func listConnections(t *testing.T, h http.Handler, cookie *http.Cookie) map[string]*agentConnection {
	t.Helper()
	w := doRequest(t, h, "GET", "/api/v1/agents", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("list agents: %d %s", w.Code, w.Body.String())
	}
	var list []listedConnection
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	out := map[string]*agentConnection{}
	for _, a := range list {
		out[a.ID] = a.Connection
	}
	return out
}

func TestListAgentsConnection(t *testing.T) {
	srv, database := testServer(t)
	token := makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
	if err := database.CreateAgent(&models.Agent{ID: "agent-p", Name: "new", FQDN: "new.example.com", TokenHash: auth.HashToken("other"), Status: models.AgentStatusPending, DNSMode: models.DNSModeStatic}); err != nil {
		t.Fatal(err)
	}
	hub := agenthub.New()
	acked := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	srv.SetAgentHub(hub, &syncPusher{confirmed: map[string]time.Time{"agent-1": acked}})
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	ts := httptest.NewServer(h)
	defer ts.Close()

	open := func(xff string) func() {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/agents/agent-1/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("stream: %v %v", err, resp)
		}
		return func() {
			cancel()
			_ = resp.Body.Close()
			deadline := time.Now().Add(3 * time.Second)
			for hub.Connected("agent-1") {
				if time.Now().After(deadline) {
					t.Fatal("stream did not close")
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}

	before := listConnections(t, h, cookie)
	if c := before["agent-1"]; c == nil || c.StreamConnected || c.Since.IsZero() || c.ReconnectsSince == nil {
		t.Fatalf("before any stream: %+v, want disconnected since the start", c)
	}
	if c := before["agent-p"]; c != nil {
		t.Fatalf("pending agent: %+v, want no connection", c)
	}

	closeFirst := open("")
	closeFirst()
	closeSecond := open("2001:db8::9")
	c := listConnections(t, h, cookie)["agent-1"]
	if c == nil || !c.StreamConnected || c.Reconnects24h != 1 || c.Family != "ipv6" || !c.ViaProxy {
		t.Fatalf("after a reconnect through a proxy: %+v", c)
	}
	if c.LastAckAt == nil || !c.LastAckAt.Equal(acked) {
		t.Fatalf("last_ack_at = %v, want %s", c.LastAckAt, acked)
	}
	connectedSince := c.Since
	closeSecond()

	c = listConnections(t, h, cookie)["agent-1"]
	if c == nil || c.StreamConnected || c.Family != "" || c.ViaProxy || c.Since.Before(connectedSince) {
		t.Fatalf("after the stream closed: %+v, want disconnected since the close", c)
	}
}

// Without a hub (streaming off) the field is left out, as before.
func TestListAgentsConnectionWithoutHub(t *testing.T) {
	srv, database := testServer(t)
	makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	w := doRequest(t, h, "GET", "/api/v1/agents", nil, cookie)
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil || len(raw) != 1 {
		t.Fatalf("list agents: %v %s", err, w.Body.String())
	}
	if _, ok := raw[0]["connection"]; ok {
		t.Fatalf("connection present without a hub: %s", raw[0]["connection"])
	}
}
