package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/agenthub"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestListAgentsConfigTooLarge: an agent that no longer gets its configuration
// says so in the agent list, until a push goes out again.
func TestListAgentsConfigTooLarge(t *testing.T) {
	srv, database := testServer(t)
	makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
	hub := agenthub.New()
	srv.SetAgentHub(hub, nil)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	_, unsubscribe := hub.Subscribe("agent-1")
	defer unsubscribe()

	for _, tc := range []struct {
		size int
		want bool
	}{{10, false}, {proxymodel.MaxStreamLineBytes, true}, {10, false}} {
		hub.PublishIntentSet("agent-1", proxymodel.IntentSet{Keep: []string{strings.Repeat("k", tc.size)}})
		w := doRequest(t, h, http.MethodGet, "/api/v1/agents", nil, cookie)
		var agents []struct {
			ConfigTooLarge *agenthub.Oversize `json:"config_too_large"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &agents); err != nil || len(agents) != 1 {
			t.Fatalf("agents: %v %s", err, w.Body.String())
		}
		got := agents[0].ConfigTooLarge
		if (got != nil) != tc.want || (got != nil && got.Bytes <= got.Limit) {
			t.Errorf("size %d: config_too_large = %+v, want set = %t", tc.size, got, tc.want)
		}
	}
}
