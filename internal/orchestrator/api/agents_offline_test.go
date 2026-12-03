package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestValidOfflineStart(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		report models.OfflineStart
		want   bool
	}{
		{"served two hours", models.OfflineStart{Since: now.Add(-2 * time.Hour), ServedSeconds: 7200}, true},
		{"reachable almost at once", models.OfflineStart{Since: now.Add(-time.Minute), ServedSeconds: 3}, true},
		{"agent clock a bit ahead", models.OfflineStart{Since: now.Add(30 * time.Minute), ServedSeconds: 0}, true},
		{"no start", models.OfflineStart{ServedSeconds: 10}, false},
		{"negative", models.OfflineStart{Since: now.Add(-time.Hour), ServedSeconds: -1}, false},
		{"start far in the future", models.OfflineStart{Since: now.Add(48 * time.Hour)}, false},
		{"served longer than since start", models.OfflineStart{Since: now.Add(-time.Hour), ServedSeconds: 3 * 3600}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := validOfflineStart(tc.report, now); got != tc.want {
				t.Fatalf("validOfflineStart = %t, want %t", got, tc.want)
			}
		})
	}
}

// An offline start report is audited once, also when the agent sends it
// again, and shows on the agent in the list; a garbage report does neither.
func TestHeartbeatOfflineStartAuditedOnce(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedLiveTopology(t, srv)

	since := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Second)
	report := map[string]any{"since": since, "served_seconds": 9000}
	beat := func(body map[string]any) {
		t.Helper()
		w := doRequestWithAuth(t, h, "POST", "/api/v1/agents/agent-1/heartbeat", body, liveTestToken)
		if w.Code != http.StatusOK {
			t.Fatalf("heartbeat: %d %s", w.Code, w.Body.String())
		}
	}
	served := func() []models.AuditLogEntry {
		t.Helper()
		entries, _, err := database.ListAuditLog(100, 0)
		if err != nil {
			t.Fatal(err)
		}
		var out []models.AuditLogEntry
		for _, e := range entries {
			if e.Action == "agent_served_offline" {
				out = append(out, e)
			}
		}
		return out
	}

	beat(map[string]any{"offline_start": map[string]any{"since": time.Now().Add(72 * time.Hour), "served_seconds": 1}})
	if n := len(served()); n != 0 {
		t.Fatalf("implausible report audited %d times", n)
	}
	beat(map[string]any{"offline_start": report})
	beat(map[string]any{"offline_start": report}) // answer to the first was lost
	beat(map[string]any{})

	entries := served()
	if len(entries) != 1 {
		t.Fatalf("agent_served_offline audited %d times, want 1", len(entries))
	}
	if e := entries[0]; e.EntityID != "agent-1" || e.Source != models.AuditSourceAgent || !strings.Contains(e.Details, "2h30m0s") {
		t.Errorf("audit entry = %+v", e)
	}

	w := doRequest(t, h, "GET", "/api/v1/agents", nil, cookie)
	var agents []models.Agent
	if err := json.Unmarshal(w.Body.Bytes(), &agents); err != nil || len(agents) != 1 {
		t.Fatalf("list agents: %v %s", err, w.Body.String())
	}
	got := agents[0].OfflineStart
	if got == nil || !got.Since.Equal(since) || got.ServedSeconds != 9000 || got.ReportedAt.IsZero() {
		t.Fatalf("offline_start on the agent = %+v", got)
	}

	// Some days later the notice is gone from the list.
	var list []models.Agent
	list = append(list, models.Agent{ID: "agent-1"})
	srv.offlineStarts.attach(list, time.Now().Add(offlineNoticeTTL+time.Hour))
	if list[0].OfflineStart != nil {
		t.Errorf("notice still shown after %s", offlineNoticeTTL)
	}
}
