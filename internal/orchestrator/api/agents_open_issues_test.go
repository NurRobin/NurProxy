package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// The agent list carries open_issues: unresolved error/critical diagnostics only.
func TestListAgents_openIssues(t *testing.T) {
	tests := []struct {
		name       string
		severities []recoverymodel.Severity
		want       int
	}{
		{name: "no diagnostics", want: 0},
		{name: "warning and info do not count", severities: []recoverymodel.Severity{recoverymodel.SeverityWarning, recoverymodel.SeverityInfo}, want: 0},
		{name: "error and critical count", severities: []recoverymodel.Severity{recoverymodel.SeverityError, recoverymodel.SeverityCritical, recoverymodel.SeverityWarning}, want: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, database := testServer(t)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			makeAgent(t, database, "agent-1", "edge1.example.com", models.AgentStatusAdopted, nil)
			for i, sev := range tt.severities {
				d := recoveryDiagnostic("agent-1")
				d.Severity = sev
				d.ResourceFingerprint = "fp-" + string(rune('a'+i))
				d.ID = recoverymodel.StableDiagnosticID("agent-1", d.Code, d.ResourceFingerprint)
				if err := database.UpsertDiagnostic("agent-1", d); err != nil {
					t.Fatal(err)
				}
			}
			w := doRequest(t, h, http.MethodGet, "/api/v1/agents", nil, cookie)
			if w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			var got []struct {
				ID         string `json:"id"`
				OpenIssues int    `json:"open_issues"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].OpenIssues != tt.want {
				t.Fatalf("got %+v, want open_issues=%d", got, tt.want)
			}
		})
	}
}
