package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestDeletingDomainRefusesEdits: a dialog still open in another tab must not
// bring a domain back that is being torn down.
func TestDeletingDomainRefusesEdits(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	id, _ := seedDomainTopology(t, srv, cookie)
	domainID := id
	if err := database.CreateConfigArtifact(&models.ConfigArtifact{
		ID: artifactIDForDomainID(id), AgentID: "agent-1", Backend: "nginx", DomainID: &domainID,
		Target: models.Target{Kind: models.TargetKindFile, Path: "/etc/nginx/conf.d/x.conf"},
		Source: models.ArtifactSourceGenerated, Content: "server {}",
	}, "tester", "seed"); err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateDomainStatus(id, models.DomainStatusDeleting, ""); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, method, path string
		body               any
	}{
		{"update", http.MethodPut, fmt.Sprintf("/api/v1/domains/%d", id), map[string]any{"port": 9090}},
		{"manual config", http.MethodPut, fmt.Sprintf("/api/v1/domains/%d/config", id), map[string]any{"config": json.RawMessage(`"server { listen 80; }"`)}},
		{"config reset", http.MethodPost, fmt.Sprintf("/api/v1/domains/%d/config/reset", id), nil},
		{"artifact reset", http.MethodPost, "/api/v1/artifacts/" + artifactIDForDomainID(id) + "/reset-to-model", nil},
	} {
		w := doRequest(t, h, tc.method, tc.path, tc.body, cookie)
		if w.Code != http.StatusConflict {
			t.Errorf("%s: %d %s, want 409", tc.name, w.Code, w.Body.String())
		}
		dom, err := database.GetDomain(id)
		if err != nil {
			t.Fatal(err)
		}
		if dom.Status != models.DomainStatusDeleting {
			t.Fatalf("%s: status = %s, want deleting", tc.name, dom.Status)
		}
	}
	art, err := database.GetConfigArtifact(artifactIDForDomainID(id))
	if err != nil {
		t.Fatal(err)
	}
	if art.Source != models.ArtifactSourceGenerated || art.Content != "server {}" {
		t.Errorf("artifact changed: %s %q", art.Source, art.Content)
	}
}
