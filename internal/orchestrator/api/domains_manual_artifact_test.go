package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestListDomains_marksPinnedManualArtifact checks that the domain list reports
// a domain whose config artifact is pinned manual, so the list agrees with
// GET /domains/{id}/config.
func TestListDomains_marksPinnedManualArtifact(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	database.CreateProvider(&models.Provider{ID: "prov-1", Type: "cloudflare", Name: "CF", Config: `{"api_token":"test"}`})
	database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", ExternalID: "ext-1", Name: "example.com"})
	database.CreateAgent(&models.Agent{ID: "agent-1", Name: "Agent", FQDN: "agent.example.com", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted})
	database.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "S1", Address: "10.0.0.1"})

	pinned := &models.Domain{Subdomain: "pinned", ZoneID: "zone-1", ServerID: "srv-1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
	generated := &models.Domain{Subdomain: "generated", ZoneID: "zone-1", ServerID: "srv-1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
	if err := database.CreateDomain(pinned); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateDomain(generated); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		dom    *models.Domain
		source models.ArtifactSource
	}{
		{pinned, models.ArtifactSourceManual},
		{generated, models.ArtifactSourceGenerated},
	} {
		id := c.dom.ID
		art := &models.ConfigArtifact{
			ID: fmt.Sprintf("dom-%d", id), AgentID: "agent-1", Backend: "caddy",
			Target:   models.Target{Kind: models.TargetKindCaddyRoute, Path: fmt.Sprintf("route-%d", id)},
			Source:   c.source,
			DomainID: &id,
			Content:  `{"handle":[]}`,
		}
		if err := database.CreateConfigArtifact(art, "tester", "seed"); err != nil {
			t.Fatalf("CreateConfigArtifact: %v", err)
		}
	}

	w := doRequest(t, handler, "GET", "/api/v1/domains", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	var got []models.Domain
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"pinned": true, "generated": false}
	for _, d := range got {
		if d.ManualArtifact != want[d.Subdomain] {
			t.Errorf("%s: manual_artifact = %v, want %v", d.Subdomain, d.ManualArtifact, want[d.Subdomain])
		}
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(got))
	}
}
