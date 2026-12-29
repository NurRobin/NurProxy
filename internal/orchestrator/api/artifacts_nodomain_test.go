package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// seedDomainArtifact is seedArtifact for an artifact that belongs to a domain:
// it creates a domain named after artifactID on agentID (plus the provider,
// zone and server it needs, once) and links the artifact to it. Edit, reject
// and rollback only work on such artifacts.
func seedDomainArtifact(t *testing.T, srv *Server, agentID, artifactID, content string) *models.ConfigArtifact {
	t.Helper()
	if _, err := srv.db.GetAgent(agentID); err != nil {
		a := &models.Agent{ID: agentID, Name: agentID, FQDN: agentID + ".example.com", Status: models.AgentStatusAdopted}
		if cErr := srv.db.CreateAgent(a); cErr != nil {
			t.Fatalf("CreateAgent: %v", cErr)
		}
	}
	if _, err := srv.db.GetProvider("prov-art"); err != nil {
		if cErr := srv.db.CreateProvider(&models.Provider{ID: "prov-art", Type: "cloudflare", Name: "CF", Config: `{"api_token":"test"}`}); cErr != nil {
			t.Fatalf("CreateProvider: %v", cErr)
		}
		if cErr := srv.db.CreateZone(&models.Zone{ID: "zone-art", ProviderID: "prov-art", ExternalID: "ext-art", Name: "example.com"}); cErr != nil {
			t.Fatalf("CreateZone: %v", cErr)
		}
	}
	serverID := "srv-art-" + agentID
	if _, err := srv.db.GetServer(serverID); err != nil {
		if cErr := srv.db.CreateServer(&models.Server{ID: serverID, AgentID: agentID, Name: "Backend", Address: "10.0.0.1"}); cErr != nil {
			t.Fatalf("CreateServer: %v", cErr)
		}
	}
	dom := &models.Domain{Subdomain: artifactID, ZoneID: "zone-art", ServerID: serverID, Port: 8080, Status: models.DomainStatusActive}
	if err := srv.db.CreateDomain(dom); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	art := &models.ConfigArtifact{
		ID:       artifactID,
		AgentID:  agentID,
		Backend:  "caddy",
		Target:   models.Target{Kind: models.TargetKindCaddyRoute, Path: "caddy:route:" + artifactID},
		Source:   models.ArtifactSourceGenerated,
		DomainID: &dom.ID,
		Content:  content,
	}
	if err := srv.db.CreateConfigArtifact(art, "tester", "seed"); err != nil {
		t.Fatalf("CreateConfigArtifact: %v", err)
	}
	return art
}

// An artifact without a domain is never pushed to the agent (the desired state
// is built from domains), so edit, reject and rollback would store a change
// that waits in "applying" forever. Each is refused with 409 "no_domain" and
// leaves the artifact as it was; a domain's artifact is accepted as before.
func TestArtifacts_withoutDomainRefusesChanges(t *testing.T) {
	type call struct {
		method, path string
		body         any
	}
	tests := []struct {
		name string
		call call
	}{
		{"edit", call{"PUT", "/api/v1/artifacts/%s/content", map[string]string{"content": `{"handle":[{"handler":"static_response"}]}`}}},
		{"reject", call{"POST", "/api/v1/artifacts/%s/reject", nil}},
		{"rollback", call{"POST", "/api/v1/artifacts/%s/rollback", map[string]int{"version": 1}}},
	}
	for _, tc := range tests {
		for _, withDomain := range []bool{false, true} {
			name := tc.name + "/without domain"
			if withDomain {
				name = tc.name + "/with domain"
			}
			t.Run(name, func(t *testing.T) {
				srv, _ := testServer(t)
				h := srv.Handler()
				cookie := setupAdmin(t, h)
				const id = "file-1"
				if withDomain {
					seedDomainArtifact(t, srv, "agent-1", id, `{"handle":[]}`)
				} else {
					seedArtifact(t, srv, "agent-1", id, `{"handle":[]}`)
				}
				// A second version so rollback to 1 has something to restore,
				// and a drift so reject has something to overwrite.
				if _, err := srv.db.AppendConfigArtifactVersion(id, `{"handle":["v2"]}`, models.ArtifactSourceManual, "op", "edit"); err != nil {
					t.Fatal(err)
				}
				if err := srv.db.MarkConfigArtifactDrifted(id); err != nil {
					t.Fatal(err)
				}
				before, _ := srv.db.GetConfigArtifact(id)
				beforeVers, _ := srv.db.ListConfigArtifactVersions(id)

				w := doRequest(t, h, tc.call.method, fmt.Sprintf(tc.call.path, id), tc.call.body, cookie)
				after, _ := srv.db.GetConfigArtifact(id)
				afterVers, _ := srv.db.ListConfigArtifactVersions(id)

				if withDomain {
					if w.Code != http.StatusOK {
						t.Fatalf("%s on a domain's artifact: %d %s, want 200", tc.name, w.Code, w.Body.String())
					}
					return
				}
				if w.Code != http.StatusConflict {
					t.Fatalf("%s without domain: %d %s, want 409", tc.name, w.Code, w.Body.String())
				}
				var resp struct {
					Error  string `json:"error"`
					Reason string `json:"reason"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
					t.Fatal(err)
				}
				if resp.Reason != artifactNoDomain || resp.Error == "" {
					t.Errorf("body = %s, want reason %q and an error text", w.Body.String(), artifactNoDomain)
				}
				if after.ApplyState != before.ApplyState || after.LiveVersion != before.LiveVersion ||
					after.Content != before.Content || after.Source != before.Source || after.Drifted != before.Drifted {
					t.Errorf("refused %s changed the artifact:\nbefore %+v\nafter  %+v", tc.name, before, after)
				}
				if len(afterVers) != len(beforeVers) {
					t.Errorf("refused %s wrote a version: %d → %d", tc.name, len(beforeVers), len(afterVers))
				}
			})
		}
	}
}

// Bulk reject skips drifted artifacts without a domain and counts them in
// skipped and skipped_no_domain; the domain's artifacts are reverted. Bulk
// accept still keeps the host change of either kind.
func TestArtifacts_BulkWithoutDomain(t *testing.T) {
	seed := func(t *testing.T, srv *Server) {
		t.Helper()
		seedDomainArtifact(t, srv, "agent-1", "dom-a", `{"handle":[]}`)
		seedArtifact(t, srv, "agent-1", "file-b", `{"handle":[]}`)
		for _, id := range []string{"dom-a", "file-b"} {
			if _, _, err := srv.db.ReconcileArtifactChecksum(id, "agent-1", "other", `{"handle":["host"]}`); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("reject", func(t *testing.T) {
		srv, _ := testServer(t)
		h := srv.Handler()
		cookie := setupAdmin(t, h)
		seed(t, srv)
		before, _ := srv.db.GetConfigArtifact("file-b")

		w := doRequest(t, h, "POST", "/api/v1/artifacts/bulk", map[string]string{"action": "reject"}, cookie)
		if w.Code != http.StatusOK {
			t.Fatalf("bulk: %d %s", w.Code, w.Body.String())
		}
		var got struct {
			Resolved        int `json:"resolved"`
			Skipped         int `json:"skipped"`
			SkippedNoDomain int `json:"skipped_no_domain"`
			Total           int `json:"total"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Resolved != 1 || got.Skipped != 1 || got.SkippedNoDomain != 1 || got.Total != 2 {
			t.Errorf("bulk reject = %+v, want resolved 1, skipped 1, skipped_no_domain 1, total 2", got)
		}
		after, _ := srv.db.GetConfigArtifact("file-b")
		if !after.Drifted || after.ApplyState != before.ApplyState || after.LiveVersion != before.LiveVersion {
			t.Errorf("skipped artifact changed:\nbefore %+v\nafter  %+v", before, after)
		}
		dom, _ := srv.db.GetConfigArtifact("dom-a")
		if dom.Drifted {
			t.Errorf("domain artifact still drifted after bulk reject")
		}
	})

	t.Run("accept", func(t *testing.T) {
		srv, _ := testServer(t)
		h := srv.Handler()
		cookie := setupAdmin(t, h)
		seed(t, srv)

		w := doRequest(t, h, "POST", "/api/v1/artifacts/bulk", map[string]string{"action": "accept"}, cookie)
		if w.Code != http.StatusOK {
			t.Fatalf("bulk: %d %s", w.Code, w.Body.String())
		}
		var got struct {
			Resolved        int `json:"resolved"`
			SkippedNoDomain int `json:"skipped_no_domain"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Resolved != 2 || got.SkippedNoDomain != 0 {
			t.Errorf("bulk accept = %+v, want both resolved", got)
		}
	})
}

// Keeping the host change stays allowed without a domain: it only records what
// is already on disk.
func TestArtifacts_AcceptWithoutDomainAllowed(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	seedArtifact(t, srv, "agent-1", "file-1", `{"handle":[]}`)
	if _, _, err := srv.db.ReconcileArtifactChecksum("file-1", "agent-1", "other", `{"handle":["host"]}`); err != nil {
		t.Fatal(err)
	}
	w := doRequest(t, h, "POST", "/api/v1/artifacts/file-1/accept", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("accept: %d %s", w.Code, w.Body.String())
	}
}
