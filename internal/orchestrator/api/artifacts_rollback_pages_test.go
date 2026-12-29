package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/apachegen"
	"github.com/NurRobin/NurProxy/internal/shared/apacheparse"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/nginxgen"
	"github.com/NurRobin/NurProxy/internal/shared/nginxparse"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestArtifacts_Rollback_leavesPagesOut restores a version generated while a
// custom error page and maintenance were on. It is pushed as raw config, so
// what goes live must pass the root helper's raw policy, or the helper would
// refuse it.
func TestArtifacts_Rollback_leavesPagesOut(t *testing.T) {
	const host, page = "dom-1.example.com", "/var/lib/nurproxy-agent/errorpages/page.html"
	route := proxymodel.Route{
		Host: host, Upstream: proxymodel.Upstream{Addr: "10.0.0.1", Port: 8080}, TLS: proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff},
		ErrorPage:   &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("x")},
		Maintenance: &proxymodel.Maintenance{PageDigest: proxymodel.ErrorPageDigest("x")},
	}
	render := map[string]func(proxymodel.Route) string{
		"nginx": func(r proxymodel.Route) string {
			res, err := nginxgen.Render(nginxgen.Input{Route: r, ErrorPagePath: page, MaintenancePagePath: page})
			if err != nil {
				t.Fatal(err)
			}
			return res.HTTPPreamble + "\n" + res.Server
		},
		"apache": func(r proxymodel.Route) string {
			res, err := apachegen.Render(apachegen.Input{Route: r, ErrorPagePath: page, MaintenancePagePath: page})
			if err != nil {
				t.Fatal(err)
			}
			return res.VHost
		},
	}
	policy := map[string]func(string) error{
		"nginx":  func(c string) error { return nginxparse.ValidateManaged(c, nginxparse.ManagedPolicy{Host: host}) },
		"apache": func(c string) error { return apacheparse.ValidateManaged(c, apacheparse.ManagedPolicy{Host: host}) },
	}
	for _, kind := range []string{"nginx", "apache"} {
		t.Run(kind, func(t *testing.T) {
			srv, _ := testServer(t)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			if err := srv.db.CreateAgent(&models.Agent{ID: "agent-1", Name: "agent-1", FQDN: "agent-1.example.com", Status: models.AgentStatusAdopted,
				ProxyMode: "existing", ProxyDetection: &models.ProxyDetection{Installed: true, Kind: kind}}); err != nil {
				t.Fatal(err)
			}
			if err := srv.db.UpdateAgentHealth("agent-1", "", "", "", false, "existing"); err != nil {
				t.Fatal(err)
			}
			old := render[kind](route)
			if policy[kind](old) == nil {
				t.Fatal("version with page parts already passes the raw policy; the test proves nothing")
			}
			seedDomainArtifact(t, srv, "agent-1", "dom-1", old)
			current := route
			current.ErrorPage, current.Maintenance = nil, nil
			current.Upstream.Port = 9090
			if _, err := srv.db.AppendConfigArtifactVersion("dom-1", render[kind](current), models.ArtifactSourceGenerated, "agent", "apply"); err != nil {
				t.Fatal(err)
			}

			w := doRequest(t, h, "POST", "/api/v1/artifacts/dom-1/rollback", map[string]int{"version": 1}, cookie)
			if w.Code != http.StatusOK {
				t.Fatalf("rollback: %d %s", w.Code, w.Body.String())
			}
			got, err := srv.db.GetConfigArtifact("dom-1")
			if err != nil {
				t.Fatal(err)
			}
			if err := policy[kind](got.Content); err != nil {
				t.Fatalf("restored config fails the raw policy: %v\n%s", err, got.Content)
			}
			if !strings.Contains(got.Content, "10.0.0.1:8080") || got.Source != models.ArtifactSourceManual {
				t.Fatalf("restored artifact = %+v", got)
			}
			if stored, err := srv.db.GetConfigArtifactVersion("dom-1", 1); err != nil || stored.Content != old {
				t.Fatalf("history was rewritten: %v", err)
			}
		})
	}
}
