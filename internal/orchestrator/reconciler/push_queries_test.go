package reconciler

import (
	"fmt"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// maxPushQueries is what one push of a built-in agent may read: the agent
// (2), the snapshot (8, two of them the global and the domains' error pages)
// and the certificate bundles (1), however many domains it serves (up to 500
// per IN list).
const maxPushQueries = 11

// The queries a push sends do not grow with the agent's domains, and a push
// whose statuses are already current writes nothing.
func TestPushQueriesIndependentOfDomainCount(t *testing.T) {
	cases := []struct {
		name    string
		domains int
	}{
		{"10 domains", 10},
		{"400 domains", 400},
	}
	counts := map[string]int64{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := crypto.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			d, counter, err := db.OpenCounted(":memory:", key)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Close() })
			_, zone, agent, srv, _ := setupScenario(t, d)
			seedPushDomains(t, d, zone, srv, agent.ID, tc.domains)

			hub := newGoldenHub(agent.ID)
			r := New(d, newMockAgentClient(), time.Minute)
			r.SetHub(hub)
			// The first push may settle statuses; measure the steady state.
			if err := r.PushAgentRoutes(agent.ID); err != nil {
				t.Fatal(err)
			}
			counter.Reset()
			if err := r.PushAgentRoutes(agent.ID); err != nil {
				t.Fatal(err)
			}
			pub, ok := hub.last(agent.ID)
			if !ok || len(pub.set.Intents) != tc.domains+1 || len(pub.set.Certs) != tc.domains {
				t.Fatalf("push carried %d intents and %d certs, want %d and %d", len(pub.set.Intents), len(pub.set.Certs), tc.domains+1, tc.domains)
			}
			if q := counter.Queries(); q > maxPushQueries {
				t.Errorf("push sent %d queries, want at most %d", q, maxPushQueries)
			}
			if e := counter.Execs(); e != 0 {
				t.Errorf("steady-state push wrote %d statements, want 0", e)
			}
			counts[tc.name] = counter.Queries()
			t.Logf("%d domains: %d queries, %d statements written per push", tc.domains, counter.Queries(), counter.Execs())
		})
	}
	if counts["10 domains"] != counts["400 domains"] {
		t.Errorf("queries per push grow with domains: %v", counts)
	}
}

// seedPushDomains adds n central-TLS domains with a stored certificate and a
// live artifact each.
func seedPushDomains(t *testing.T, d *db.DB, zone *models.Zone, srv *models.Server, agentID string, n int) {
	t.Helper()
	for i := range n {
		dom := &models.Domain{
			Subdomain: fmt.Sprintf("d%d", i), ZoneID: zone.ID, ServerID: srv.ID,
			Port: 8000 + i, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive,
		}
		if err := d.CreateDomain(dom); err != nil {
			t.Fatal(err)
		}
		host := dom.FQDN(zone.Name)
		if err := d.UpsertCertificate(&models.Certificate{ID: "c-" + host, Host: host, Names: []string{host}, CertPEM: "C", KeyPEM: "K"}); err != nil {
			t.Fatal(err)
		}
		if err := d.CreateConfigArtifact(&models.ConfigArtifact{
			ID: artifactIDForDomain(dom.ID), AgentID: agentID, Backend: "caddy",
			Target:  models.Target{Kind: "caddy-route", Path: "caddy:route:" + host},
			Content: "{}",
		}, "test", "seed"); err != nil {
			t.Fatal(err)
		}
	}
}
