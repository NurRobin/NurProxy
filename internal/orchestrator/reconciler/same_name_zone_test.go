package reconciler

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/tls"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// addSameNameZone adds a second, newer zone "example.com" at another provider.
func addSameNameZone(t *testing.T, d *db.DB) *models.Zone {
	t.Helper()
	if err := d.CreateProvider(&models.Provider{ID: "prov-2", Type: "mock", Name: "New", Config: `{"api_token":"new"}`}); err != nil {
		t.Fatal(err)
	}
	zone := &models.Zone{ID: "zone-2", ProviderID: "prov-2", ExternalID: "ext-zone-2", Name: "example.com"}
	if err := d.CreateZone(zone); err != nil {
		t.Fatal(err)
	}
	return zone
}

func targetZone(t *testing.T, tg *tls.RenewTarget) string {
	t.Helper()
	if tg == nil {
		t.Fatal("no target")
	}
	var cfg struct {
		Token  string `json:"api_token"`
		ZoneID string `json:"zone_id"`
	}
	if err := json.Unmarshal([]byte(tg.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.Token + "/" + cfg.ZoneID
}

// TestCertTargetFollowsDomainZone: with two zones of one name at different
// providers, the ACME TXT record goes to the provider of the domain's zone, on
// first issuance and on renewal, for per-host and wildcard certificates.
func TestCertTargetFollowsDomainZone(t *testing.T) {
	registerMockProvider(t)
	d := testDB(t)
	_, _, _, srv, _ := setupScenario(t, d) // app.example.com in the older zone
	zone := addSameNameZone(t, d)
	for _, dom := range []*models.Domain{
		{Subdomain: "moved", ProxyConfig: models.ProxyConfig{}},
		{Subdomain: "wild", ProxyConfig: models.ProxyConfig{TLSWildcard: true}},
	} {
		dom.ZoneID, dom.ServerID, dom.Port, dom.SSLMode, dom.Status = zone.ID, srv.ID, 8080, models.SSLModeAuto, models.DomainStatusPending
		if err := d.CreateDomain(dom); err != nil {
			t.Fatal(err)
		}
	}
	// On its way out of the older zone: it no longer says where the host lives.
	gone := &models.Domain{Subdomain: "moved", ZoneID: "zone-1", ServerID: srv.ID, Port: 8080, SSLMode: models.SSLModeAuto, Status: models.DomainStatusDeleting}
	if err := d.CreateDomain(gone); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"app.example.com":   "secret/ext-zone-1",
		"moved.example.com": "new/ext-zone-2",
		testWildcardHost:    "new/ext-zone-2",
	}
	store := NewCertRenewalStore(d)
	ctx := context.Background()
	for host, zone := range want {
		tg, err := store.TargetForHost(ctx, host)
		if err != nil {
			t.Fatal(err)
		}
		if got := targetZone(t, tg); got != zone {
			t.Errorf("TargetForHost(%s) uses %s, want %s", host, got, zone)
		}
	}
	scan := func(name string, firstIssue bool) {
		t.Helper()
		targets, err := store.DueForRenewal(ctx, tls.DefaultRenewWindow)
		if err != nil || len(targets) != len(want) {
			t.Fatalf("%s: targets = %+v, %v", name, targets, err)
		}
		for i := range targets {
			if got := targetZone(t, &targets[i]); got != want[targets[i].Host] || targets[i].FirstIssue != firstIssue {
				t.Errorf("%s: %s uses %s (first issue %t), want %s", name, targets[i].Host, got, targets[i].FirstIssue, want[targets[i].Host])
			}
		}
	}
	scan("first issuance", true)
	for host := range want {
		upsertCert(t, d, models.Certificate{ID: host, Host: host, Names: []string{host}, IsWildcard: host == testWildcardHost,
			CertPEM: "C", KeyPEM: "K", ExpiresAt: time.Now().Add(24 * time.Hour)})
	}
	scan("renewal", false)
}

// TestWildcardCertKeptForSameNameZone: the shared cert stays while only a
// domain in the newer of two same-named zones uses it.
func TestWildcardCertKeptForSameNameZone(t *testing.T) {
	d := testDB(t)
	_, _, _, srv, _ := setupScenario(t, d)
	zone := addSameNameZone(t, d)
	dom := &models.Domain{Subdomain: "wild", ZoneID: zone.ID, ServerID: srv.ID, Port: 8080, SSLMode: models.SSLModeAuto,
		Status: models.DomainStatusActive, ProxyConfig: models.ProxyConfig{TLSWildcard: true}}
	if err := d.CreateDomain(dom); err != nil {
		t.Fatal(err)
	}
	upsertCert(t, d, models.Certificate{ID: testWildcardHost, Host: testWildcardHost, Names: []string{testWildcardHost}, IsWildcard: true, CertPEM: "W", KeyPEM: "K"})
	r := New(d, newMockAgentClient(), time.Minute)
	r.pruneUnusedWildcardCerts()
	if !certExists(t, d, testWildcardHost) {
		t.Fatal("wildcard cert deleted while a domain of the newer zone uses it")
	}
	dom.ProxyConfig.TLSWildcard = false
	if err := d.UpdateDomain(dom); err != nil {
		t.Fatal(err)
	}
	r.pruneUnusedWildcardCerts()
	if certExists(t, d, testWildcardHost) {
		t.Fatal("unused wildcard cert kept")
	}
}
