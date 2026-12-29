package reconciler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/recoveryauth"
	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// maintenanceNow is the reconciler clock of the maintenance tests.
var maintenanceNow = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

// pushWithMaintenance seeds the golden nginx topology (helper enrolled) with
// an agent that serves error pages and, when capable, maintenance, runs setup
// and returns the primary's push built at now.
func pushWithMaintenance(t *testing.T, capable bool, now time.Time, setup func(*db.DB)) (goldenPublish, *Reconciler, *db.DB) {
	t.Helper()
	d, err := db.Open(":memory:", goldenKey("db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	seedDesiredStateFixture(t, d, "nginx", true)
	if err := d.UpdateAgentCapabilities(goldenPrimary, &models.ProxyCapabilities{
		ReverseProxy: true, WebSocket: true, ForceHTTPS: true, CustomHeaders: true, PathRewrite: true,
		IPFilter: true, RateLimit: true, CentralTLS: true, AccessLog: true, ErrorLogLevel: true, PathRoutes: true,
		ErrorPage: true, Maintenance: capable,
	}); err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(d)
	}
	authority, err := recoveryauth.New(goldenKey("authority")[:32])
	if err != nil {
		t.Fatal(err)
	}
	hub := newGoldenHub(goldenPrimary, goldenBackup)
	r := New(d, newMockAgentClient(), time.Minute)
	r.clock = func() time.Time { return now }
	r.SetHub(hub)
	r.SetApplyAuthority(authority)
	if err := r.PushAgentRoutes(goldenPrimary); err != nil {
		t.Fatal(err)
	}
	pub, ok := hub.last(goldenPrimary)
	if !ok || pub.signed == nil {
		t.Fatalf("no signed push: %+v", pub)
	}
	return pub, r, d
}

// setMaintenance switches dom to maintenance until until (nil: no end).
func setMaintenance(t *testing.T, d *db.DB, dom models.Domain, until *time.Time, allow []string, page models.MaintenancePageChange, html string) {
	t.Helper()
	if err := d.SetDomainMaintenance(dom.ID, models.DomainMaintenance{Enabled: true, Until: until, Allow: allow}, page, html); err != nil {
		t.Fatal(err)
	}
}

func maintenanceOf(set proxymodel.IntentSet) map[string]*proxymodel.Maintenance {
	out := map[string]*proxymodel.Maintenance{}
	for _, in := range set.Intents {
		if in.Route.Maintenance != nil {
			out[in.Route.Host] = in.Route.Maintenance
		}
	}
	return out
}

func hostOf(t *testing.T, d *db.DB, dom models.Domain) string {
	t.Helper()
	zone, err := d.GetZone(dom.ZoneID)
	if err != nil {
		t.Fatal(err)
	}
	return dom.FQDN(zone.Name)
}

func TestMaintenanceReachesCapableAgentOnly(t *testing.T) {
	until := maintenanceNow.Add(90 * time.Minute)
	var hosts []string
	setup := func(d *db.DB) {
		doms := structuredPrimaryDomains(t, d)
		setMaintenance(t, d, doms[0], &until, []string{"192.0.2.0/24", "2001:db8::1"}, models.MaintenancePageKeep, "")
		setMaintenance(t, d, doms[1], nil, nil, models.MaintenancePageKeep, "")
		hosts = []string{hostOf(t, d, doms[0]), hostOf(t, d, doms[1])}
	}
	std := errorpage.DefaultMaintenancePage()

	t.Run("capable agent", func(t *testing.T) {
		pub, _, _ := pushWithMaintenance(t, true, maintenanceNow, setup)
		got := maintenanceOf(pub.set)
		if len(got) != 2 {
			t.Fatalf("routes in maintenance = %v, want %v", got, hosts)
		}
		first, second := got[hosts[0]], got[hosts[1]]
		if first == nil || first.PageDigest != std.Digest || first.RetryAfter != "Wed, 23 Dec 2026 11:30:00 GMT" ||
			strings.Join(first.Allow, ",") != "192.0.2.0/24,2001:db8::1" {
			t.Fatalf("%s maintenance = %+v", hosts[0], first)
		}
		if second == nil || second.PageDigest != std.Digest || second.RetryAfter != "" || second.Allow != nil {
			t.Fatalf("%s maintenance = %+v, want no Retry-After and no allow list", hosts[1], second)
		}
		// Both show the standard page: it travels once.
		if len(pub.set.ErrorPages) != 1 || pub.set.ErrorPages[0] != std {
			t.Fatalf("set pages = %d, want the standard maintenance page once", len(pub.set.ErrorPages))
		}
		if err := pub.set.Validate(); err != nil {
			t.Fatalf("set does not validate: %v", err)
		}
		envelope := helperprotocol.ManagedIntentSetEnvelope{IntentSet: pub.set, Intent: *pub.signed}
		if err := envelope.Validate(); err != nil {
			t.Fatalf("managed envelope with maintenance does not validate: %v", err)
		}
	})

	// A helper that predates maintenance decodes strictly: neither the set
	// nor the signed intent may name it or carry its page.
	t.Run("agent without the capability", func(t *testing.T) {
		pub, _, _ := pushWithMaintenance(t, false, maintenanceNow, setup)
		assertNoMaintenance(t, pub)
	})
}

func assertNoMaintenance(t *testing.T, pub goldenPublish) {
	t.Helper()
	set, err := json.Marshal(pub.set)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(pub.signed.Envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	std := errorpage.DefaultMaintenancePage().Digest
	for name, raw := range map[string]string{"intent set": string(set), "signed intent": string(signed)} {
		if strings.Contains(strings.ToLower(raw), "maintenance") || strings.Contains(raw, std) {
			t.Fatalf("%s names maintenance or carries its page", name)
		}
	}
}

// TestMaintenanceOwnPageSharedOnce: domains with the same own maintenance
// page carry it once (KN-5278), and it replaces the standard page.
func TestMaintenanceOwnPageSharedOnce(t *testing.T) {
	const own = "<p>back at six {env.HOME}</p>"
	pub, _, _ := pushWithMaintenance(t, true, maintenanceNow, func(d *db.DB) {
		for _, dom := range structuredPrimaryDomains(t, d) {
			setMaintenance(t, d, dom, nil, nil, models.MaintenancePageSet, own)
		}
	})
	got := maintenanceOf(pub.set)
	if len(got) < 2 {
		t.Fatalf("routes in maintenance = %d, want every structured route", len(got))
	}
	for host, m := range got {
		if m.PageDigest != proxymodel.ErrorPageDigest(own) {
			t.Fatalf("%s shows %s, want its own page", host, m.PageDigest)
		}
	}
	if len(pub.set.ErrorPages) != 1 || pub.set.ErrorPages[0].HTML != own {
		t.Fatalf("push carries %d pages, want the shared own page once", len(pub.set.ErrorPages))
	}
}

// TestMaintenanceEndsAtEndTime: from the end time on, the push leaves the
// domain out of maintenance, and the cycle switches it off in the database
// with an audit entry. The reconciler's clock decides, not the wall clock.
func TestMaintenanceEndsAtEndTime(t *testing.T) {
	until := maintenanceNow.Add(time.Hour)
	var dom models.Domain
	setup := func(d *db.DB) {
		dom = structuredPrimaryDomains(t, d)[0]
		setMaintenance(t, d, dom, &until, nil, models.MaintenancePageKeep, "")
	}

	pub, _, _ := pushWithMaintenance(t, true, until.Add(-time.Second), setup)
	if len(maintenanceOf(pub.set)) != 1 {
		t.Fatal("route not in maintenance one second before its end")
	}

	pub, r, d := pushWithMaintenance(t, true, until, setup)
	assertNoMaintenance(t, pub)

	r.expireMaintenance()
	got, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Maintenance.Enabled || got.Maintenance.Until != nil {
		t.Fatalf("maintenance after its end = %+v, want switched off", got.Maintenance)
	}
	entries, _, err := d.QueryAuditLog(db.AuditFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		found = found || e.Action == "maintenance_ended"
	}
	if !found {
		t.Fatal("switching off at the end time was not audited")
	}
}

// TestMaintenanceChangeChangesRevision: switching maintenance on must reach
// an agent whose routes are otherwise unchanged.
func TestMaintenanceChangeChangesRevision(t *testing.T) {
	off, _, _ := pushWithMaintenance(t, true, maintenanceNow, nil)
	on, _, _ := pushWithMaintenance(t, true, maintenanceNow, func(d *db.DB) {
		setMaintenance(t, d, structuredPrimaryDomains(t, d)[0], nil, nil, models.MaintenancePageKeep, "")
	})
	if off.signed.Envelope.Payload.DesiredStateRevision == on.signed.Envelope.Payload.DesiredStateRevision {
		t.Fatal("switching maintenance on kept the desired state revision")
	}
}
