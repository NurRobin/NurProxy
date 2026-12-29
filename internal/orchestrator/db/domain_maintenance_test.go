package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/errorpage"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func maintenanceFixture(t *testing.T) (*DB, *models.Domain, *models.Domain) {
	t.Helper()
	d := testDB(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(d.CreateProvider(&models.Provider{ID: "p", Type: "mock", Name: "p", Config: `{}`}))
	must(d.CreateZone(&models.Zone{ID: "z", ProviderID: "p", ExternalID: "x", Name: "example.com"}))
	must(d.CreateAgent(&models.Agent{ID: "a1", Name: "a1", FQDN: "a1.example.com", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}))
	must(d.AddAgentZone("a1", "z"))
	must(d.CreateServer(&models.Server{ID: "s1", AgentID: "a1", Name: "s1", Address: "10.0.0.1"}))
	dom := &models.Domain{Subdomain: "app", ZoneID: "z", ServerID: "s1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
	must(d.CreateDomain(dom))
	certOnly := &models.Domain{Subdomain: "mail", ZoneID: "z", ServerID: "s1", Port: 80, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive, CertOnly: true}
	must(d.CreateDomain(certOnly))
	return d, dom, certOnly
}

func TestUpdateDomainMaintenanceStoresAndKeeps(t *testing.T) {
	d, dom, _ := maintenanceFixture(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	allow := []string{" 10.0.0.0/8 ", "2001:db8::1", "10.0.0.0/8", ""}
	change, err := d.UpdateDomainMaintenance(dom.ID, models.MaintenanceUpdate{
		Enabled: boolPtr(true), Until: json.RawMessage(`"2026-12-23T12:30:00.9+01:00"`), Allow: &allow,
		HTML: json.RawMessage(`"<p>back soon</p>"`),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !change.Changed() || change.PageAfter == nil || change.PageBefore != nil {
		t.Fatalf("change = %+v", change)
	}
	got, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	m := got.Maintenance
	wantUntil := time.Date(2026, 12, 23, 11, 30, 0, 0, time.UTC)
	if !m.Enabled || m.Until == nil || !m.Until.Equal(wantUntil) || strings.Join(m.Allow, ",") != "10.0.0.0/8,2001:db8::1" {
		t.Fatalf("stored maintenance = %+v (until %v)", m, m.Until)
	}
	page, _, err := d.DomainMaintenancePage(dom.ID)
	if err != nil || page.HTML != "<p>back soon</p>" || page.Digest != proxymodel.ErrorPageDigest(page.HTML) {
		t.Fatalf("own page = %+v, %v", page, err)
	}

	// A domain update built from any copy leaves maintenance alone.
	got.Maintenance = models.DomainMaintenance{}
	got.Port = 81
	if err := d.UpdateDomain(got); err != nil {
		t.Fatal(err)
	}
	again, _ := d.GetDomain(dom.ID)
	if !again.Maintenance.Enabled || again.Maintenance.Until == nil {
		t.Fatalf("UpdateDomain cleared maintenance: %+v", again.Maintenance)
	}

	// Leaving fields out keeps them; switching off drops the end time but
	// keeps the allow list and page for the next time.
	change, err = d.UpdateDomainMaintenance(dom.ID, models.MaintenanceUpdate{Enabled: boolPtr(false)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if change.After.Enabled || change.After.Until != nil || len(change.After.Allow) != 2 || change.PageAfter == nil {
		t.Fatalf("after switching off = %+v", change)
	}
	if desc := DescribeMaintenance(change.Before, change.PageBefore); !strings.Contains(desc, "on, until 2026-12-23T11:30:00Z, 2 allowed") {
		t.Fatalf("audit text = %q", desc)
	}

	// null removes the own page.
	if _, err := d.UpdateDomainMaintenance(dom.ID, models.MaintenanceUpdate{HTML: json.RawMessage(`null`)}, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.DomainMaintenancePage(dom.ID); !errors.Is(err, ErrNoDomainMaintenancePage) {
		t.Fatalf("page not removed: %v", err)
	}
}

func TestUpdateDomainMaintenanceRefuses(t *testing.T) {
	d, dom, certOnly := maintenanceFixture(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	bad := []string{"10.0.0.0/33"}
	tooMany := make([]string, proxymodel.MaxMaintenanceAllow+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	for _, tc := range []struct {
		name  string
		id    int64
		u     models.MaintenanceUpdate
		field string
	}{
		{"end time in the past", dom.ID, models.MaintenanceUpdate{Enabled: boolPtr(true), Until: json.RawMessage(`"2026-12-23T09:59:59Z"`)}, "until"},
		{"end time now", dom.ID, models.MaintenanceUpdate{Enabled: boolPtr(true), Until: json.RawMessage(`"2026-12-23T10:00:00Z"`)}, "until"},
		{"end time not RFC 3339", dom.ID, models.MaintenanceUpdate{Until: json.RawMessage(`"tomorrow"`)}, "until"},
		{"end time not a string", dom.ID, models.MaintenanceUpdate{Until: json.RawMessage(`12`)}, "until"},
		{"bad CIDR", dom.ID, models.MaintenanceUpdate{Allow: &bad}, "allow"},
		{"too many entries", dom.ID, models.MaintenanceUpdate{Allow: &tooMany}, "allow"},
		{"empty page", dom.ID, models.MaintenanceUpdate{HTML: json.RawMessage(`"  "`)}, "html"},
		{"oversized page", dom.ID, models.MaintenanceUpdate{HTML: json.RawMessage(`"` + strings.Repeat("a", proxymodel.MaxErrorPageBytes+1) + `"`)}, "html"},
		{"page not a string", dom.ID, models.MaintenanceUpdate{HTML: json.RawMessage(`{}`)}, "html"},
		{"cert-only domain", certOnly.ID, models.MaintenanceUpdate{Enabled: boolPtr(true)}, "enabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := d.UpdateDomainMaintenance(tc.id, tc.u, now)
			var fe *models.MaintenanceFieldError
			if !errors.As(err, &fe) || fe.Field != tc.field {
				t.Fatalf("err = %v, want a field error on %s", err, tc.field)
			}
			got, _ := d.GetDomain(tc.id)
			if got.Maintenance.Enabled || got.Maintenance.Allow != nil {
				t.Fatalf("refused update stored something: %+v", got.Maintenance)
			}
		})
	}
	if _, err := d.UpdateDomainMaintenance(9999, models.MaintenanceUpdate{Enabled: boolPtr(true)}, now); !errors.Is(err, ErrDomainNotFound) {
		t.Fatalf("missing domain: %v", err)
	}
}

// TestExpireDomainMaintenance: the reconciler's switch-off ends exactly the
// maintenance whose end time is at or before now.
func TestExpireDomainMaintenance(t *testing.T) {
	d, dom, _ := maintenanceFixture(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	until := now.Add(time.Hour)
	if err := d.SetDomainMaintenance(dom.ID, models.DomainMaintenance{Enabled: true, Until: &until, Allow: []string{"10.0.0.1"}}, models.MaintenancePageKeep, ""); err != nil {
		t.Fatal(err)
	}
	ended, err := d.ExpireDomainMaintenance(until.Add(-time.Second))
	if err != nil || len(ended) != 0 {
		t.Fatalf("before the end: %v, %v", ended, err)
	}
	ended, err = d.ExpireDomainMaintenance(until)
	if err != nil || len(ended) != 1 || ended[0].DomainID != dom.ID || ended[0].Subdomain != "app" {
		t.Fatalf("at the end: %+v, %v", ended, err)
	}
	got, _ := d.GetDomain(dom.ID)
	if got.Maintenance.Enabled || got.Maintenance.Until != nil || len(got.Maintenance.Allow) != 1 {
		t.Fatalf("after the end = %+v", got.Maintenance)
	}

	// Without an end time maintenance stays on.
	if err := d.SetDomainMaintenance(dom.ID, models.DomainMaintenance{Enabled: true}, models.MaintenancePageKeep, ""); err != nil {
		t.Fatal(err)
	}
	if ended, err := d.ExpireDomainMaintenance(now.Add(1000 * time.Hour)); err != nil || len(ended) != 0 {
		t.Fatalf("no end time: %v, %v", ended, err)
	}
}

// TestPushSnapshotCarriesMaintenancePages: only a domain switched to
// maintenance brings its own page into the snapshot, and the snapshot
// resolves the standard page by digest.
func TestPushSnapshotCarriesMaintenancePages(t *testing.T) {
	d, dom, _ := maintenanceFixture(t)
	now := time.Now()
	if _, err := d.UpdateDomainMaintenance(dom.ID, models.MaintenanceUpdate{HTML: json.RawMessage(`"<p>own</p>"`)}, now); err != nil {
		t.Fatal(err)
	}
	snap, err := d.LoadAgentPushSnapshot("a1")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.DomainMaintenancePages) != 0 {
		t.Fatalf("page of a domain not in maintenance loaded: %+v", snap.DomainMaintenancePages)
	}
	if _, err := d.UpdateDomainMaintenance(dom.ID, models.MaintenanceUpdate{Enabled: boolPtr(true)}, now); err != nil {
		t.Fatal(err)
	}
	snap, err = d.LoadAgentPushSnapshot("a1")
	if err != nil {
		t.Fatal(err)
	}
	own, ok := snap.DomainMaintenancePages[dom.ID]
	if !ok || own.HTML != "<p>own</p>" {
		t.Fatalf("own page = %+v", snap.DomainMaintenancePages)
	}
	if p, ok := snap.ErrorPageByDigest(own.Digest); !ok || p != own {
		t.Fatal("own maintenance page not found by digest")
	}
	std := errorpage.DefaultMaintenancePage()
	if p, ok := snap.ErrorPageByDigest(std.Digest); !ok || p != std {
		t.Fatal("standard maintenance page not found by digest")
	}
}

// TestDomainPagesFitCountsMaintenancePages: own maintenance pages share the
// per-agent budget with error pages.
func TestDomainPagesFitCountsMaintenancePages(t *testing.T) {
	d, dom, _ := maintenanceFixture(t)
	other := &models.Domain{Subdomain: "other", ZoneID: "z", ServerID: "s1", Port: 82, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
	if err := d.CreateDomain(other); err != nil {
		t.Fatal(err)
	}
	page := func(c byte) string { return strings.Repeat(string(c), proxymodel.MaxErrorPageBytes) }
	// 15 pages of 64 KiB fill 960 KiB of the 1 MiB.
	for i := 0; i < 15; i++ {
		dm := &models.Domain{Subdomain: "d" + strconv.Itoa(i), ZoneID: "z", ServerID: "s1", Port: 1000 + i, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
		if err := d.CreateDomain(dm); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetDomainErrorPage(dm.ID, page(byte('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	html := page('z')
	if err := d.DomainPagesFit(dom.ID, nil, &html); !errors.Is(err, ErrDomainPagesTooLarge) {
		t.Fatalf("maintenance page over the budget: %v", err)
	}
	small := "<p>small</p>"
	if err := d.DomainPagesFit(dom.ID, nil, &small); err != nil {
		t.Fatalf("small maintenance page: %v", err)
	}
}

// TestUpdateDomainMaintenanceMergesConcurrentChange: a partial update merges
// into the state stored when it writes, so it never switches a maintenance
// back on that was switched off (by hand or at its end time) after it read.
func TestUpdateDomainMaintenanceMergesConcurrentChange(t *testing.T) {
	d, dom, _ := maintenanceFixture(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() { beforeMaintenanceWrite = nil })
	interleave := func(fn func()) {
		done := false
		beforeMaintenanceWrite = func() {
			if !done {
				done = true
				fn()
			}
		}
	}
	allow := []string{"192.0.2.1"}

	// Switched off by hand between the read and the write.
	if err := d.SetDomainMaintenance(dom.ID, models.DomainMaintenance{Enabled: true}, models.MaintenancePageKeep, ""); err != nil {
		t.Fatal(err)
	}
	interleave(func() {
		if _, err := d.UpdateDomainMaintenance(dom.ID, models.MaintenanceUpdate{Enabled: boolPtr(false)}, now); err != nil {
			t.Fatal(err)
		}
	})
	change, err := d.UpdateDomainMaintenance(dom.ID, models.MaintenanceUpdate{Allow: &allow}, now)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := d.GetDomain(dom.ID)
	if got.Maintenance.Enabled || strings.Join(got.Maintenance.Allow, ",") != "192.0.2.1" || change.Before.Enabled || change.After.Enabled {
		t.Fatalf("allow-only update after a switch-off: stored %+v, change %+v", got.Maintenance, change)
	}

	// Ended at its end time between the read and the write.
	past := now.Add(-time.Second)
	if err := d.SetDomainMaintenance(dom.ID, models.DomainMaintenance{Enabled: true, Until: &past}, models.MaintenancePageKeep, ""); err != nil {
		t.Fatal(err)
	}
	interleave(func() {
		if ended, err := d.ExpireDomainMaintenance(now); err != nil || len(ended) != 1 {
			t.Fatalf("expire: %v, %v", ended, err)
		}
	})
	allow = []string{"192.0.2.2"}
	if _, err := d.UpdateDomainMaintenance(dom.ID, models.MaintenanceUpdate{Allow: &allow}, now); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetDomain(dom.ID)
	if got.Maintenance.Enabled || got.Maintenance.Until != nil {
		t.Fatalf("allow-only update after the end time wrote maintenance back: %+v", got.Maintenance)
	}
	if ended, err := d.ExpireDomainMaintenance(now); err != nil || len(ended) != 0 {
		t.Fatalf("maintenance ended twice: %v, %v", ended, err)
	}
}

// TestDomainPagesFitCountsOnlyActiveMaintenancePages: a stored maintenance
// page of a domain that is not in maintenance is never pushed, so it does not
// take room from error pages; once the domain is in maintenance it does.
func TestDomainPagesFitCountsOnlyActiveMaintenancePages(t *testing.T) {
	d, dom, _ := maintenanceFixture(t)
	page := func(c byte) string { return strings.Repeat(string(c), proxymodel.MaxErrorPageBytes) }
	for i := 0; i < 15; i++ {
		dm := &models.Domain{Subdomain: "d" + strconv.Itoa(i), ZoneID: "z", ServerID: "s1", Port: 1000 + i, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
		if err := d.CreateDomain(dm); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetDomainErrorPage(dm.ID, page(byte('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.SetDomainMaintenance(dom.ID, models.DomainMaintenance{}, models.MaintenancePageSet, page('z')); err != nil {
		t.Fatal(err)
	}
	errHTML := strings.Repeat("y", 32<<10)
	if err := d.DomainPagesFit(dom.ID, &errHTML, nil); err != nil {
		t.Fatalf("unused maintenance page counted: %v", err)
	}
	if err := d.SetDomainMaintenance(dom.ID, models.DomainMaintenance{Enabled: true}, models.MaintenancePageKeep, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.DomainPagesFit(dom.ID, &errHTML, nil); !errors.Is(err, ErrDomainPagesTooLarge) {
		t.Fatalf("maintenance page of a domain in maintenance not counted: %v", err)
	}
}

// TestDomainPagesFitCountsWhatIsSent: pages of mostly tags are refused before
// a push outgrows what the agent reads. An agent with a root helper gets its
// pages twice in one push, so it holds fewer of them than one without.
func TestDomainPagesFitCountsWhatIsSent(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mode          string
		kind          string
		helper        bool
		tenth, atMany bool // whether the 10th and the 15th page fit
	}{
		{"nginx with root helper", "existing", "nginx", true, false, false},
		{"nginx without helper", "existing", "nginx", false, true, true},
		{"back on built-in Caddy", "built-in", "nginx", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, dom, _ := maintenanceFixture(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(d.UpdateAgentHealth("a1", "", "", "", false, tc.mode))
			must(d.UpdateAgentDetection("a1", &models.ProxyDetection{Installed: true, Kind: tc.kind}))
			if tc.helper {
				must(d.EnrollRecoveryHelper("a1", helperHello(), strings.Repeat("a", 64), time.Now().UTC()))
			}
			page := func(i int) string {
				return fmt.Sprintf("<p>%02d</p>", i) + strings.Repeat("<tr><td>x</td></tr>", (proxymodel.MaxErrorPageBytes-9)/19)
			}
			fits := func(i int) bool {
				html := page(i)
				err := d.DomainPagesFit(dom.ID, &html, nil)
				if err != nil && !errors.Is(err, ErrDomainPagesTooLarge) {
					t.Fatal(err)
				}
				return err == nil
			}
			for i := 1; i < 15; i++ {
				if i == 10 && fits(i) != tc.tenth {
					t.Fatalf("10th page fits = %t, want %t", !tc.tenth, tc.tenth)
				}
				dm := &models.Domain{Subdomain: "d" + strconv.Itoa(i), ZoneID: "z", ServerID: "s1", Port: 1000 + i, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
				must(d.CreateDomain(dm))
				_, err := d.SetDomainErrorPage(dm.ID, page(i))
				must(err)
			}
			if fits(15) != tc.atMany {
				t.Fatalf("15th page fits = %t, want %t", !tc.atMany, tc.atMany)
			}
		})
	}
}

// TestUpdateDomainLeavesDeletingDomain: an edit built from a row read before
// the delete must not take the domain out of its teardown.
func TestUpdateDomainLeavesDeletingDomain(t *testing.T) {
	d, dom, _ := maintenanceFixture(t)
	if err := d.UpdateDomainStatus(dom.ID, models.DomainStatusDeleting, ""); err != nil {
		t.Fatal(err)
	}
	stale := *dom
	stale.Status, stale.Port = models.DomainStatusPending, 9999
	if err := d.UpdateDomain(&stale); !errors.Is(err, ErrDomainDeleting) {
		t.Fatalf("update of a deleting domain: %v, want ErrDomainDeleting", err)
	}
	got, err := d.GetDomain(dom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != models.DomainStatusDeleting || got.Port != dom.Port {
		t.Fatalf("domain = %s port %d, want it unchanged", got.Status, got.Port)
	}
	stale.ID = 4711
	if err := d.UpdateDomain(&stale); err == nil || errors.Is(err, ErrDomainDeleting) {
		t.Fatalf("update of a missing domain: %v", err)
	}
}
