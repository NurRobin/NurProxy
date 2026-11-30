package db

import (
	"fmt"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// insertAuditAt writes an audit row with an explicit timestamp.
func insertAuditAt(t *testing.T, d *DB, at time.Time, typ, id, action, source, details string) {
	t.Helper()
	if _, err := d.sql.Exec(`INSERT INTO audit_log (entity_type, entity_id, action, actor, source, details, created_at)
		VALUES (?, ?, ?, 'admin', ?, ?, ?)`, typ, id, action, source, details, at.UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
}

func TestQueryAuditLog_SeverityAndFilters(t *testing.T) {
	d := testDB(t)
	dom := seedBackupTopology(t, d) // app.example.com on srv-p / agent "p"
	domID := fmt.Sprint(dom.ID)
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	insertAuditAt(t, d, base, "domain", domID, "create", "ui", "app")
	insertAuditAt(t, d, base.Add(1*time.Second), "config_artifact", "dom-"+domID, "apply", "agent", "initial apply (app.example.com)")
	insertAuditAt(t, d, base.Add(2*time.Second), "certificate", "app.example.com", "renew_failed", "system", "acme: rate limited")
	insertAuditAt(t, d, base.Add(3*time.Second), "agent", "agent-a", "status_change", "system", "marked offline: no heartbeat for > 1m30s")
	insertAuditAt(t, d, base.Add(4*time.Second), "config_artifact", "dom-"+domID, "drifted", "agent", "")
	insertAuditAt(t, d, base.Add(5*time.Second), "agent", "agent-a", "status_change", "system", "agent came back online")
	insertAuditAt(t, d, base.Add(6*time.Second), "domain", "999", "dns_error_cleared", "system", "")
	insertAuditAt(t, d, base.Add(7*time.Second), "server", "srv-b", "update", "ui", "srv-b")
	insertAuditAt(t, d, base.Add(8*time.Second), "domain", "500", "dns_created", "dryrun", "created CNAME gone.example.com -> p.edge.example.com")
	insertAuditAt(t, d, base.Add(9*time.Second), "config_artifact", "dom-500", "remove", "system", "domain deleted")
	insertAuditAt(t, d, base.Add(10*time.Second), "domain", "500", "delete", "ui", "")

	ids := func(es []models.AuditLogEntry) []string {
		out := make([]string, len(es))
		for i, e := range es {
			out[i] = e.EntityType + "/" + e.Action
		}
		return out
	}

	all, total, err := d.QueryAuditLog(AuditFilter{Limit: 100})
	if err != nil || total != 11 {
		t.Fatalf("all: total=%d err=%v", total, err)
	}
	wantSev := map[string]string{
		"domain/create": "info", "config_artifact/apply": "info", "certificate/renew_failed": "error",
		"config_artifact/drifted": "warn", "domain/dns_error_cleared": "info", "server/update": "info",
	}
	for _, e := range all {
		if want, ok := wantSev[e.EntityType+"/"+e.Action]; ok && e.Severity != want {
			t.Errorf("%s/%s severity = %q, want %q", e.EntityType, e.Action, e.Severity, want)
		}
		if e.Action == "status_change" {
			want := "info"
			if e.Details != "agent came back online" {
				want = "warn"
			}
			if e.Severity != want {
				t.Errorf("status_change %q severity = %q, want %q", e.Details, e.Severity, want)
			}
		}
	}

	tests := []struct {
		name string
		f    AuditFilter
		want int
	}{
		{"result error = error + warn", AuditFilter{Result: "error"}, 3},
		{"result ok", AuditFilter{Result: "ok"}, 8},
		{"severity error only", AuditFilter{Severities: []string{"error"}}, 1},
		{"entity type list", AuditFilter{EntityTypes: []string{"agent", "server"}}, 3},
		{"domain history includes artifact and certificate", AuditFilter{EntityTypes: []string{"domain"}, EntityID: domID}, 4},
		{"plain entity id", AuditFilter{EntityID: "agent-a"}, 2},
		{"q matches resolved agent name", AuditFilter{Q: "a.edge.example"}, 2},
		{"q matches resolved domain fqdn", AuditFilter{Q: "APP.EXAMPLE.COM"}, 3},
		{"q underscore is literal", AuditFilter{Q: "error_c"}, 1},
		{"q finds a deleted domain by its recorded name", AuditFilter{Q: "gone.example"}, 3},
		{"since", AuditFilter{Since: base.Add(6 * time.Second)}, 5},
		{"until", AuditFilter{Until: base.Add(1 * time.Second)}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.f.Limit = 100
			got, total, err := d.QueryAuditLog(tc.f)
			if err != nil {
				t.Fatal(err)
			}
			if total != tc.want || len(got) != tc.want {
				t.Errorf("total=%d len=%d want %d: %v", total, len(got), tc.want, ids(got))
			}
		})
	}
}

func TestResolveAuditEntities(t *testing.T) {
	d := testDB(t)
	dom := seedBackupTopology(t, d)
	domID := fmt.Sprint(dom.ID)
	base := time.Now().UTC()

	// A deleted domain whose name only survives in its own history.
	insertAuditAt(t, d, base, "domain", "77", "create", "ui", "old")
	insertAuditAt(t, d, base, "domain", "77", "dns_created", "dryrun", "created CNAME old.example.com -> p.edge.example.com (DNS only)")
	insertAuditAt(t, d, base, "domain", "78", "create", "ui", "bare")
	// A certificate-only domain: no DNS record or config, only its certificate
	// carries the host name.
	insertAuditAt(t, d, base, "domain", "79", "create", "ui", "certonly")
	insertAuditAt(t, d, base, "certificate", "certonly.example.com", "cert_issued", "dryrun", "issued 1 name(s)")
	insertAuditAt(t, d, base, "server", "srv-gone", "create", "ui", "grafana")

	entries := []models.AuditLogEntry{
		{EntityType: "domain", EntityID: domID},
		{EntityType: "config_artifact", EntityID: "dom-" + domID},
		{EntityType: "agent", EntityID: "agent-a"},
		{EntityType: "server", EntityID: "srv-b"},
		{EntityType: "zone", EntityID: "zone-1"},
		{EntityType: "provider", EntityID: "prov-1"},
		{EntityType: "certificate", EntityID: "app.example.com"},
		{EntityType: "domain", EntityID: "77"},
		{EntityType: "domain", EntityID: "78"},
		{EntityType: "domain", EntityID: "79"},
		{EntityType: "server", EntityID: "srv-gone"},
		{EntityType: "system", EntityID: "admin"},
	}
	d.ResolveAuditEntities(entries)
	want := []struct {
		name string
		gone bool
	}{
		{"app.example.com", false},
		{"app.example.com", true}, // no artifact row in this test
		{"a", false},
		{"srv-b", false},
		{"example.com", false},
		{"P", false},
		{"app.example.com", false},
		{"old.example.com", true},
		{"bare", true},
		{"certonly.example.com", true},
		{"grafana", true},
		{"", false},
	}
	for i, w := range want {
		if entries[i].EntityName != w.name || entries[i].EntityGone != w.gone {
			t.Errorf("%s/%s: name=%q gone=%v, want %q %v", entries[i].EntityType, entries[i].EntityID,
				entries[i].EntityName, entries[i].EntityGone, w.name, w.gone)
		}
	}
}
