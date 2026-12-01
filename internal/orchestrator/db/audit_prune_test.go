package db

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// auditRow is one audit_log row a test writes directly, with its own created_at.
type auditRow struct {
	typ, id, action, details, createdAt string
}

func insertAuditRows(t *testing.T, d *DB, rows []auditRow) []int64 {
	t.Helper()
	ids := make([]int64, len(rows))
	for i, r := range rows {
		res, err := d.sql.Exec(`INSERT INTO audit_log (entity_type, entity_id, action, details, created_at) VALUES (?, ?, ?, ?, ?)`,
			r.typ, r.id, r.action, r.details, r.createdAt)
		if err != nil {
			t.Fatal(err)
		}
		ids[i], _ = res.LastInsertId()
	}
	return ids
}

func remainingAudit(t *testing.T, d *DB) map[string]bool {
	t.Helper()
	rows, err := d.read.Query(`SELECT entity_type || '/' || entity_id || '/' || action || '/' || details FROM audit_log`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		out[k] = true
	}
	return out
}

func TestPruneAuditLog(t *testing.T) {
	cutoff := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	old := "2026-08-01T10:00:00Z"
	oldSQLite := "2026-08-31 23:59:59" // datetime('now') format of early rows
	newer := "2026-09-01T00:00:01Z"
	newerSQLite := "2026-09-02 08:00:00"

	tests := []struct {
		name string
		rows []auditRow
		keep []string // entity_type/entity_id/action/details
		gone []string
	}{
		{
			name: "age decides, both date formats",
			rows: []auditRow{
				{"domain", "1", "status_change", "a", old},
				{"domain", "1", "status_change", "b", oldSQLite},
				{"domain", "1", "status_change", "c", newer},
				{"domain", "1", "status_change", "d", newerSQLite},
			},
			keep: []string{"domain/1/status_change/c", "domain/1/status_change/d"},
			gone: []string{"domain/1/status_change/a", "domain/1/status_change/b"},
		},
		{
			name: "newest backend event per server and backend stays",
			rows: []auditRow{
				{"server", "s1", "backend_down", "10.0.0.1:80 refused", old},
				{"server", "s1", "backend_recovered", "10.0.0.1:80 ok", old},
				{"server", "s1", "backend_down", "10.0.0.1:80 timeout", old},
				{"server", "s1", "backend_down", "10.0.0.1:81 refused", old},
			},
			keep: []string{"server/s1/backend_recovered/10.0.0.1:80 ok", "server/s1/backend_down/10.0.0.1:80 timeout", "server/s1/backend_down/10.0.0.1:81 refused"},
			gone: []string{"server/s1/backend_down/10.0.0.1:80 refused"},
		},
		{
			name: "newest name-carrying entry per object stays",
			rows: []auditRow{
				{"domain", "7", "create", "app", old},
				{"domain", "7", "dns_created", "created CNAME app.example.com -> e", old},
				{"domain", "7", "update", "app-old", old},
				{"domain", "7", "update", "app", old},
				{"agent", "a1", "adopt", "edge1", old},
				{"certificate", "app.example.com", "cert_issued", "x", old},
				{"certificate", "app.example.com", "renewed", "y", old},
			},
			keep: []string{"domain/7/create/app", "domain/7/dns_created/created CNAME app.example.com -> e", "domain/7/update/app",
				"agent/a1/adopt/edge1", "certificate/app.example.com/renewed/y"},
			gone: []string{"domain/7/update/app-old", "certificate/app.example.com/cert_issued/x"},
		},
		{
			name: "a newer name entry lets the old one go",
			rows: []auditRow{
				{"zone", "z", "create", "example.com", old},
				{"zone", "z", "create", "example.org", newer},
			},
			keep: []string{"zone/z/create/example.org"},
			gone: []string{"zone/z/create/example.com"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			insertAuditRows(t, d, tc.rows)
			n, err := d.PruneAuditLog(context.Background(), cutoff)
			if err != nil {
				t.Fatal(err)
			}
			if n != len(tc.gone) {
				t.Errorf("deleted %d, want %d", n, len(tc.gone))
			}
			left := remainingAudit(t, d)
			for _, k := range tc.keep {
				if !left[k] {
					t.Errorf("%s was deleted", k)
				}
			}
			for _, k := range tc.gone {
				if left[k] {
					t.Errorf("%s was kept", k)
				}
			}
		})
	}
}

func TestPruneAuditLogBatches(t *testing.T) {
	d := testDB(t)
	total := 2*auditPruneBatch + 7
	tx, err := d.sql.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < total; i++ {
		if _, err := tx.Exec(`INSERT INTO audit_log (entity_type, entity_id, action, created_at) VALUES ('domain', ?, 'status_change', '2026-01-01T00:00:00Z')`, fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	n, err := d.PruneAuditLog(context.Background(), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || n != total {
		t.Fatalf("deleted %d, err %v; want %d", n, err, total)
	}
}

func TestRetainAuditOnceSetting(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		setting string
		left    int
	}{
		{"", 1},    // default 90 days: the 100-day-old row goes, the 30-day-old stays
		{"0", 2},   // unlimited
		{"365", 2}, // both younger than a year
		{"7", 0},
		{"junk", 1}, // unreadable falls back to the default
	}
	for _, tc := range tests {
		t.Run("setting="+tc.setting, func(t *testing.T) {
			d := testDB(t)
			if tc.setting != "" {
				if err := d.SetSetting(AuditRetentionSetting, tc.setting); err != nil {
					t.Fatal(err)
				}
			}
			insertAuditRows(t, d, []auditRow{
				{"domain", "1", "status_change", "old", now.AddDate(0, 0, -100).Format(time.RFC3339)},
				{"domain", "1", "status_change", "recent", now.AddDate(0, 0, -30).Format(time.RFC3339)},
			})
			d.retainAuditOnce(context.Background(), now)
			left := 0
			for k := range remainingAudit(t, d) {
				if strings.HasPrefix(k, "domain/") {
					left++
				}
			}
			if left != tc.left {
				t.Errorf("%d rows left, want %d", left, tc.left)
			}
		})
	}
}

func TestRetentionKeepsSecurityEventsAndRecordsRuns(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -400).Format(time.RFC3339)
	d := testDB(t)
	insertAuditRows(t, d, []auditRow{
		{"system", "setup", "setup", "first-run", old},
		{"system", "admin", "change_password", "", old},
		{"system", "admin", "reset_password", "", old},
		{"system", "admin", "generate_api_key", "name: ci", old},
		{"system", "admin", "revoke_api_key", "name: ci", old},
		{"system", "admin", "logout_all", "", old},
		{"setting", AuditRetentionSetting, "update", "7", old},
		{"setting", AuditRetentionSetting, "update", "30", old},
		{"setting", "session_expiry_hours", "update", "", old},
		{"system", "webhook", "webhook_test", "", old},
		{"domain", "1", "status_change", "old", old},
	})
	d.retainAuditOnce(context.Background(), now)
	got := remainingAudit(t, d)
	for _, k := range []string{
		"system/setup/setup/first-run", "system/admin/change_password/", "system/admin/reset_password/",
		"system/admin/generate_api_key/name: ci", "system/admin/revoke_api_key/name: ci", "system/admin/logout_all/",
		"setting/audit_retention_days/update/7", "setting/audit_retention_days/update/30",
		"system/audit_log/audit_pruned/deleted 3 audit entries older than 90 days",
	} {
		if !got[k] {
			t.Errorf("missing %q; left: %v", k, got)
		}
	}
	for _, k := range []string{"setting/session_expiry_hours/update/", "system/webhook/webhook_test/", "domain/1/status_change/old"} {
		if got[k] {
			t.Errorf("%q should have been pruned", k)
		}
	}

	// A run record outlives later runs, and a run that deletes nothing leaves no record.
	d.retainAuditOnce(context.Background(), now.AddDate(1, 0, 0))
	runs := 0
	for k := range remainingAudit(t, d) {
		if strings.HasPrefix(k, "system/audit_log/audit_pruned/") {
			runs++
		}
	}
	if runs != 1 {
		t.Errorf("%d run records, want 1", runs)
	}
}

func TestAuditQueriesUseIndexes(t *testing.T) {
	d := testDB(t)
	tests := []struct {
		query string
		index string
	}{
		{`SELECT id FROM audit_log ORDER BY created_at DESC, id DESC LIMIT 50`, "idx_audit_created"},
		{`SELECT details FROM audit_log WHERE entity_type = 'agent' AND entity_id = 'a' AND action IN ('adopt') ORDER BY id DESC LIMIT 1`, "idx_audit_entity"},
	}
	for _, tc := range tests {
		rows, err := d.read.Query("EXPLAIN QUERY PLAN " + tc.query)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		if !strings.Contains(strings.Join(plan, "\n"), tc.index) {
			t.Errorf("%s: plan %q does not use %s", tc.query, plan, tc.index)
		}
	}
}

func TestMigration48CleansRoutineAudit(t *testing.T) {
	d := testDB(t)
	if _, err := d.sql.Exec(`PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatal(err)
	}
	insertAuditRows(t, d, []auditRow{
		{"managed_apply", "op1", "grant_issued", "agent=a", "2026-11-01T00:00:00Z"},
		{"managed_apply", "op1", "succeeded", "agent=a", "2026-11-01T00:00:00Z"},
		{"managed_apply", "op2", "rolled_back", "agent=a", "2026-11-01T00:00:00Z"},
		{"config_artifact", "dom-1", "apply_failed", "e1 first", "2026-11-01T00:00:00Z"},
		{"config_artifact", "dom-1", "apply_failed", "e1 first", "2026-11-01T00:01:00Z"},
		{"config_artifact", "dom-1", "apply_failed", "e1 first", "2026-11-01T00:02:00Z"},
		{"config_artifact", "dom-1", "apply_failed", "e2", "2026-11-01T00:03:00Z"},
		{"config_artifact", "dom-2", "apply_failed", "e1 first", "2026-11-01T00:04:00Z"},
	})
	// Agent b: 40 executions, the oldest one carries the only receipt; the
	// newest is current. Agent c: 5 executions.
	for agent, n := range map[string]int{"b": 40, "c": 5} {
		for i := 0; i < n; i++ {
			receipt := ""
			if agent == "b" && i == 0 {
				receipt = "r"
			}
			current := 0
			if i == n-1 {
				current = 1
			}
			if _, err := d.sql.Exec(`INSERT INTO managed_apply_executions (agent_id, operation_id, helper_instance_id,
				desired_state_revision, signed_intent, intent_digest, intent_received_at, intent_expires_at, is_current,
				signed_receipt, receipt_received_at) VALUES (?, ?, 'h', 'r', '{}', 'd', ?, 0, ?, ?, ?)`,
				agent, fmt.Sprintf("op-%d", i), i, current, receipt, i); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := d.sql.Exec(`DELETE FROM schema_version WHERE version = 48`); err != nil {
		t.Fatal(err)
	}
	if err := d.migrate(); err != nil {
		t.Fatal(err)
	}

	left := remainingAudit(t, d)
	want := map[string]bool{
		"managed_apply/op2/rolled_back/agent=a":       true,
		"config_artifact/dom-1/apply_failed/e1 first": true, // first and last of three, same key
		"config_artifact/dom-1/apply_failed/e2":       true,
		"config_artifact/dom-2/apply_failed/e1 first": true,
	}
	if len(left) != len(want) {
		t.Errorf("left %v, want %v", left, want)
	}
	for k := range want {
		if !left[k] {
			t.Errorf("%s was deleted", k)
		}
	}
	var failed int
	if err := d.read.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE entity_id = 'dom-1' AND details = 'e1 first'`).Scan(&failed); err != nil || failed != 2 {
		t.Errorf("dom-1 e1 rows = %d (%v), want first and last", failed, err)
	}

	counts := map[string]int{}
	rows, err := d.read.Query(`SELECT agent_id, COUNT(*), SUM(is_current), SUM(signed_receipt != '') FROM managed_apply_executions GROUP BY agent_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var agent string
		var n, current, receipted int
		if err := rows.Scan(&agent, &n, &current, &receipted); err != nil {
			t.Fatal(err)
		}
		counts[agent] = n
		if current != 1 || (agent == "b" && receipted != 1) {
			t.Errorf("agent %s: current=%d receipted=%d after trim", agent, current, receipted)
		}
	}
	// b: the 32 newest plus the old receipted one.
	if counts["b"] != maxManagedApplyExecutionsPerAgent+1 || counts["c"] != 5 {
		t.Errorf("executions per agent = %v", counts)
	}
}

func TestVacuumIfSparse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sparse.db")
	key := make([]byte, 32)
	d, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	res, err := d.VacuumIfSparse()
	if err != nil || res.Ran {
		t.Fatalf("small database: ran=%v err=%v", res.Ran, err)
	}

	// ~24 MB of rows, then delete 90 % of them.
	pad := strings.Repeat("x", 4000)
	tx, err := d.sql.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6000; i++ {
		if _, err := tx.Exec(`INSERT INTO audit_log (entity_type, entity_id, action, details, created_at) VALUES ('domain', '1', 'x', ?, '2026-01-01T00:00:00Z')`, pad); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.sql.Exec(`DELETE FROM audit_log WHERE id % 10 != 0`); err != nil {
		t.Fatal(err)
	}
	// A database created before auto_vacuum was set has none.
	if _, err := d.sql.Exec(`PRAGMA auto_vacuum = NONE`); err != nil {
		t.Fatal(err)
	}

	res, err = d.VacuumIfSparse()
	if err != nil || !res.Ran {
		t.Fatalf("sparse database: ran=%v err=%v", res.Ran, err)
	}
	if res.AfterBytes*4 > res.BeforeBytes {
		t.Errorf("vacuum %d -> %d bytes, want at least 4x smaller", res.BeforeBytes, res.AfterBytes)
	}
	var mode int
	if err := d.sql.QueryRow(`PRAGMA auto_vacuum`).Scan(&mode); err != nil || mode != 2 {
		t.Errorf("auto_vacuum = %d (%v), want 2 (incremental)", mode, err)
	}
	var n int
	if err := d.read.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&n); err != nil || n != 600 {
		t.Errorf("rows after vacuum = %d (%v), want 600", n, err)
	}

	res, err = d.VacuumIfSparse()
	if err != nil || res.Ran {
		t.Errorf("second call: ran=%v err=%v, want no run", res.Ran, err)
	}
}

// A new database gets incremental auto_vacuum, whether the file is missing or
// already created empty (the orchestrator creates it before opening).
func TestNewDatabaseUsesIncrementalAutoVacuum(t *testing.T) {
	for _, precreate := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "new.db")
		if precreate {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		d, err := Open(path, make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		var mode int
		if err := d.sql.QueryRow(`PRAGMA auto_vacuum`).Scan(&mode); err != nil || mode != 2 {
			t.Errorf("precreated=%v: auto_vacuum = %d (%v), want 2 (incremental)", precreate, mode, err)
		}
		d.Close()
	}
}
