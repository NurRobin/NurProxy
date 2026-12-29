package db

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestDiscoverySourceConfigEncryptedAtRest(t *testing.T) {
	d := testDB(t)
	src := &models.DiscoverySource{ID: "src-1", Type: "proxmox", Name: "PVE",
		Config: `{"url":"pve.lan","token_id":"a@pve!b","token_secret":"very-secret-uuid"}`}
	if err := d.CreateDiscoverySource(src); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := d.read.QueryRow(`SELECT config FROM discovery_sources WHERE id = 'src-1'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "very-secret-uuid") || strings.Contains(raw, "pve.lan") {
		t.Fatalf("config stored in clear text: %s", raw)
	}
	got, err := d.GetDiscoverySource("src-1")
	if err != nil || got.Config != src.Config {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
	if _, err := d.GetDiscoverySource("nope"); !errors.Is(err, ErrDiscoverySourceNotFound) {
		t.Fatalf("missing source err = %v", err)
	}
}

func TestImportedServerUniquePerMachine(t *testing.T) {
	d := testDB(t)
	if err := d.CreateAgent(&models.Agent{ID: "a1", Name: "A", FQDN: "a.example.com", DNSMode: models.DNSModeStatic}); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateDiscoverySource(&models.DiscoverySource{ID: "src-1", Type: "proxmox", Name: "PVE", Config: "{}"}); err != nil {
		t.Fatal(err)
	}
	mk := func(id, ext string) error {
		return d.CreateServer(&models.Server{ID: id, AgentID: "a1", Name: id, Address: "10.0.0.1", DiscoverySourceID: "src-1", ExternalID: ext})
	}
	if err := mk("s1", "pve/n1/qemu/1"); err != nil {
		t.Fatal(err)
	}
	if err := mk("s2", "pve/n1/qemu/1"); !errors.Is(err, ErrServerAlreadyImported) {
		t.Fatalf("duplicate import err = %v, want ErrServerAlreadyImported", err)
	}
	// Manually added servers have no external ID and never collide.
	for _, id := range []string{"m1", "m2"} {
		if err := d.CreateServer(&models.Server{ID: id, AgentID: "a1", Name: id, Address: "10.0.0.2"}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := d.RecordDiscoveryRun("src-1", now, `{"candidates":[]}`, []DiscoveryServerUpdate{{ServerID: "s1", ExternalID: "pve/n1/qemu/1", MissingSince: &now}}); err != nil {
		t.Fatal(err)
	}
	s, err := d.GetServer("s1")
	if err != nil || s.DiscoveryMissingSince == nil || !s.DiscoveryMissingSince.Equal(now) {
		t.Fatalf("missing flag = %+v, %v", s, err)
	}
	src, _ := d.GetDiscoverySource("src-1")
	if src.LastRunAt == nil || src.LastError != "" {
		t.Fatalf("source after run = %+v", src)
	}
	if err := d.RecordDiscoveryFailure("src-1", now, "boom"); err != nil {
		t.Fatal(err)
	}
	if res, _ := d.GetDiscoveryResult("src-1"); res != `{"candidates":[]}` {
		t.Fatalf("a failed run must keep the last result, got %q", res)
	}

	if err := d.DeleteDiscoverySource("src-1"); err != nil {
		t.Fatal(err)
	}
	s, err = d.GetServer("s1")
	if err != nil || s.ExternalID != "" || s.DiscoverySourceID != "" || s.DiscoveryMissingSince != nil {
		t.Fatalf("server after source delete = %+v, %v; want kept and unlinked", s, err)
	}
}

// A database at schema 45 still has the unused notifiers table and no
// last_result_at; migrating drops the one and back-fills the other only for
// sources whose last run succeeded.
func TestMigration46And47(t *testing.T) {
	d := testDB(t)
	for _, stmt := range []string{
		`DELETE FROM schema_version WHERE version > 45`,
		`CREATE TABLE notifiers (id TEXT PRIMARY KEY, type TEXT NOT NULL)`,
		`ALTER TABLE discovery_sources DROP COLUMN last_result_at`,
		`ALTER TABLE agents DROP COLUMN anchor_families`,        // migration 49
		`ALTER TABLE agents DROP COLUMN cert_dir`,               // migration 53
		`ALTER TABLE agents DROP COLUMN instance`,               // migration 53
		`ALTER TABLE domains DROP COLUMN maintenance_enabled`,   // migration 54
		`ALTER TABLE domains DROP COLUMN maintenance_until`,     // migration 54
		`ALTER TABLE domains DROP COLUMN maintenance_allow`,     // migration 54
		`DROP TABLE domain_maintenance_pages`,                   // migration 54
		`ALTER TABLE agents DROP COLUMN dns_record_content`,     // migration 56
		`ALTER TABLE agents DROP COLUMN dns_record_content6`,    // migration 56
		`ALTER TABLE domains DROP COLUMN dns_record_content`,    // migration 56
		`ALTER TABLE agent_anchor_cleanups DROP COLUMN content`, // migration 56
		`INSERT INTO discovery_sources (id, type, name, config, last_run_at, last_error, last_result) VALUES
			('ok', 'proxmox', 'ok', '', '2026-11-01T10:00:00Z', '', '{"candidates":[]}'),
			('failed', 'proxmox', 'failed', '', '2026-11-02T10:00:00Z', 'connection refused', '{"candidates":[]}'),
			('never', 'proxmox', 'never', '', '', '', '')`,
	} {
		if _, err := d.sql.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	if err := d.migrate(); err != nil {
		t.Fatalf("migrating from 45: %v", err)
	}
	if got := schemaVersion(t, d); got != len(migrations) {
		t.Fatalf("schema_version = %d, want %d", got, len(migrations))
	}
	var n int
	if err := d.sql.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'notifiers'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("notifiers still in sqlite_master (%d, %v)", n, err)
	}
	tests := []struct{ id, want string }{
		{"ok", "2026-11-01T10:00:00Z"},
		{"failed", ""},
		{"never", ""},
	}
	for _, tt := range tests {
		var got string
		if err := d.sql.QueryRow(`SELECT last_result_at FROM discovery_sources WHERE id = ?`, tt.id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("source %s: last_result_at = %q, want %q", tt.id, got, tt.want)
		}
	}
}

func TestDiscoveryFailureKeepsLastResultAt(t *testing.T) {
	d := testDB(t)
	if err := d.CreateDiscoverySource(&models.DiscoverySource{ID: "src-1", Type: "proxmox", Name: "PVE", Config: "{}"}); err != nil {
		t.Fatal(err)
	}
	ok := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	if err := d.RecordDiscoveryRun("src-1", ok, `{"candidates":[]}`, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordDiscoveryFailure("src-1", ok.Add(time.Hour), "connection refused"); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetDiscoverySource("src-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.LastResultAt == nil || !got.LastResultAt.Equal(ok) {
		t.Errorf("LastResultAt = %v, want %v", got.LastResultAt, ok)
	}
	if got.LastRunAt == nil || !got.LastRunAt.Equal(ok.Add(time.Hour)) {
		t.Errorf("LastRunAt = %v, want the failed run", got.LastRunAt)
	}
}
