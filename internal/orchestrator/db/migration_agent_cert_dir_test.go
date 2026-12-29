package db

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// The migration adding agents.cert_dir and agents.instance is found by its
// text, not a fixed number, so renumbering it on a rebase keeps this test.
// An agent stored before it gets empty values for both and round-trips through
// ApplyHeartbeat afterwards.
func TestMigrationAgentCertDirAndInstance(t *testing.T) {
	at := -1
	for i, m := range migrations {
		if strings.Contains(m, "ADD COLUMN cert_dir") {
			at = i
		}
	}
	if at < 0 {
		t.Fatal("no migration adds agents.cert_dir")
	}
	if !strings.Contains(migrations[at], "ADD COLUMN instance") {
		t.Fatal("agents.instance must come with the same migration")
	}

	dbPath := filepath.Join(t.TempDir(), "certdir-upgrade.db")
	raw, err := sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)", dbPath))
	if err != nil {
		t.Fatal(err)
	}
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`CREATE TABLE schema_version (version INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < at; i++ {
		tx, err := raw.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if step, ok := goMigrations[migrations[i]]; ok {
			err = step(ctx, tx)
		} else {
			_, err = tx.Exec(migrations[i])
		}
		if err != nil {
			t.Fatalf("applying migration %d: %v", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO schema_version (version) VALUES (?)`, at); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO agents (id, name, fqdn) VALUES ('agent1', 'edge1', 'edge1.example.com')`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Open(dbPath, key)
	if err != nil {
		t.Fatalf("Open after upgrade: %v", err)
	}
	defer d.Close()
	if got := schemaVersion(t, d); got != len(migrations) {
		t.Fatalf("schema_version = %d, want %d", got, len(migrations))
	}
	agent, err := d.GetAgent("agent1")
	if err != nil {
		t.Fatal(err)
	}
	if agent.CertDir != "" || agent.Instance != "" {
		t.Fatalf("existing agent got cert_dir=%q instance=%q, want both empty", agent.CertDir, agent.Instance)
	}

	agent.Status = models.AgentStatusAdopted
	if _, err := d.ApplyHeartbeat(agent, HeartbeatUpdate{CertDir: "/srv/certs", Instance: "edge2"}); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetAgent("agent1")
	if err != nil {
		t.Fatal(err)
	}
	if got.CertDir != "/srv/certs" || got.Instance != "edge2" {
		t.Fatalf("after heartbeat cert_dir=%q instance=%q", got.CertDir, got.Instance)
	}
	list, err := d.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].CertDir != "/srv/certs" || list[0].Instance != "edge2" {
		t.Fatalf("ListAgents = %+v", list)
	}
}
