package db

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
)

func openFileDB(t *testing.T, path string) *DB {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// mainFileCount counts rows matching query in a copy of the main database file
// alone, without its WAL: it sees only what a checkpoint already wrote there.
func mainFileCount(t *testing.T, dbPath, query string, args ...any) int {
	t.Helper()
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(t.TempDir(), "main-only.db")
	if err := os.WriteFile(copyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	conn, err := sql.Open("sqlite", copyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var n int
	if err := conn.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOpenSetsSynchronousNormal(t *testing.T) {
	d := openFileDB(t, filepath.Join(t.TempDir(), "nurproxy.db"))
	ctx := context.Background()
	pools := []struct {
		name  string
		pool  *sql.DB
		conns int
	}{
		{"writer", d.sql, 1},
		{"reader", d.read, readPoolSize()},
	}
	for _, p := range pools {
		t.Run(p.name, func(t *testing.T) {
			// Hold every connection at once so each one is checked, not just
			// whichever the pool hands out first.
			for i := 0; i < p.conns; i++ {
				conn, err := p.pool.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				var mode int
				if err := conn.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&mode); err != nil {
					t.Fatal(err)
				}
				if mode != 1 {
					t.Fatalf("connection %d: synchronous = %d, want 1 (NORMAL)", i, mode)
				}
			}
		})
	}
}

func TestFlush(t *testing.T) {
	tests := []struct {
		name string
		path func(t *testing.T) string
	}{
		{"file database", func(t *testing.T) string { return filepath.Join(t.TempDir(), "nurproxy.db") }},
		{"in-memory database", func(*testing.T) string { return ":memory:" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.path(t)
			d := openFileDB(t, path)
			if _, err := d.sql.Exec("INSERT INTO settings (key, value, updated_at) VALUES ('flush_probe', 'v', '')"); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ { // the second call has nothing left to copy
				if err := d.Flush(); err != nil {
					t.Fatalf("Flush #%d: %v", i+1, err)
				}
			}
			if isInMemory(path) {
				return
			}
			if n := mainFileCount(t, path, "SELECT count(*) FROM settings WHERE key = 'flush_probe'"); n != 1 {
				t.Fatalf("flushed row in main file = %d, want 1", n)
			}
		})
	}
}

func TestCriticalWritesReachDatabaseFile(t *testing.T) {
	tests := []struct {
		name  string
		write func(d *DB) error
		query string
		want  int // rows in the main file right after the write
	}{
		{
			name: "api key",
			write: func(d *DB) error {
				_, err := d.CreateAPIKey("durable", "hash-durable", "hint")
				return err
			},
			query: "SELECT count(*) FROM api_keys WHERE name = 'durable'",
			want:  1,
		},
		{
			name:  "setting",
			write: func(d *DB) error { return d.SetSetting("durable_setting", "v") },
			query: "SELECT count(*) FROM settings WHERE key = 'durable_setting'",
			want:  1,
		},
		{
			name: "admin password",
			write: func(d *DB) error {
				_, err := d.InitializeAdminPassword("hash")
				return err
			},
			query: "SELECT count(*) FROM settings WHERE key = 'admin_password_hash' AND value = 'hash'",
			want:  1,
		},
		{
			name: "routine write stays in the WAL until the next flush",
			write: func(d *DB) error {
				_, err := d.sql.Exec("INSERT INTO settings (key, value, updated_at) VALUES ('routine', 'v', '')")
				return err
			},
			query: "SELECT count(*) FROM settings WHERE key = 'routine'",
			want:  0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nurproxy.db")
			d := openFileDB(t, path)
			if err := tt.write(d); err != nil {
				t.Fatal(err)
			}
			if got := mainFileCount(t, path, tt.query); got != tt.want {
				t.Fatalf("rows in main file = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestFlushLoopCheckpointsRoutineWrites(t *testing.T) {
	prev := flushInterval
	flushInterval = 20 * time.Millisecond
	t.Cleanup(func() { flushInterval = prev })

	path := filepath.Join(t.TempDir(), "nurproxy.db")
	d := openFileDB(t, path)
	if _, err := d.sql.Exec("INSERT INTO settings (key, value, updated_at) VALUES ('routine', 'v', '')"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for mainFileCount(t, path, "SELECT count(*) FROM settings WHERE key = 'routine'") != 1 {
		if time.Now().After(deadline) {
			t.Fatal("flush loop did not checkpoint the routine write")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestCloseCheckpointsAndIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nurproxy.db")
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.sql.Exec("INSERT INTO settings (key, value, updated_at) VALUES ('on_close', 'v', '')"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := d.Close(); err != nil {
			t.Fatalf("Close #%d: %v", i+1, err)
		}
	}
	if info, err := os.Stat(path + "-wal"); err == nil && info.Size() > 0 {
		t.Fatalf("WAL holds %d bytes after Close", info.Size())
	}
	if n := mainFileCount(t, path, "SELECT count(*) FROM settings WHERE key = 'on_close'"); n != 1 {
		t.Fatalf("row in main file after Close = %d, want 1", n)
	}
}

const killChildEnv = "NP_DB_KILL_CHILD_PATH"

// TestProcessKillLosesNoCommit shows that synchronous=NORMAL only matters for
// power loss: a SIGKILLed orchestrator keeps every commit, because the WAL
// pages are already in the kernel's page cache.
func TestProcessKillLosesNoCommit(t *testing.T) {
	const rows = 1000
	if path := os.Getenv(killChildEnv); path != "" {
		key := make([]byte, 32)
		d, err := Open(path, key)
		if err != nil {
			fmt.Println("open:", err)
			os.Exit(1)
		}
		for i := 0; i < rows; i++ {
			if _, err := d.sql.Exec("INSERT INTO settings (key, value, updated_at) VALUES (?, 'v', '')", fmt.Sprintf("kill_%d", i)); err != nil {
				fmt.Println("insert:", err)
				os.Exit(1)
			}
		}
		fmt.Println("ready")
		select {}
	}

	path := filepath.Join(t.TempDir(), "nurproxy.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessKillLosesNoCommit$")
	cmd.Env = append(os.Environ(), killChildEnv+"="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(out)
	ready := false
	var lines []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "ready" {
			ready = true
			break
		}
		lines = append(lines, line)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if !ready {
		t.Fatalf("child did not finish its writes: %v", lines)
	}

	key := make([]byte, 32)
	d, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var n int
	if err := d.read.QueryRow("SELECT count(*) FROM settings WHERE key LIKE 'kill_%'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != rows {
		t.Fatalf("rows after SIGKILL = %d, want %d", n, rows)
	}
}
