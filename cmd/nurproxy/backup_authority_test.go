package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/recoveryauth"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// captureStderr returns what fn writes to os.Stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = old }()
	fn()
	_ = w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// enrollHelper gives the data dir's database an agent with a root helper.
func enrollHelper(t *testing.T, dir string) {
	t.Helper()
	key, err := os.ReadFile(filepath.Join(dir, encryptionKeyName))
	if err != nil {
		t.Fatal(err)
	}
	database, err := db.Open(filepath.Join(dir, dbFileName), key)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.CreateAgent(&models.Agent{ID: "agent-1", FQDN: "edge1.example.com", Status: models.AgentStatusAdopted, TokenHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	hello := helperprotocol.HelperHello{
		RequestID: "request-1", HelperInstanceID: "helper-1", HelperBuildID: "v0.7.0", AttestationKeyID: "attestation-1",
		AttestationPublicKey: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	}
	if err := database.EnrollRecoveryHelper("agent-1", hello, strings.Repeat("a", 64), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func writeAuthority(t *testing.T, dir string) []byte {
	t.Helper()
	seed, err := recoveryauth.GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, recoveryAuthorityName), seed, 0o600); err != nil {
		t.Fatal(err)
	}
	return seed
}

func assertNoSecret(t *testing.T, out string, seed []byte) {
	t.Helper()
	for _, form := range []string{string(seed), hex.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed), base64.RawURLEncoding.EncodeToString(seed)} {
		if strings.Contains(out, form) {
			t.Fatal("output contains the recovery authority key")
		}
	}
}

// The root helpers refuse changes signed with another key, so the restored
// orchestrator must come up with the very same one.
func TestBackupRestoreKeepsRecoveryAuthority(t *testing.T) {
	src, _ := seedDataDir(t)
	enrollHelper(t, src)
	seed := writeAuthority(t, src)
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	dst := t.TempDir()
	// A package install starts the service once, which leaves its own key.
	writeAuthority(t, dst)
	out := captureStderr(t, func() {
		if err := backupDataDir(src, archive); err != nil {
			t.Error(err)
		}
		if n, err := restoreArchive(archive, dst, false); err != nil || n != 4 {
			t.Errorf("restored %d files, %v; want 4", n, err)
		}
	})
	restored, err := os.ReadFile(filepath.Join(dst, recoveryAuthorityName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, seed) {
		t.Fatal("restored recovery authority differs from the original")
	}
	assertFileMode(t, filepath.Join(dst, recoveryAuthorityName), 0o600)
	if out != "" {
		t.Errorf("complete backup and restore printed a warning:\n%s", out)
	}
	assertNoSecret(t, out, seed)
}

func TestRestoreWarnsAboutArchiveWithoutRecoveryAuthority(t *testing.T) {
	for name, test := range map[string]struct {
		helper, existingKey bool
		want                []string
	}{
		"helpers, empty target": {helper: true, want: []string{"1 agent(s)", recoveryAuthorityName, "Before you start the orchestrator"}},
		"helpers, key in target": {helper: true, existingKey: true,
			want: []string{"1 agent(s)", "was kept", "fits only if"}},
		"no helpers": {},
	} {
		t.Run(name, func(t *testing.T) {
			src, _ := seedDataDir(t)
			if test.helper {
				enrollHelper(t, src)
			}
			archive := filepath.Join(t.TempDir(), "old.tar.gz")
			if out := captureStderr(t, func() {
				if err := backupDataDir(src, archive); err != nil {
					t.Error(err)
				}
			}); !strings.Contains(out, recoveryAuthorityName+" not found") {
				t.Errorf("backup did not report the missing key:\n%s", out)
			}
			dst := t.TempDir()
			var seed []byte
			if test.existingKey {
				seed = writeAuthority(t, dst)
			}
			out := captureStderr(t, func() {
				if _, err := restoreArchive(archive, dst, false); err != nil {
					t.Error(err)
				}
			})
			if len(test.want) == 0 && out != "" {
				t.Errorf("unexpected warning:\n%s", out)
			}
			for _, want := range test.want {
				if !strings.Contains(out, want) {
					t.Errorf("warning lacks %q:\n%s", want, out)
				}
			}
			if test.existingKey {
				assertNoSecret(t, out, seed)
				if kept, err := os.ReadFile(filepath.Join(dst, recoveryAuthorityName)); err != nil || !bytes.Equal(kept, seed) {
					t.Errorf("existing key was changed (%v)", err)
				}
			}
			for _, sidecar := range []string{"-wal", "-shm"} {
				if _, err := os.Stat(filepath.Join(dst, dbFileName+sidecar)); !os.IsNotExist(err) {
					t.Errorf("the check left %s behind: %v", sidecar, err)
				}
			}
		})
	}
}

func TestNewAuthorityWarning(t *testing.T) {
	for name, test := range map[string]struct {
		created bool
		helpers int
		err     error
		want    string
	}{
		"key was there":           {helpers: 2},
		"first start":             {created: true},
		"agents trust an old key": {created: true, helpers: 2, want: "2 agent(s)"},
		"check failed":            {created: true, err: errors.New("disk error"), want: "disk error"},
	} {
		t.Run(name, func(t *testing.T) {
			got := newAuthorityWarning(test.created, func() (int, error) { return test.helpers, test.err })
			if (got == "") != (test.want == "") || !strings.Contains(got, test.want) {
				t.Errorf("warning = %q, want it to contain %q", got, test.want)
			}
		})
	}
}

// A start that fails on the database must not create the key: the next start
// would find it and no longer warn about the helpers that trust the old one.
func TestFailedStartLeavesRecoveryAuthorityMissing(t *testing.T) {
	dir, _ := seedDataDir(t)
	enrollHelper(t, dir)
	conn, err := sql.Open("sqlite", filepath.Join(dir, dbFileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec("INSERT INTO schema_version (version) VALUES (999999)"); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), helpChildEnv+"=1", helpChildArgs+"=-dry-run",
		"NP_DATA_DIR="+dir, "NP_LISTEN=127.0.0.1:1", "NP_PPROF_ADDR=")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !strings.Contains(string(out), "failed to open database") {
		t.Fatalf("start on a newer schema: %v, want a database error:\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, recoveryAuthorityName)); !os.IsNotExist(err) {
		t.Errorf("failed start left %s behind (stat: %v)", recoveryAuthorityName, err)
	}
}
