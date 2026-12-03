package offline

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/certmodel"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const (
	testCertPEM = "-----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----\n"
	// pemMarker is split so secret scanners do not take the fixtures for keys.
	pemMarker   = "PRIVATE " + "KEY"
	testKeyPEM  = "-----BEGIN " + pemMarker + "-----\nMIIBkey\n-----END " + pemMarker + "-----\n"
	testECKey   = "-----BEGIN EC " + pemMarker + "-----\nMIIBec\n-----END EC " + pemMarker + "-----\n"
	testAgentID = "agent-1"
	testOrchURL = "https://orch.example.test"
)

func testSet() proxymodel.IntentSet {
	return proxymodel.IntentSet{
		Intents: []proxymodel.RouteIntent{{
			ArtifactID: "dom-1",
			Backend:    "caddy",
			Route: proxymodel.Route{
				Host:      "app.example.test",
				Upstream:  proxymodel.Upstream{Addr: "10.0.0.5", Port: 8080},
				BasicAuth: &proxymodel.BasicAuth{Username: "ops", PasswordHash: "$2a$10$secrethashsecrethashsecrethashsecrethashsecrethashse"},
			},
		}},
		Certs: []proxymodel.CertBundle{
			{Host: "app.example.test", CertPEM: testCertPEM, KeyPEM: testKeyPEM},
			{Host: "other.example.test", CertPEM: testCertPEM, KeyPEM: testECKey, MaterializeKey: true},
		},
		Keep:               []string{"/etc/nginx/sites-available/nurproxy-app.conf"},
		CertKeep:           []string{"app.example.test"},
		PruneCerts:         true,
		CertificateExports: &certmodel.ExportInventory{Revision: 3},
	}
}

func newTestStore(t *testing.T, dir string, key []byte) *Store {
	t.Helper()
	s, err := NewStore(dir, key, testAgentID, testOrchURL)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testKey(t *testing.T) []byte {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key := testKey(t)
	s := newTestStore(t, dir, key)
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return at }

	if err := s.Save(testSet(), "rev-42"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %o, want 600", got)
	}
	if want := filepath.Join(dir, "state", "last-applied.bin"); s.Path() != want {
		t.Errorf("path = %s, want %s", s.Path(), want)
	}

	// A second store over the same key and data dir, as after a restart.
	got, err := newTestStore(t, dir, key).Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Revision != "rev-42" || got.AgentID != testAgentID || got.OrchestratorURL != testOrchURL || !got.SavedAt.Equal(at) || got.FormatVersion != FormatVersion {
		t.Errorf("header fields = %+v", got)
	}
	if len(got.Set.Intents) != 1 || got.Set.Intents[0].Route.Host != "app.example.test" || got.Set.Intents[0].Route.Upstream.Addr != "10.0.0.5" {
		t.Errorf("intents = %+v", got.Set.Intents)
	}
	if len(got.Set.Certs) != 2 {
		t.Fatalf("certs = %+v", got.Set.Certs)
	}
	for _, c := range got.Set.Certs {
		if c.KeyPEM != "" {
			t.Errorf("cert %s kept its private key", c.Host)
		}
		if c.CertPEM != testCertPEM {
			t.Errorf("cert %s lost its certificate", c.Host)
		}
	}
	if !got.Set.Certs[1].MaterializeKey {
		t.Error("MaterializeKey lost")
	}
	if got.Set.CertificateExports != nil {
		t.Error("export inventory stored")
	}
	if !got.Set.PruneCerts || len(got.Set.Keep) != 1 || len(got.Set.CertKeep) != 1 {
		t.Errorf("keep/prune fields lost: %+v", got.Set)
	}
}

// Save must not change the caller's set: the stream keeps it for Reapply.
func TestSaveLeavesCallerSetAlone(t *testing.T) {
	s := newTestStore(t, t.TempDir(), testKey(t))
	set := testSet()
	if err := s.Save(set, "r"); err != nil {
		t.Fatal(err)
	}
	if set.Certs[0].KeyPEM != testKeyPEM || set.CertificateExports == nil {
		t.Error("Save changed the caller's set")
	}
}

// The file holds no key material and none of the route's secrets in clear.
func TestStateFileHasNoPlaintextSecrets(t *testing.T) {
	s := newTestStore(t, t.TempDir(), testKey(t))
	if err := s.Save(testSet(), "rev"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"PRIVATE KEY", "MIIBkey", "MIIBec", "$2a$10$", "app.example.test", "10.0.0.5", "CERTIFICATE"} {
		if bytes.Contains(data, []byte(needle)) {
			t.Errorf("state file contains %q in clear", needle)
		}
	}
	// And even decrypted there is no private key.
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Set.Certs {
		if bytes.Contains([]byte(c.CertPEM+c.KeyPEM), []byte("PRIVATE KEY")) {
			t.Errorf("decrypted state holds a private key for %s", c.Host)
		}
	}
}

func TestLoadRefusesBadFiles(t *testing.T) {
	key := testKey(t)
	cases := []struct {
		name    string
		mangle  func(t *testing.T, dir string, path string)
		store   func(t *testing.T, dir string) *Store
		wantErr error
	}{
		{
			name:    "missing file",
			mangle:  func(t *testing.T, _, path string) { _ = os.Remove(path) },
			wantErr: ErrNoState,
		},
		{
			name:    "other key",
			store:   func(t *testing.T, dir string) *Store { return newTestStore(t, dir, testKey(t)) },
			wantErr: ErrDecrypt,
		},
		{
			name: "cut file",
			mangle: func(t *testing.T, _, path string) {
				data, _ := os.ReadFile(path)
				if err := os.WriteFile(path, data[:len(data)-7], 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrDecrypt,
		},
		{
			name: "cut inside the header",
			mangle: func(t *testing.T, _, path string) {
				if err := os.WriteFile(path, []byte("NP"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrFormat,
		},
		{
			name: "empty file",
			mangle: func(t *testing.T, _, path string) {
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrFormat,
		},
		{
			name: "flipped byte",
			mangle: func(t *testing.T, _, path string) {
				data, _ := os.ReadFile(path)
				data[len(data)/2] ^= 0x01
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrDecrypt,
		},
		{
			name: "old format version",
			mangle: func(t *testing.T, _, path string) {
				data, _ := os.ReadFile(path)
				data[len(magic)] = 0
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrFormat,
		},
		{
			name: "other magic",
			mangle: func(t *testing.T, _, path string) {
				data, _ := os.ReadFile(path)
				copy(data, "XXXX")
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrFormat,
		},
		{
			name: "other agent",
			store: func(t *testing.T, dir string) *Store {
				s, err := NewStore(dir, key, "agent-2", testOrchURL)
				if err != nil {
					t.Fatal(err)
				}
				return s
			},
			wantErr: ErrMismatch,
		},
		{
			name: "other orchestrator",
			store: func(t *testing.T, dir string) *Store {
				s, err := NewStore(dir, key, testAgentID, "https://elsewhere.example.test")
				if err != nil {
					t.Fatal(err)
				}
				return s
			},
			wantErr: ErrMismatch,
		},
		{
			name: "no key",
			store: func(t *testing.T, dir string) *Store {
				s, err := NewStore(dir, nil, testAgentID, testOrchURL)
				if err != nil {
					t.Fatal(err)
				}
				return s
			},
			wantErr: ErrNoKey,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := newTestStore(t, dir, key)
			if err := s.Save(testSet(), "rev"); err != nil {
				t.Fatal(err)
			}
			if tc.mangle != nil {
				tc.mangle(t, dir, s.Path())
			}
			reader := s
			if tc.store != nil {
				reader = tc.store(t, dir)
			}
			got, err := reader.Load()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Load error = %v, want %v", err, tc.wantErr)
			}
			if got != nil {
				t.Errorf("Load returned a state with error %v", err)
			}
		})
	}
}

// A trailing slash or blanks in the configured URL are the same orchestrator.
func TestLoadAcceptsEquivalentOrchestratorURL(t *testing.T) {
	dir := t.TempDir()
	key := testKey(t)
	if err := newTestStore(t, dir, key).Save(testSet(), "r"); err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(dir, key, testAgentID, " "+testOrchURL+"/ ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err != nil {
		t.Fatal(err)
	}
}

func TestSaveWithoutKeyWritesNothing(t *testing.T) {
	s := newTestStore(t, t.TempDir(), nil)
	if err := s.Save(testSet(), "r"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Save error = %v, want ErrNoKey", err)
	}
	if _, err := os.Stat(s.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state file written without a key: %v", err)
	}
}

func TestSaveReplacesAndRemoveDeletes(t *testing.T) {
	dir := t.TempDir()
	s := newTestStore(t, dir, testKey(t))
	for _, rev := range []string{"a", "b"} {
		if err := s.Save(testSet(), rev); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Load()
	if err != nil || got.Revision != "b" {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("state dir holds %d entries, want only the state file (temp files left?)", len(entries))
	}
	if err := s.Remove(); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(); err != nil {
		t.Errorf("second Remove: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNoState) {
		t.Errorf("Load after Remove = %v", err)
	}
}
