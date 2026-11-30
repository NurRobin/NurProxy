package certstore

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/crypto"
)

func TestInstallWritesOnlyChanges(t *testing.T) {
	// Install does not parse the material, so plain bytes stand in for PEM.
	cert := []byte("test-cert-leaf")
	key := []byte("test-key-material")
	otherCert := []byte("test-cert-renewed")
	otherKey := []byte("test-key-rotated")
	cases := []struct {
		name        string
		encrypted   bool
		second      Bundle
		plainBefore bool
		wantChanged bool
	}{
		{"same bundle, encrypted", true, Bundle{CertPEM: cert, KeyPEM: key}, false, false},
		{"same bundle, plaintext", false, Bundle{CertPEM: cert, KeyPEM: key}, false, false},
		{"same bundle, materialized key", true, Bundle{CertPEM: cert, KeyPEM: key, MaterializePlain: true}, true, false},
		{"renewed cert", true, Bundle{CertPEM: otherCert, KeyPEM: key}, false, true},
		{"rotated key, encrypted", true, Bundle{CertPEM: cert, KeyPEM: otherKey}, false, true},
		{"rotated key, plaintext", false, Bundle{CertPEM: cert, KeyPEM: otherKey}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var atRest []byte
			if tc.encrypted {
				k, err := crypto.GenerateKey()
				if err != nil {
					t.Fatal(err)
				}
				atRest = k
			}
			s := New(t.TempDir(), atRest)
			first, err := s.Install(Bundle{Host: "app.example.com", CertPEM: cert, KeyPEM: key, MaterializePlain: tc.plainBefore})
			if err != nil {
				t.Fatal(err)
			}
			if !first.Changed {
				t.Fatal("first install reported no change")
			}
			// Backdate the files so a rewrite shows up as a new mtime.
			old := time.Now().Add(-time.Hour).Truncate(time.Second)
			files, _ := filepath.Glob(filepath.Join(s.Dir(), "app.example.com*"))
			for _, f := range files {
				if err := os.Chtimes(f, old, old); err != nil {
					t.Fatal(err)
				}
			}
			tc.second.Host = "app.example.com"
			second, err := s.Install(tc.second)
			if err != nil {
				t.Fatal(err)
			}
			if second.Changed != tc.wantChanged {
				t.Fatalf("Changed = %v, want %v", second.Changed, tc.wantChanged)
			}
			rewritten := false
			for _, f := range files {
				info, err := os.Stat(f)
				if err != nil {
					t.Fatal(err)
				}
				if !info.ModTime().Equal(old) {
					rewritten = true
				}
			}
			if rewritten != tc.wantChanged {
				t.Fatalf("files rewritten = %v, want %v", rewritten, tc.wantChanged)
			}
			if got, _ := os.ReadFile(second.CertPath); string(got) != string(tc.second.CertPEM) {
				t.Fatalf("cert on disk = %q", got)
			}
			if got, err := s.ReadKey("app.example.com"); err != nil || string(got) != string(tc.second.KeyPEM) {
				t.Fatalf("key on disk = %q, %v", got, err)
			}
		})
	}
}

func TestInstallRepairsKeyMode(t *testing.T) {
	s := New(t.TempDir(), nil)
	b := Bundle{Host: "app.example.com", CertPEM: []byte("cert"), KeyPEM: []byte("key")}
	paths, err := s.Install(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(paths.KeyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	again, err := s.Install(b)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(paths.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Changed || info.Mode().Perm() != keyMode {
		t.Fatalf("Changed = %v, mode %o: a widened key must be rewritten owner-only", again.Changed, info.Mode().Perm())
	}
}

func TestVerify(t *testing.T) {
	cases := []struct {
		name   string
		damage func(t *testing.T, s *Store, p InstalledPaths)
		want   []string
	}{
		{"untouched", func(*testing.T, *Store, InstalledPaths) {}, nil},
		{"cert deleted", func(t *testing.T, _ *Store, p InstalledPaths) { mustRemove(t, p.CertPath) }, []string{"a.example.com"}},
		{"key deleted", func(t *testing.T, _ *Store, p InstalledPaths) { mustRemove(t, p.KeyPath) }, []string{"a.example.com"}},
		{"cert replaced", func(t *testing.T, _ *Store, p InstalledPaths) {
			mustRemove(t, p.CertPath)
			if err := os.WriteFile(p.CertPath, []byte("other"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, []string{"a.example.com"}},
		{"cert edited in place", func(t *testing.T, _ *Store, p InstalledPaths) {
			if err := os.WriteFile(p.CertPath, []byte("edited-longer-content"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, []string{"a.example.com"}},
		{"reinstalled", func(t *testing.T, s *Store, p InstalledPaths) {
			mustRemove(t, p.CertPath)
			if _, err := s.Install(Bundle{Host: "a.example.com", CertPEM: []byte("cert-a"), KeyPEM: []byte("key-a")}); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"pruned", func(t *testing.T, s *Store, _ InstalledPaths) {
			if _, err := s.Prune([]string{"b.example.com"}); err != nil {
				t.Fatal(err)
			}
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New(t.TempDir(), nil)
			p, err := s.Install(Bundle{Host: "a.example.com", CertPEM: []byte("cert-a"), KeyPEM: []byte("key-a")})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Install(Bundle{Host: "b.example.com", CertPEM: []byte("cert-b"), KeyPEM: []byte("key-b")}); err != nil {
				t.Fatal(err)
			}
			tc.damage(t, s, p)
			got := s.Verify([]string{"a.example.com", "b.example.com", "never-installed.example.com"})
			if !slices.Equal(got, tc.want) {
				t.Fatalf("Verify = %v, want %v", got, tc.want)
			}
		})
	}
}

func mustRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func TestStampFromAnotherStore(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	writer, checker := New(dir, key), New(dir, key)
	p, err := writer.Install(Bundle{Host: "a.example.com", CertPEM: []byte("cert"), KeyPEM: []byte("key")})
	if err != nil {
		t.Fatal(err)
	}
	if got := checker.Verify([]string{"a.example.com"}); got != nil {
		t.Fatalf("Verify before Stamp = %v, want nothing checked", got)
	}
	checker.Stamp([]string{"a.example.com", "missing.example.com"})
	if got := checker.Verify([]string{"a.example.com", "missing.example.com"}); got != nil {
		t.Fatalf("Verify after Stamp = %v, want none", got)
	}
	mustRemove(t, p.KeyPath)
	if got := checker.Verify([]string{"a.example.com"}); !slices.Equal(got, []string{"a.example.com"}) {
		t.Fatalf("Verify after key removal = %v", got)
	}
}

// With an at-rest key the proxy loads the materialized <host>.key.plain, not
// the stored ciphertext: Stamp and Verify cover it when it exists.
func TestVerifyMaterializedKey(t *testing.T) {
	cases := []struct {
		name        string
		materialize bool
		damage      func(t *testing.T, plain string)
		want        []string
	}{
		{"untouched", true, func(*testing.T, string) {}, nil},
		{"materialized key deleted", true, func(t *testing.T, plain string) { mustRemove(t, plain) }, []string{"a.example.com"}},
		{"materialized key edited", true, func(t *testing.T, plain string) {
			if err := os.WriteFile(plain, []byte("edited-longer-key-material"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{"a.example.com"}},
		{"never materialized", false, func(*testing.T, string) {}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k, err := crypto.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			s := New(t.TempDir(), k)
			if _, err := s.Install(Bundle{Host: "a.example.com", CertPEM: []byte("cert-a"), KeyPEM: []byte("key-a")}); err != nil {
				t.Fatal(err)
			}
			plain := filepath.Join(s.Dir(), "a.example.com.key.plain")
			if tc.materialize {
				// The renderer materializes the key after the install.
				pp, err := s.CertPaths("a.example.com")
				if err != nil {
					t.Fatal(err)
				}
				if pp.KeyPath != plain {
					t.Fatalf("proxy key path %s, want %s", pp.KeyPath, plain)
				}
			}
			s.Stamp([]string{"a.example.com"})
			tc.damage(t, plain)
			if got := s.Verify([]string{"a.example.com"}); !slices.Equal(got, tc.want) {
				t.Fatalf("Verify = %v, want %v", got, tc.want)
			}
		})
	}
}
