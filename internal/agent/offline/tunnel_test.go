package offline

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// testConnectorToken is a made-up value, not a real connector token.
const testConnectorToken = "dryrun-connector-token-for-tests"

func testAssignment() models.TunnelAssignment {
	return models.TunnelAssignment{Type: "cloudflare", TunnelID: "tunnel-1", Token: testConnectorToken}
}

func newTestTunnelStore(t *testing.T, dir string, key []byte, agentID, orchURL string) *TunnelStore {
	t.Helper()
	s, err := NewTunnelStore(dir, key, agentID, orchURL)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The assignment comes back as saved, the file is 0600, and neither the
// token nor the tunnel ID is readable in it.
func TestTunnelStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := newTestTunnelStore(t, dir, testKey(t), testAgentID, testOrchURL)
	if err := s.SaveTunnel(testAssignment()); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadTunnel()
	if err != nil {
		t.Fatal(err)
	}
	if got.Assignment != testAssignment() || got.AgentID != testAgentID || got.FormatVersion != TunnelFormatVersion {
		t.Fatalf("loaded %+v", got)
	}
	info, err := os.Stat(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(s.Path())
	for _, plain := range []string{testConnectorToken, "tunnel-1", "cloudflare"} {
		if bytes.Contains(raw, []byte(plain)) {
			t.Errorf("tunnel file holds %q in plain text", plain)
		}
	}
	if filepath.Dir(s.Path()) != filepath.Join(dir, Dir) {
		t.Errorf("path = %s", s.Path())
	}
}

// The tunnel file has its own key: the state store's key does not open it,
// and the two files never share a name.
func TestTunnelStoreSeparateFromState(t *testing.T) {
	dir := t.TempDir()
	key := testKey(t)
	ts := newTestTunnelStore(t, dir, key, testAgentID, testOrchURL)
	st := newTestStore(t, dir, key)
	if ts.Path() == st.Path() {
		t.Fatal("tunnel and state file share a path")
	}
	if bytes.Equal(ts.key, st.key) {
		t.Fatal("tunnel and state file share a key")
	}
	if err := ts.SaveTunnel(testAssignment()); err != nil {
		t.Fatal(err)
	}
	if err := st.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.LoadTunnel(); err != nil {
		t.Fatalf("removing the state file touched the tunnel file: %v", err)
	}
}

// Every unusable file means "no stored tunnel": the connector waits for the
// orchestrator.
func TestTunnelStoreLoadErrors(t *testing.T) {
	key := testKey(t)
	cases := []struct {
		name  string
		setup func(t *testing.T, s *TunnelStore)
		load  func(dir string) *TunnelStore
		want  error
	}{
		{"missing", func(*testing.T, *TunnelStore) {}, nil, ErrNoState},
		{"other key", nil, func(dir string) *TunnelStore {
			return newTestTunnelStore(t, dir, testKey(t), testAgentID, testOrchURL)
		}, ErrDecrypt},
		{"other agent", nil, func(dir string) *TunnelStore {
			return newTestTunnelStore(t, dir, key, "agent-2", testOrchURL)
		}, ErrMismatch},
		{"other orchestrator", nil, func(dir string) *TunnelStore {
			return newTestTunnelStore(t, dir, key, testAgentID, "https://elsewhere.example.test")
		}, ErrMismatch},
		{"same orchestrator with slash", nil, func(dir string) *TunnelStore {
			return newTestTunnelStore(t, dir, key, testAgentID, testOrchURL+"/")
		}, nil},
		{"cut", func(t *testing.T, s *TunnelStore) {
			raw, _ := os.ReadFile(s.Path())
			_ = os.WriteFile(s.Path(), raw[:len(raw)-5], 0o600)
		}, nil, ErrDecrypt},
		{"flipped byte", func(t *testing.T, s *TunnelStore) {
			raw, _ := os.ReadFile(s.Path())
			raw[len(raw)-1] ^= 0xff
			_ = os.WriteFile(s.Path(), raw, 0o600)
		}, nil, ErrDecrypt},
		{"other version", func(t *testing.T, s *TunnelStore) {
			raw, _ := os.ReadFile(s.Path())
			raw[len(tunnelMagic)] = TunnelFormatVersion + 1
			_ = os.WriteFile(s.Path(), raw, 0o600)
		}, nil, ErrFormat},
		{"state file magic", func(t *testing.T, s *TunnelStore) {
			raw, _ := os.ReadFile(s.Path())
			copy(raw, magic)
			_ = os.WriteFile(s.Path(), raw, 0o600)
		}, nil, ErrFormat},
		{"too large", func(t *testing.T, s *TunnelStore) {
			_ = os.WriteFile(s.Path(), make([]byte, maxTunnelFileSize+1), 0o600)
		}, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := newTestTunnelStore(t, dir, key, testAgentID, testOrchURL)
			if tc.name != "missing" {
				if err := s.SaveTunnel(testAssignment()); err != nil {
					t.Fatal(err)
				}
			}
			if tc.setup != nil {
				tc.setup(t, s)
			}
			if tc.load != nil {
				s = tc.load(dir)
			}
			_, err := s.LoadTunnel()
			switch {
			case tc.name == "too large":
				if err == nil {
					t.Fatal("an oversized file loaded")
				}
			case tc.want == nil:
				if err != nil {
					t.Fatalf("err = %v, want none", err)
				}
			case !errors.Is(err, tc.want):
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// Without the at-rest key nothing is written or read; Remove of a missing
// file is fine.
func TestTunnelStoreNoKeyAndRemove(t *testing.T) {
	dir := t.TempDir()
	s := newTestTunnelStore(t, dir, nil, testAgentID, testOrchURL)
	if err := s.SaveTunnel(testAssignment()); !errors.Is(err, ErrNoKey) {
		t.Fatalf("save without key: %v", err)
	}
	if _, err := s.LoadTunnel(); !errors.Is(err, ErrNoKey) {
		t.Fatalf("load without key: %v", err)
	}
	s = newTestTunnelStore(t, dir, testKey(t), testAgentID, testOrchURL)
	if err := s.RemoveTunnel(); err != nil {
		t.Fatalf("removing a missing file: %v", err)
	}
	if err := s.SaveTunnel(testAssignment()); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveTunnel(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadTunnel(); !errors.Is(err, ErrNoState) {
		t.Fatalf("after remove: %v", err)
	}
}
