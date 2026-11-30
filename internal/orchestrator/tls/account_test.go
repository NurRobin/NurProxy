package tls

import (
	"crypto/ecdsa"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAccountKeyFile(t *testing.T) {
	generated, err := GenerateAccountKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		content []byte
		wantErr bool
	}{
		{"generated key", generated, false},
		{"empty file", nil, true},
		{"not PEM", []byte("garbage"), true},
		{"PEM without a key", []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "acme-account.key")
			if err := os.WriteFile(path, tt.content, 0o644); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			key, err := LoadAccountKeyFile(f)
			if tt.wantErr {
				if err == nil {
					t.Fatal("LoadAccountKeyFile accepted an invalid key")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := key.(*ecdsa.PrivateKey); !ok {
				t.Fatalf("key type = %T, want *ecdsa.PrivateKey", key)
			}
			again, err := LoadAccountKeyFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if !key.(*ecdsa.PrivateKey).Equal(again) {
				t.Fatal("reloading the same file changed the key")
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("mode = %o, want 600", info.Mode().Perm())
			}
		})
	}
}
