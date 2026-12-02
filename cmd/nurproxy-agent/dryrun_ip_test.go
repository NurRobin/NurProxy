package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/ddns"
)

func TestParsePublicIPFile(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		v4, v6  string
		wantErr bool
	}{
		{"both", "v4=203.0.113.10\nv6=2001:db8::10\n", "203.0.113.10", "2001:db8::10", false},
		{"v4 only", "v4=203.0.113.10", "203.0.113.10", "", false},
		{"v6 only", "# comment\n\nv6=2001:db8::10\n", "", "2001:db8::10", false},
		{"none", "none\n", "", "", false},
		{"empty", "", "", "", false},
		{"spaces", "  v4 = 203.0.113.10  \n", "", "", true},
		{"v6 in v4 line", "v4=2001:db8::10", "", "", true},
		{"mapped v4 in v6 line", "v6=::ffff:203.0.113.10", "", "", true},
		{"no key", "203.0.113.10", "", "", true},
		{"not an address", "v4=example", "", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v4, v6, err := parsePublicIPFile([]byte(tc.data))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %t", err, tc.wantErr)
			}
			if err == nil && (v4 != tc.v4 || v6 != tc.v6) {
				t.Fatalf("got %q %q, want %q %q", v4, v6, tc.v4, tc.v6)
			}
		})
	}
}

// The file is read on every lookup, so a test can change the address.
func TestPublicIPFileReadsEveryLookup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ip")
	t.Setenv("NP_DRY_RUN_PUBLIC_IP_FILE", path)
	if dryRunPublicIPFile(false) != nil {
		t.Fatal("the file is used outside dry-run")
	}
	f := dryRunPublicIPFile(true)
	if f == nil {
		t.Fatal("file source not set up")
	}
	ctx := context.Background()
	if _, err := f.lookup4(ctx); err == nil || errors.Is(err, ddns.ErrNoAddress) {
		t.Fatalf("missing file: err = %v, want a failed lookup", err)
	}
	if err := os.WriteFile(path, []byte("v4=203.0.113.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ip, err := f.lookup4(ctx); err != nil || ip != "203.0.113.10" {
		t.Fatalf("lookup4 = %q, %v", ip, err)
	}
	if _, err := f.lookup6(ctx); !errors.Is(err, ddns.ErrNoAddress) {
		t.Fatalf("file without v6: err = %v, want ErrNoAddress", err)
	}
	if err := os.WriteFile(path, []byte("v4=203.0.113.20\nv6=2001:db8::20\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ip, _ := f.lookup4(ctx); ip != "203.0.113.20" {
		t.Fatalf("lookup4 after change = %q", ip)
	}
	if ip, _ := f.lookup6(ctx); ip != "2001:db8::20" {
		t.Fatalf("lookup6 after change = %q", ip)
	}
}
