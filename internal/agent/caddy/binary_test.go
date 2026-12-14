package caddy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeExec(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestFindBinaryOrder(t *testing.T) {
	dir := t.TempDir()
	configured := filepath.Join(dir, "my-caddy")
	bundled := filepath.Join(dir, "bundled-caddy")
	onPath := func(string) (string, error) { return "/usr/bin/caddy", nil }
	noPath := func(string) (string, error) { return "", errors.New("not found") }

	// Nothing anywhere: a clear error that names where it looked.
	_, err := findBinary("", bundled, noPath)
	if !errors.Is(err, ErrBinaryNotFound) || !strings.Contains(err.Error(), bundled) || !strings.Contains(err.Error(), "NP_CADDY_BINARY") {
		t.Fatalf("missing everywhere: %v", err)
	}
	// Only PATH.
	if got, err := findBinary("", bundled, onPath); err != nil || got != "/usr/bin/caddy" {
		t.Fatalf("PATH only: %q %v", got, err)
	}
	// The bundled binary beats PATH (a distro caddy is often too old).
	writeExec(t, bundled)
	if got, err := findBinary("", bundled, onPath); err != nil || got != bundled {
		t.Fatalf("bundled: %q %v", got, err)
	}
	// A configured path beats both, and a broken one is an error, not a
	// silent fallback to another Caddy.
	if _, err := findBinary(configured, bundled, onPath); !errors.Is(err, ErrBinaryNotFound) {
		t.Fatalf("missing configured binary: %v", err)
	}
	writeExec(t, configured)
	if got, err := findBinary(configured, bundled, onPath); err != nil || got != configured {
		t.Fatalf("configured: %q %v", got, err)
	}
	// Not executable.
	if err := os.Chmod(configured, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := findBinary(configured, bundled, onPath); err == nil {
		t.Fatal("non-executable configured binary accepted")
	}
}

func TestParseCaddyVersion(t *testing.T) {
	for in, want := range map[string]string{
		"v2.7.6 h1:w0NymbG2m9PcvKWsrXO6EEkY9Ru4FJK8uQbYcev1p3A=\n": "2.7.6",
		"2.6.2\n": "2.6.2",
		"v2.10.0": "2.10.0",
		"":        "",
		"unknown": "",
	} {
		if got := parseCaddyVersion(in); got != want {
			t.Errorf("parseCaddyVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVersionAtLeast(t *testing.T) {
	for _, tc := range []struct {
		have string
		want bool
	}{
		{"2.6.2", false}, {"2.7.0", true}, {"2.7", true}, {"2.10.0", true}, {"3.0.0", true},
		{"v2.8.4", true}, {"2.6.99", false}, {"", false}, {"x.y", false},
	} {
		if got := VersionAtLeast(tc.have, MinClientIPVersion); got != tc.want {
			t.Errorf("VersionAtLeast(%q, %s) = %v, want %v", tc.have, MinClientIPVersion, got, tc.want)
		}
	}
}
