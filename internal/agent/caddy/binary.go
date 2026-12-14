package caddy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BundledBinary is where a package that ships its own Caddy puts it. It is
// tried before PATH, so a distribution caddy (often too old, and with its own
// caddy.service) is used only when nothing else is there.
const BundledBinary = "/usr/lib/nurproxy-agent/caddy"

// MinClientIPVersion is the oldest Caddy that knows client_ip_headers and the
// client_ip matcher, which Route.ClientIP (the real visitor IP behind
// Cloudflare) needs.
const MinClientIPVersion = "2.7.0"

// ErrBinaryNotFound means no Caddy executable was found at the configured
// path, at BundledBinary or on PATH.
var ErrBinaryNotFound = errors.New("caddy binary not found")

var (
	binaryMu   sync.RWMutex
	configured string
)

// SetConfiguredBinary records the operator's caddy_binary / NP_CADDY_BINARY /
// --caddy-binary for every later lookup in this process. Empty means search.
func SetConfiguredBinary(path string) {
	binaryMu.Lock()
	defer binaryMu.Unlock()
	configured = path
}

// FindBinary returns the Caddy executable the agent runs: the configured path
// when set (an error when it is not executable, never a silent fallback), else
// BundledBinary, else "caddy" on PATH.
func FindBinary() (string, error) {
	binaryMu.RLock()
	want := configured
	binaryMu.RUnlock()
	return findBinary(want, BundledBinary, exec.LookPath)
}

func findBinary(want, bundled string, lookPath func(string) (string, error)) (string, error) {
	if want != "" {
		if err := executable(want); err != nil {
			return "", fmt.Errorf("%w: configured caddy_binary %s: %v", ErrBinaryNotFound, want, err)
		}
		return want, nil
	}
	if bundled != "" && executable(bundled) == nil {
		return bundled, nil
	}
	if p, err := lookPath("caddy"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("%w (looked at %s and on PATH; install Caddy %s or newer, or set NP_CADDY_BINARY)", ErrBinaryNotFound, bundled, MinClientIPVersion)
}

func executable(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.IsDir() || st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("not an executable file")
	}
	return nil
}

var caddyVersionRe = regexp.MustCompile(`v?(\d+\.\d+(?:\.\d+)?)`)

// ReadVersion runs `<bin> version` and returns the version, e.g. "2.6.2".
func ReadVersion(ctx context.Context, bin string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "version").Output()
	if err != nil {
		return "", fmt.Errorf("running %s version: %w", bin, err)
	}
	v := parseCaddyVersion(string(out))
	if v == "" {
		return "", fmt.Errorf("%s version printed no version: %q", bin, strings.TrimSpace(string(out)))
	}
	return v, nil
}

// parseCaddyVersion takes the first dotted version from `caddy version`
// output ("v2.7.6 h1:..." or, for distro builds, "2.6.2").
func parseCaddyVersion(out string) string {
	m := caddyVersionRe.FindStringSubmatch(strings.TrimSpace(out))
	if m == nil {
		return ""
	}
	return m[1]
}

// VersionAtLeast compares two dotted versions numerically; missing parts
// count as 0. An unparsable have is reported as not at least min.
func VersionAtLeast(have, min string) bool {
	h, okH := splitVersion(have)
	m, okM := splitVersion(min)
	if !okH || !okM {
		return false
	}
	for i := range 3 {
		if h[i] != m[i] {
			return h[i] > m[i]
		}
	}
	return true
}

func splitVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
	if len(parts) == 0 || len(parts) > 3 || parts[0] == "" {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
