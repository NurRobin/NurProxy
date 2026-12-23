package proxy_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	// Register the nginx + apache backends so proxy.Get("nginx", ...) resolves the
	// real file backend, exercising the full hot-switch probe path.
	_ "github.com/NurRobin/NurProxy/internal/agent/proxy/apache"
	_ "github.com/NurRobin/NurProxy/internal/agent/proxy/nginx"
	"github.com/NurRobin/NurProxy/internal/agent/runtimeenv"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// fakeHealth records the last health calls so the Reconfigure tests can assert the
// non-fatal, report-via-health posture.
type fakeHealth struct {
	mu           sync.Mutex
	lastError    string
	caddyRunning bool
	caddySet     bool
}

func (f *fakeHealth) SetError(msg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastError = msg
}
func (f *fakeHealth) SetCaddyRunning(running bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.caddyRunning = running
	f.caddySet = true
}
func (f *fakeHealth) snapshot() (string, bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastError, f.caddyRunning, f.caddySet
}

// seedBackend is a minimal Proxy used to seed the Holder so we can observe that
// Reconfigure swaps it out for the real nginx backend.
type seedBackend struct{}

func (seedBackend) Info() proxy.Info                     { return proxy.Info{Kind: "caddy"} }
func (seedBackend) Detect(context.Context) (bool, error) { return true, nil }
func (seedBackend) Capabilities() proxy.Capabilities     { return proxy.Capabilities{} }
func (seedBackend) Render(context.Context, proxymodel.Route) (proxy.Artifact, error) {
	return proxy.Artifact{}, nil
}
func (seedBackend) ReadManaged(context.Context) ([]proxy.Artifact, error)  { return nil, nil }
func (seedBackend) Apply(context.Context, []proxy.Artifact) error          { return nil }
func (seedBackend) Remove(context.Context, proxy.Target) error             { return nil }
func (seedBackend) Prune(context.Context, []proxy.Target) (int, error)     { return 0, nil }
func (seedBackend) Validate(context.Context) error                         { return nil }
func (seedBackend) InstallCerts(context.Context, []proxy.CertBundle) error { return nil }

// nginxLayoutTempDir builds an nginx Debian-style layout under a t.TempDir so the
// permission probe's write check passes (the dirs are writable temp dirs).
func nginxLayoutTempDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"sites-available", "sites-enabled"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	return root
}

// allowedReloadStub returns an absolute path to a no-op executable whose
// basename ("nginx") is on the cmdguard allow-list, so a reconfigure request
// clears the command guard while the probe's reload still exits 0. A bare
// /bin/true no longer works: its basename ("true") is not a recognized proxy,
// and Reconfigure now gates every network-supplied command through cmdguard.
func allowedReloadStub(t *testing.T) string {
	t.Helper()
	stub := filepath.Join(t.TempDir(), "nginx")
	if err := os.Symlink("/bin/true", stub); err != nil {
		// Symlinks may be unavailable; a tiny script exec'd via its shebang works too.
		if werr := os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0o755); werr != nil {
			t.Fatalf("creating reload stub: symlink=%v write=%v", err, werr)
		}
	}
	return stub
}

func TestReconfigureBuiltInToExisting_WritableDir(t *testing.T) {
	// The probe runs the reload/test command; the agent normally wraps it in
	// `sudo -n` when non-root. This test simulates an already-privileged agent so
	// the /bin/true stub runs directly and the happy path is exercised.
	t.Setenv("NURPROXY_NO_SUDO", "1")
	root := nginxLayoutTempDir(t)
	h := proxy.NewHolder(seedBackend{}, "built-in")
	hs := &fakeHealth{}

	var stopped bool
	deps := proxy.ReconfigureDeps{
		Health:    hs,
		StopCaddy: func() error { stopped = true; return nil },
		Env:       runtimeenv.Env{User: "agentuser"},
	}

	res := h.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode:      "existing",
		Type:      "nginx",
		ConfigDir: root,
		// Point the test command at a binary that exists and exits 0 so the reload
		// probe sees no permission denial. "true" always succeeds.
		TestCmd: allowedReloadStub(t),
	}, deps)

	if !stopped {
		t.Error("StopCaddy should have been called when leaving built-in mode")
	}
	// The backend must have been swapped to the real nginx backend regardless of
	// probe outcome.
	if got := h.Current().Info().Kind; got != "nginx" {
		t.Errorf("Current backend kind = %q, want nginx", got)
	}
	if !res.OK {
		t.Errorf("expected OK switch with writable dir + passing reload probe, got: %+v", res)
	}
	if res.Remediation != nil {
		t.Errorf("expected no remediation on a passing probe, got %+v", res.Remediation)
	}
	_, _, caddySet := hs.snapshot()
	if !caddySet {
		t.Error("expected SetCaddyRunning to be called after leaving built-in")
	}
}

func TestReconfigureBuiltInToExisting_BogusDirFailsButSwaps(t *testing.T) {
	h := proxy.NewHolder(seedBackend{}, "built-in")
	hs := &fakeHealth{}

	var stopped bool
	deps := proxy.ReconfigureDeps{
		Health:    hs,
		StopCaddy: func() error { stopped = true; return nil },
		Env:       runtimeenv.Env{User: "agentuser"},
	}

	res := func() (r proxy.ReconfigureResult) {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("Reconfigure panicked on a failing probe: %v", p)
			}
		}()
		return h.Reconfigure(context.Background(), proxy.ReconfigureRequest{
			Mode:      "existing",
			Type:      "nginx",
			ConfigDir: "/nonexistent/nurproxy/bogus-config-dir",
			TestCmd:   allowedReloadStub(t),
		}, deps)
	}()

	if !stopped {
		t.Error("StopCaddy should still be called even when the probe fails")
	}
	if got := h.Current().Info().Kind; got != "nginx" {
		t.Errorf("swap should still happen on a failing probe; Current kind = %q, want nginx", got)
	}
	if res.OK {
		t.Error("expected OK=false on a failing write probe")
	}
	if res.Remediation == nil {
		t.Fatal("expected non-nil Remediation on a failing probe")
	}
	if len(res.Remediation.Steps) == 0 {
		t.Error("expected remediation steps for the missing write grant")
	}
	lastErr, _, _ := hs.snapshot()
	if lastErr == "" {
		t.Error("expected an actionable health error to be set on a failing probe")
	}
}

func TestReconfigureHelperManagedBoundaryNeverRecommendsSharedDirectoryWrite(t *testing.T) {
	h := proxy.NewHolder(seedBackend{}, "built-in")
	hs := &fakeHealth{}

	res := h.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode:      "existing",
		Type:      "nginx",
		ConfigDir: "/nonexistent/nurproxy/helper-owned-layout",
		TestCmd:   allowedReloadStub(t),
	}, proxy.ReconfigureDeps{
		Health:             hs,
		StopCaddy:          func() error { return nil },
		Env:                runtimeenv.Env{User: "nurproxy", IsRoot: false},
		HelperManagedApply: true,
	})

	if !res.OK || res.Remediation != nil {
		t.Fatalf("helper-managed switch requested direct host grants: %+v", res)
	}
	if !strings.Contains(res.Message, "privileged helper") || strings.Contains(res.Message, "ReadWritePaths") {
		t.Fatalf("helper-managed switch message is unsafe or unclear: %q", res.Message)
	}
	if lastErr, _, _ := hs.snapshot(); lastErr != "" {
		t.Fatalf("helper-managed switch published a direct-write health error: %q", lastErr)
	}
	if got := h.Current().Info().Kind; got != "nginx" {
		t.Fatalf("helper-managed switch did not select nginx: %q", got)
	}
}

func TestReconfigureUnknownTypeIsNonFatal(t *testing.T) {
	h := proxy.NewHolder(seedBackend{}, "built-in")
	hs := &fakeHealth{}

	res := h.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode: "existing",
		Type: "does-not-exist",
	}, proxy.ReconfigureDeps{Health: hs})

	if res.OK {
		t.Error("unknown backend type should not report OK")
	}
	// The backend must NOT have been swapped to a broken backend.
	if got := h.Current().Info().Kind; got != "caddy" {
		t.Errorf("Current should stay the seed backend on a build failure, got %q", got)
	}
	if lastErr, _, _ := hs.snapshot(); lastErr == "" {
		t.Error("expected a health error explaining the unknown backend")
	}
}

func TestReconfigureBackToBuiltIn(t *testing.T) {
	h := proxy.NewHolder(seedBackend{}, "built-in")
	hs := &fakeHealth{}

	var built bool
	deps := proxy.ReconfigureDeps{
		Health: hs,
		CaddyFactory: func() proxy.Proxy {
			built = true
			return seedBackend{}
		},
	}
	res := h.Reconfigure(context.Background(), proxy.ReconfigureRequest{Mode: "built-in"}, deps)
	if !built {
		t.Error("CaddyFactory should be invoked for a switch back to built-in")
	}
	if !res.OK {
		t.Errorf("switch back to built-in should report OK (best-effort), got %+v", res)
	}
}

// TestProbePermissions asserts the per-beat §12 self-test the heartbeat reports:
// a built-in/admin-API backend needs no probe (checked=false), while an
// existing file backend returns a real result + the probed dirs, and surfaces a
// remediation only when a grant is missing.
func TestProbePermissions(t *testing.T) {
	// Simulate an already-privileged agent so the /bin/true reload stub runs
	// directly (the runner otherwise wraps it in sudo -n when non-root).
	t.Setenv("NURPROXY_NO_SUDO", "1")
	// Built-in seed backend: not a file backend → checked=false, no remediation.
	h := proxy.NewHolder(seedBackend{}, "built-in")
	res, rem, dirs, checked := h.ProbePermissions(context.Background(), runtimeenv.Env{User: "agentuser"})
	if checked {
		t.Error("built-in backend should not be permission-checked")
	}
	if rem != nil || len(dirs) != 0 {
		t.Errorf("built-in probe should yield no remediation/dirs, got rem=%v dirs=%v", rem, dirs)
	}
	if !res.OK() {
		t.Error("built-in probe should report OK (nothing to deny)")
	}

	// Switch to existing nginx with a writable layout + passing reload → checked,
	// OK, dirs reported, no remediation.
	root := nginxLayoutTempDir(t)
	deps := proxy.ReconfigureDeps{Health: &fakeHealth{}, StopCaddy: func() error { return nil }}
	h.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode: "existing", Type: "nginx", ConfigDir: root, TestCmd: allowedReloadStub(t),
	}, deps)

	res, rem, dirs, checked = h.ProbePermissions(context.Background(), runtimeenv.Env{User: "agentuser"})
	if !checked {
		t.Fatal("existing nginx backend should be permission-checked")
	}
	if len(dirs) == 0 {
		t.Error("existing probe should report the probed config dirs")
	}
	if !res.OK() || rem != nil {
		t.Errorf("writable+reloadable probe should be OK with no remediation, got OK=%v rem=%v", res.OK(), rem)
	}

	// A bogus config dir fails the write probe → checked, !OK, remediation present.
	h2 := proxy.NewHolder(seedBackend{}, "built-in")
	h2.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode: "existing", Type: "nginx", ConfigDir: "/nonexistent/nurproxy/bogus", TestCmd: allowedReloadStub(t),
	}, deps)
	res, rem, _, checked = h2.ProbePermissions(context.Background(), runtimeenv.Env{User: "agentuser"})
	if !checked || res.OK() {
		t.Errorf("bogus-dir probe should be checked and not OK, got checked=%v OK=%v", checked, res.OK())
	}
	if rem == nil || len(rem.Steps) == 0 {
		t.Error("a failing probe should carry remediation steps for the missing grant")
	}

	// A named instance's remediation names its own group, not the shared one.
	h3 := proxy.NewHolder(seedBackend{}, "built-in").WithInstance("edge2")
	h3.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode: "existing", Type: "nginx", ConfigDir: "/nonexistent/nurproxy/bogus", TestCmd: allowedReloadStub(t),
	}, deps)
	_, rem, _, _ = h3.ProbePermissions(context.Background(), runtimeenv.Env{User: "agentuser"})
	if rem == nil || len(rem.Steps) == 0 || !slices.Contains(rem.Steps[0].Commands, "sudo groupadd -f nurproxy-edge2") {
		t.Errorf("named instance remediation = %+v, want the group nurproxy-edge2", rem)
	}
}

// TestHolderModeTracksReconfigure asserts the Holder's reported mode (§19, the
// value the heartbeat sends so the dashboard reflects reality) follows the live
// backend across hot-switches: it seeds from NewHolder, becomes "existing" after
// a successful switch to a file backend, and "built-in" again on the way back.
func TestHolderModeTracksReconfigure(t *testing.T) {
	if got := proxy.NewHolder(seedBackend{}, "").Mode(); got != "built-in" {
		t.Errorf("empty seed mode should normalize to built-in, got %q", got)
	}

	root := nginxLayoutTempDir(t)
	h := proxy.NewHolder(seedBackend{}, "built-in")
	if got := h.Mode(); got != "built-in" {
		t.Fatalf("seeded mode = %q, want built-in", got)
	}

	deps := proxy.ReconfigureDeps{
		Health:       &fakeHealth{},
		StopCaddy:    func() error { return nil },
		CaddyFactory: func() proxy.Proxy { return seedBackend{} },
	}

	h.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode: "existing", Type: "nginx", ConfigDir: root, TestCmd: allowedReloadStub(t),
	}, deps)
	if got := h.Mode(); got != "existing" {
		t.Errorf("mode after switch to existing = %q, want existing", got)
	}

	// Even an applied-with-warnings switch (failing probe) is still "existing": the
	// live backend was swapped, which is what the mode reports.
	h2 := proxy.NewHolder(seedBackend{}, "built-in")
	h2.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode: "existing", Type: "nginx", ConfigDir: "/nonexistent/bogus", TestCmd: allowedReloadStub(t),
	}, deps)
	if got := h2.Mode(); got != "existing" {
		t.Errorf("mode after applied-with-warnings switch = %q, want existing", got)
	}

	h.Reconfigure(context.Background(), proxy.ReconfigureRequest{Mode: "built-in"}, deps)
	if got := h.Mode(); got != "built-in" {
		t.Errorf("mode after switch back = %q, want built-in", got)
	}
}
