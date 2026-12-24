//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package proxy_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/agent/runtimeenv"
)

// A switch that goes through but whose permission probe fails still ends a
// refusal recorded at startup: the agent manages the new dir, so a later
// SetError("") from a successful apply must not bring the refusal back.
func TestReconfigureSwappedWithFailingProbeClearsStartupRefusal(t *testing.T) {
	hs := health.New()
	hs.SetProxyRefusal("x")
	h := proxy.NewHolder(seedBackend{}, "built-in")
	res := h.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode:      "existing",
		Type:      "nginx",
		ConfigDir: "/nonexistent/nurproxy/bogus-config-dir",
		TestCmd:   allowedReloadStub(t),
	}, proxy.ReconfigureDeps{
		Health:    hs,
		StopCaddy: func() error { return nil },
		Env:       runtimeenv.Env{User: "agentuser"},
	})
	if res.OK || !res.Swapped {
		t.Fatalf("want a swap with a failing probe: %+v", res)
	}
	hs.SetError("")
	if _, msg := hs.Snapshot(); msg == "x" {
		t.Fatalf("stale startup refusal still reported after the swap")
	}
}

// A foreign lock file on an instance's own dir stays in health when the
// switch goes through with a failing probe, past a later SetError("").
func TestReconfigureForeignLockWarningOutlastsFailingProbe(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only dir, so the probe would not fail")
	}
	t.Setenv("NURPROXY_NO_SUDO", "1")
	etc := instanceLayout(t)
	lockDir := t.TempDir()
	dwlDir := filepath.Join(etc, "nginx/nurproxy-dwl/conf.d")
	me := os.Geteuid()
	if err := os.WriteFile(lockFileFor(t, lockDir, dwlDir), nil, 0o640); err != nil {
		t.Fatal(err)
	}
	// The probe's write check fails on a read-only dir.
	if err := os.Chmod(dwlDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dwlDir, 0o755) })
	proxy.SetLockUsersForTest(t, me+1, map[string]int{"nurproxy-dwl": me + 1})

	deps, _ := namedDeps(lockDir, dwlDir)
	hs := health.New()
	hs.SetProxyRefusal("x")
	deps.Health = hs
	deps.HelperManagedApply = false
	deps.Env = runtimeenv.Env{User: "agentuser"}
	h := proxy.NewHolder(seedBackend{}, "built-in").WithInstance("dwl")
	res := h.Reconfigure(context.Background(), proxy.ReconfigureRequest{
		Mode:      "existing",
		Type:      "nginx",
		ConfigDir: dwlDir,
		TestCmd:   allowedReloadStub(t),
	}, deps)
	if res.OK || !res.Swapped {
		t.Fatalf("want a swap with a failing probe: %+v", res)
	}
	if !strings.Contains(res.Message, "taken by someone else") {
		t.Fatalf("result should report the foreign lock file: %q", res.Message)
	}
	hs.SetError("")
	if _, msg := hs.Snapshot(); !strings.Contains(msg, "taken by someone else") {
		t.Fatalf("health after SetError(\"\") = %q, want the foreign lock warning", msg)
	}
}
