package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/health"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	caddybackend "github.com/NurRobin/NurProxy/internal/agent/proxy/caddy"
)

// A second agent whose startup switch is refused (its config dir is locked by
// another agent) keeps the bundled Caddy that manages nothing. The first route
// apply on it reports a healthy proxy with SetError(""); the refusal must
// still show until a reconfigure goes through.
func TestRefusedStartupReconfigureStaysInHealth(t *testing.T) {
	hs := health.New()
	reportStartupReconfigure(hs, proxy.ReconfigureResult{OK: false, Message: "reconfigure rejected: config dir is managed by another agent"})
	hs.SetCaddyRunning(true)
	hs.SetError("")
	if _, msg := hs.Snapshot(); msg != "reconfigure rejected: config dir is managed by another agent" {
		t.Fatalf("health after a later SetError(\"\") = %q, want the startup refusal", msg)
	}

	// The operator frees the dir and reconfigures: a successful switch ends it.
	dir := t.TempDir()
	for _, sub := range []string{"sites-available", "sites-enabled"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h := proxy.NewHolder(caddybackend.New(caddy.NewMockClient()), "existing")
	res := h.Reconfigure(context.Background(), proxy.ReconfigureRequest{Mode: "existing", Type: "nginx", ConfigDir: dir},
		proxy.ReconfigureDeps{Health: hs, HelperManagedApply: true})
	if !res.OK || !res.Swapped {
		t.Fatalf("reconfigure: %+v", res)
	}
	if _, msg := hs.Snapshot(); msg != "" {
		t.Fatalf("health after a successful reconfigure = %q, want none", msg)
	}
}

func TestHonoredStartupReconfigureSetsNoRefusal(t *testing.T) {
	hs := health.New()
	reportStartupReconfigure(hs, proxy.ReconfigureResult{OK: true, Swapped: true, Message: "switched"})
	if _, msg := hs.Snapshot(); msg != "" {
		t.Fatalf("health = %q, want none", msg)
	}
}

// A switch that went through but whose permission probe failed runs in
// existing mode: it is not a refusal, so a later SetError("") clears it.
func TestSwappedStartupReconfigureWithFailedProbeIsNoRefusal(t *testing.T) {
	hs := health.New()
	hs.SetError("missing write permission")
	reportStartupReconfigure(hs, proxy.ReconfigureResult{OK: false, Swapped: true, Message: "missing write permission"})
	hs.SetError("")
	if _, msg := hs.Snapshot(); msg != "" {
		t.Fatalf("health = %q, want none: the switch went through", msg)
	}
}
