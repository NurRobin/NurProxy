package main

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/offline"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/agent/tunnel"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func newStoredTunnelRun(t *testing.T, runnable bool) *agentRun {
	t.Helper()
	t.Setenv("NP_AGENT_FEATURES_DISABLE", "")
	store, err := offline.NewTunnelStore(t.TempDir(), bytes.Repeat([]byte{7}, 32), "agent-1", "https://orchestrator.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveTunnel(models.TunnelAssignment{Type: "cloudflare", TunnelID: "tunnel-1", Token: "connector-token"}); err != nil {
		t.Fatal(err)
	}
	var runner tunnel.Runner
	if runnable {
		sim, err := tunnel.ParseSimulation("")
		if err != nil {
			t.Fatal(err)
		}
		runner = sim
	}
	return &agentRun{
		tunnelStore:    store,
		tunnel:         tunnel.NewManager(runner, store),
		tunnelRunnable: runnable,
	}
}

func TestRestoreTunnel(t *testing.T) {
	tests := []struct {
		name         string
		runnable     bool
		wantRestored bool
		wantStored   bool
	}{
		// Without cloudflared the connector could never start, and no
		// orchestrator withdrawal ever comes: the stored assignment goes.
		{name: "no connector drops the stored assignment", runnable: false, wantRestored: false, wantStored: false},
		{name: "connector restores the stored assignment", runnable: true, wantRestored: true, wantStored: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := newStoredTunnelRun(t, tt.runnable)
			a.restoreTunnel()
			if got := a.tunnel.Report() != nil; got != tt.wantRestored {
				t.Errorf("restored = %v, want %v (report %+v)", got, tt.wantRestored, a.tunnel.Report())
			}
			_, err := os.Stat(a.tunnelStore.Path())
			if got := err == nil; got != tt.wantStored {
				t.Errorf("stored file present = %v, want %v (stat err %v)", got, tt.wantStored, err)
			}
		})
	}
}

type fakeReconfigurer struct {
	calls int
	order *[]string
}

func (f *fakeReconfigurer) Reconfigure(context.Context, proxy.ReconfigureRequest, proxy.ReconfigureDeps) proxy.ReconfigureResult {
	f.calls++
	*f.order = append(*f.order, "reconfigure")
	return proxy.ReconfigureResult{Message: "switched"}
}

// A hot-switch over the local API kicks the heartbeat afterwards, once the
// kick is bound; before that it only switches.
func TestReconfigureKicksHeartbeat(t *testing.T) {
	var order []string
	inner := &fakeReconfigurer{order: &order}
	k := &kickingReconfigurer{inner: inner}

	if res := k.Reconfigure(context.Background(), proxy.ReconfigureRequest{}, proxy.ReconfigureDeps{}); res.Message != "switched" {
		t.Fatalf("result = %+v, want the inner result", res)
	}
	if len(order) != 1 {
		t.Fatalf("unbound: order = %v, want only the switch", order)
	}

	k.bind(func() { order = append(order, "kick") })
	k.Reconfigure(context.Background(), proxy.ReconfigureRequest{}, proxy.ReconfigureDeps{})
	want := []string{"reconfigure", "reconfigure", "kick"}
	if len(order) != len(want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v", order, want)
		}
	}
	if inner.calls != 2 {
		t.Fatalf("inner calls = %d, want 2", inner.calls)
	}
}
