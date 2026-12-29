package dryrun

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/tunnel"
	"github.com/NurRobin/NurProxy/internal/tunnel/cloudflare"
)

var cfg = json.RawMessage(`{"account_id":"0123456789abcdef0123456789abcdef","api_token":"dummy"}`)

func TestDryLifecycle(t *testing.T) {
	ctx := context.Background()
	store := NewStore("")
	// The real client points at an address that refuses every connection:
	// any call that leaks through fails the test.
	p := Wrap(cloudflare.New("http://127.0.0.1:1", nil), store)

	if p.Info().ID != "cloudflare" || len(p.Info().ConfigFields) == 0 {
		t.Fatalf("info not the real type's: %+v", p.Info())
	}
	if err := p.ValidateConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	var mf *provider.MissingFieldError
	if err := p.ValidateConfig(ctx, json.RawMessage(`{"account_id":"x"}`)); !errors.As(err, &mf) || mf.Field != "api_token" {
		t.Fatalf("missing token: err = %v", err)
	}

	tun, err := p.EnsureTunnel(ctx, cfg, tunnel.Spec{Name: "edge1"})
	if err != nil {
		t.Fatal(err)
	}
	if tun.ID == "" || tun.Target != tun.ID+".cfargotunnel.com" || tun.ConnectorToken == "" {
		t.Fatalf("tunnel = %+v", tun)
	}
	again, _ := p.EnsureTunnel(ctx, cfg, tunnel.Spec{Name: "edge1"})
	if again.ID != tun.ID {
		t.Fatal("same name created a second tunnel")
	}
	// Another access does not see the tunnel.
	other := json.RawMessage(`{"account_id":"fedcba9876543210fedcba9876543210","api_token":"dummy"}`)
	if _, err := p.Status(ctx, other, tun.ID); !errors.Is(err, tunnel.ErrTunnelNotFound) {
		t.Fatalf("other access sees tunnel: %v", err)
	}

	routes := []tunnel.Route{{Hostname: "b.example.com", Service: "https://localhost:443"}, {Hostname: "a.example.com", Service: "http://localhost:80"}}
	if err := p.SetRoutes(ctx, cfg, tun.ID, routes); err != nil {
		t.Fatal(err)
	}
	if got := store.Routes(tun.ID); len(got) != 2 || got[0].Hostname != "a.example.com" {
		t.Fatalf("routes = %+v", got)
	}
	if err := p.SetRoutes(ctx, cfg, tun.ID, []tunnel.Route{{Hostname: "x", Service: "http://localhost"}}); err == nil {
		t.Fatal("invalid route accepted")
	}

	st, err := p.Status(ctx, cfg, tun.ID)
	if err != nil || st.State != tunnel.StateInactive {
		t.Fatalf("status = %+v, %v", st, err)
	}
	store.SetConnected(tun.ID, tunnel.StateHealthy, 4)
	if st, _ = p.Status(ctx, cfg, tun.ID); st.State != tunnel.StateHealthy || st.Connections != 4 {
		t.Fatalf("status = %+v", st)
	}

	if err := p.DeleteTunnel(ctx, cfg, tun.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Status(ctx, cfg, tun.ID); !errors.Is(err, tunnel.ErrTunnelNotFound) {
		t.Fatalf("deleted tunnel: %v", err)
	}
	if err := p.DeleteTunnel(ctx, cfg, tun.ID); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	if store.SetConnected(tun.ID, tunnel.StateHealthy, 1) {
		t.Fatal("SetConnected on a deleted tunnel")
	}
}

func TestDryCheckHostname(t *testing.T) {
	ctx := context.Background()
	zone := tunnel.ZoneRef{Name: "example.com", ProviderType: "cloudflare"}
	ok := Wrap(cloudflare.New("http://127.0.0.1:1", nil), NewStore(""))
	if err := ok.CheckHostname(ctx, cfg, "t", "app.example.com", zone); err != nil {
		t.Fatal(err)
	}
	var ze *tunnel.ZoneError
	err := ok.CheckHostname(ctx, cfg, "t", "app.example.com", tunnel.ZoneRef{Name: "example.com", ProviderType: "hetzner"})
	if !errors.As(err, &ze) || ze.Code != tunnel.CodeZoneProviderUnsupported {
		t.Fatalf("hetzner zone: err = %v", err)
	}
	fail := Wrap(cloudflare.New("http://127.0.0.1:1", nil), NewStore(FailZoneAccount))
	err = fail.CheckHostname(ctx, cfg, "t", "app.example.com", zone)
	if !errors.As(err, &ze) || ze.Code != tunnel.CodeZoneNotInAccount {
		t.Fatalf("fail mode: err = %v", err)
	}
}

func TestDefaultStoreFailMode(t *testing.T) {
	SetFailMode(FailZoneAccount)
	t.Cleanup(func() { SetFailMode("") })
	p := Wrap(cloudflare.New("http://127.0.0.1:1", nil), nil)
	err := p.CheckHostname(context.Background(), cfg, "t", "a.example.com", tunnel.ZoneRef{Name: "example.com", ProviderType: "cloudflare"})
	var ze *tunnel.ZoneError
	if !errors.As(err, &ze) {
		t.Fatalf("err = %v", err)
	}
}
