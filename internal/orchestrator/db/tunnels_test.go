package db

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestTunnelProvidersEncryptedCRUD(t *testing.T) {
	d := testDB(t)
	const secret = "tunnel-api-token-not-real"
	p := &models.TunnelProvider{ID: "tp1", Type: "cloudflare", Name: "CF tunnel", Config: `{"account_id":"a","api_token":"` + secret + `"}`}
	if err := d.CreateTunnelProvider(p); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := d.sql.QueryRow(`SELECT config FROM tunnel_providers WHERE id = 'tp1'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, secret) || strings.Contains(raw, "account_id") {
		t.Fatal("tunnel provider config stored in plain text")
	}
	got, err := d.GetTunnelProvider("tp1")
	if err != nil || got.Config != p.Config || got.Type != "cloudflare" || got.CreatedAt.IsZero() {
		t.Fatalf("get = %+v, %v", got, err)
	}

	got.Name = "renamed"
	got.Config = `{"account_id":"b","api_token":"x"}`
	if err := d.UpdateTunnelProvider(got); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListTunnelProviders()
	if err != nil || len(list) != 1 || list[0].Name != "renamed" || !strings.Contains(list[0].Config, `"b"`) {
		t.Fatalf("list = %+v, %v", list, err)
	}

	if _, err := d.GetTunnelProvider("missing"); !errors.Is(err, ErrTunnelProviderNotFound) {
		t.Fatalf("get missing: %v", err)
	}
	if err := d.UpdateTunnelProvider(&models.TunnelProvider{ID: "missing"}); !errors.Is(err, ErrTunnelProviderNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	if err := d.DeleteTunnelProvider("tp1"); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTunnelProvider("tp1"); !errors.Is(err, ErrTunnelProviderNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestAgentTunnels(t *testing.T) {
	d := testDB(t)
	if err := d.CreateAgent(&models.Agent{ID: "a1", Name: "A", FQDN: "a.example.com", DNSMode: models.DNSModeStatic}); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateTunnelProvider(&models.TunnelProvider{ID: "tp1", Type: "cloudflare", Name: "CF", Config: `{}`}); err != nil {
		t.Fatal(err)
	}
	const tok = "connector-token-not-real"
	at := &models.AgentTunnel{AgentID: "a1", TunnelProviderID: "tp1", ExternalID: "tid", Target: "tid.cfargotunnel.com", Token: tok}
	if err := d.UpsertAgentTunnel(at); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := d.sql.QueryRow(`SELECT token FROM agent_tunnels WHERE agent_id = 'a1'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw == "" || strings.Contains(raw, tok) {
		t.Fatal("connector token stored in plain text")
	}
	got, err := d.GetAgentTunnel("a1")
	if err != nil || got.Token != tok || got.Status != models.AgentTunnelPending || got.Target != "tid.cfargotunnel.com" {
		t.Fatalf("get = %+v, %v", got, err)
	}

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	if err := d.SetAgentTunnelStatus("a1", models.AgentTunnelActive, "", 4, now); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetAgentTunnel("a1")
	if got.Status != models.AgentTunnelActive || got.Connections != 4 || !got.StatusAt.Equal(now) || got.Token != tok {
		t.Fatalf("after status = %+v", got)
	}
	if err := d.SetAgentTunnelStatus("a1", "bogus", "", 0, now); err == nil {
		t.Fatal("unknown status stored")
	}
	if err := d.SetAgentTunnelStatus("nobody", models.AgentTunnelDown, "", 0, now); !errors.Is(err, ErrAgentTunnelNotFound) {
		t.Fatalf("status of missing: %v", err)
	}

	// Upsert replaces; an empty token is stored empty.
	at.Token = ""
	at.Status = models.AgentTunnelError
	at.StatusDetail = "permission"
	if err := d.UpsertAgentTunnel(at); err != nil {
		t.Fatal(err)
	}
	got, _ = d.GetAgentTunnel("a1")
	if got.Token != "" || got.Status != models.AgentTunnelError || got.StatusDetail != "permission" {
		t.Fatalf("after upsert = %+v", got)
	}

	counts, err := d.CountAgentTunnelsByProvider()
	if err != nil || counts["tp1"] != 1 {
		t.Fatalf("counts = %v, %v", counts, err)
	}
	// Neither the access nor the agent can go while the tunnel row exists.
	if err := d.DeleteTunnelProvider("tp1"); !errors.Is(err, ErrTunnelProviderInUse) {
		t.Fatalf("delete access in use: %v", err)
	}
	if err := d.DeleteAgent("a1"); err == nil {
		t.Fatal("agent with a tunnel was deleted")
	}

	list, err := d.ListAgentTunnels()
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := d.DeleteAgentTunnel("a1"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetAgentTunnel("a1"); !errors.Is(err, ErrAgentTunnelNotFound) {
		t.Fatalf("get after delete: %v", err)
	}
	if err := d.DeleteTunnelProvider("tp1"); err != nil {
		t.Fatalf("delete access after tunnel is gone: %v", err)
	}
}
