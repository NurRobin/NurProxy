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

// TestReleaseAgentTunnel: an agent that left tunnel mode loses its row; one
// that became a tunnel edge again keeps it, reset to pending without the
// deleted tunnel's ID, target and token.
func TestReleaseAgentTunnel(t *testing.T) {
	d := testDB(t)
	if err := d.CreateAgent(&models.Agent{ID: "a1", Name: "A", FQDN: "a.example.com", DNSMode: models.DNSModeStatic}); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateTunnelProvider(&models.TunnelProvider{ID: "tp1", Type: "cloudflare", Name: "CF", Config: `{}`}); err != nil {
		t.Fatal(err)
	}
	full := &models.AgentTunnel{AgentID: "a1", TunnelProviderID: "tp1", ExternalID: "tid", Target: "tid.cfargotunnel.com",
		Token: "connector-token-not-real", Status: models.AgentTunnelActive, Connections: 2}

	if err := d.UpsertAgentTunnel(full); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AssignAgentTunnel("a1", "tp1"); err != nil {
		t.Fatal(err)
	}
	kept, err := d.ReleaseAgentTunnel("a1")
	if err != nil || !kept {
		t.Fatalf("tunnel edge: kept = %v, err = %v", kept, err)
	}
	got, err := d.GetAgentTunnel("a1")
	if err != nil {
		t.Fatal(err)
	}
	if got.ExternalID != "" || got.Target != "" || got.Token != "" || got.Status != models.AgentTunnelPending ||
		got.Connections != 0 || got.TunnelProviderID != "tp1" {
		t.Fatalf("reset row = %+v", got)
	}

	if err := d.SetAgentDNSMode("a1", models.DNSModeStatic); err != nil {
		t.Fatal(err)
	}
	if kept, err := d.ReleaseAgentTunnel("a1"); err != nil || kept {
		t.Fatalf("left: kept = %v, err = %v", kept, err)
	}
	if _, err := d.GetAgentTunnel("a1"); !errors.Is(err, ErrAgentTunnelNotFound) {
		t.Fatalf("row kept after leaving: %v", err)
	}
	if _, err := d.ReleaseAgentTunnel("a1"); !errors.Is(err, ErrAgentTunnelNotFound) {
		t.Fatalf("second release: %v", err)
	}
}

// TestUpdateTunnelProviderUnused: the conditional update refuses while an
// agent tunnel uses the access and writes once none does.
func TestUpdateTunnelProviderUnused(t *testing.T) {
	d := testDB(t)
	if err := d.CreateAgent(&models.Agent{ID: "a1", Name: "A", FQDN: "a.example.com", DNSMode: models.DNSModeStatic}); err != nil {
		t.Fatal(err)
	}
	p := &models.TunnelProvider{ID: "tp1", Type: "cloudflare", Name: "CF", Config: `{"account_id":"old"}`}
	if err := d.CreateTunnelProvider(p); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AssignAgentTunnel("a1", "tp1"); err != nil {
		t.Fatal(err)
	}
	p.Config = `{"account_id":"new"}`
	if err := d.UpdateTunnelProviderUnused(p); !errors.Is(err, ErrTunnelProviderInUse) {
		t.Fatalf("in use: %v", err)
	}
	if got, _ := d.GetTunnelProvider("tp1"); got.Config != `{"account_id":"old"}` {
		t.Fatalf("config written while in use: %s", got.Config)
	}
	if err := d.DeleteAgentTunnel("a1"); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateTunnelProviderUnused(p); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetTunnelProvider("tp1"); got.Config != `{"account_id":"new"}` {
		t.Fatalf("config = %s", got.Config)
	}
	if err := d.UpdateTunnelProviderUnused(&models.TunnelProvider{ID: "nope", Config: `{}`}); !errors.Is(err, ErrTunnelProviderNotFound) {
		t.Fatalf("missing: %v", err)
	}
}
