package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/orchestrator/reconciler"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// fakeChecker stands in for api.Server: it refuses what the route rules
// refuse on a tunnel edge, refuses the zone when zoneErr is set and a zone
// check is asked for, and records the zoneCheck of every call.
type fakeChecker struct {
	d          *db.DB
	zoneErr    error
	zoneChecks []bool
}

func (f *fakeChecker) CheckDomain(_ context.Context, dom *models.Domain, zoneCheck bool) ([]string, error) {
	f.zoneChecks = append(f.zoneChecks, zoneCheck)
	if tunnelAgentOfServer(f.d, dom.ServerID) == "" {
		return nil, nil
	}
	if code, reason := reconciler.TunnelRouteRefusal(dom); code != "" {
		return nil, errors.New(reason + " (" + code + ")")
	}
	if zoneCheck && f.zoneErr != nil {
		return nil, f.zoneErr
	}
	if strings.Contains(dom.Subdomain, ".") {
		return []string{"multi-level hint"}, nil
	}
	return nil, nil
}

// toolErrorText calls a tool that must fail and returns its error text.
func toolErrorText(t *testing.T, h *Handler, name string, args any) string {
	t.Helper()
	_, resp := rpc(t, h, testKey, "tools/call", map[string]any{"name": name, "arguments": args})
	res, _ := resp.Result.(map[string]any)
	if isErr, _ := res["isError"].(bool); !isErr {
		t.Fatalf("%s %v succeeded, want an error", name, args)
	}
	content, _ := res["content"].([]any)
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	return text
}

// tunnelSeed is seed plus a tunnel edge agent-t with server srv-t that
// serves the zone.
func tunnelSeed(t *testing.T, d *db.DB) (zoneID, serverID string) {
	t.Helper()
	zoneID, serverID, _ = seed(t, d)
	if err := d.CreateAgent(&models.Agent{ID: "agent-t", Name: "T", FQDN: "edge-t.example.com", Status: models.AgentStatusAdopted, DNSMode: models.DNSModeTunnel}); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateServer(&models.Server{ID: "srv-t", AgentID: "agent-t", Name: "T", Address: "10.0.0.7"}); err != nil {
		t.Fatal(err)
	}
	if err := d.AddAgentZone("agent-t", zoneID); err != nil {
		t.Fatal(err)
	}
	return zoneID, serverID
}

// TestDomainToolsTunnelChecks: create_domain and update_domain run the
// tunnel check on a tunnel edge like the REST API, with a zone check only
// when the name, zone or agent changes; anchored agents are unaffected.
func TestDomainToolsTunnelChecks(t *testing.T) {
	h, d := testHandler(t)
	enable(t, d)
	zoneID, anchored := tunnelSeed(t, d)
	fc := &fakeChecker{d: d}
	h.SetDomainChecker(fc)

	if text := toolErrorText(t, h, "create_domain", map[string]any{
		"subdomain": "*", "zone_id": zoneID, "server_id": "srv-t", "port": 80,
	}); !strings.Contains(text, reconciler.TunnelRefusalWildcard) {
		t.Fatalf("wildcard: %s", text)
	}
	if text := toolErrorText(t, h, "create_domain", map[string]any{
		"subdomain": "plain", "zone_id": zoneID, "server_id": "srv-t", "port": 80, "ssl_mode": "off", "force_https": true,
	}); !strings.Contains(text, reconciler.TunnelRefusalForceHTTPSNoTLS) {
		t.Fatalf("force https without tls: %s", text)
	}
	fc.zoneErr = errors.New("zone not in the tunnel's account (tunnel_zone_not_in_account)")
	if text := toolErrorText(t, h, "create_domain", map[string]any{
		"subdomain": "web", "zone_id": zoneID, "server_id": "srv-t", "port": 80,
	}); !strings.Contains(text, "tunnel_zone_not_in_account") {
		t.Fatalf("zone check: %s", text)
	}
	fc.zoneErr = nil
	if doms, _ := d.ListDomains(db.DomainFilter{}); len(doms) != 0 {
		t.Fatalf("refused domains were stored: %+v", doms)
	}

	var created struct {
		models.Domain
		Warnings []string `json:"warnings"`
	}
	if isErr := callTool(t, h, "create_domain", map[string]any{
		"subdomain": "a.b", "zone_id": zoneID, "server_id": "srv-t", "port": 80,
	}, &created); isErr || len(created.Warnings) != 1 || created.Warnings[0] != "multi-level hint" {
		t.Fatalf("multi-level: %+v (isError %v)", created, isErr)
	}

	// An anchored agent's domain needs none of this.
	var plain models.Domain
	if isErr := callTool(t, h, "create_domain", map[string]any{
		"subdomain": "*", "zone_id": zoneID, "server_id": anchored, "port": 80, "ssl_mode": "off", "force_https": true,
	}, &plain); isErr {
		t.Fatal("anchored wildcard refused")
	}

	// Updates: settings that break the tunnel are refused and not stored.
	fc.zoneChecks = nil
	if text := toolErrorText(t, h, "update_domain", map[string]any{
		"id": created.ID, "ssl_mode": "off", "force_https": true,
	}); !strings.Contains(text, reconciler.TunnelRefusalForceHTTPSNoTLS) {
		t.Fatalf("update force https: %s", text)
	}
	if got, _ := d.GetDomain(created.ID); got.SSLMode == models.SSLModeOff || got.ForceHTTPS {
		t.Fatalf("refused update was stored: %+v", got)
	}
	if text := toolErrorText(t, h, "update_domain", map[string]any{
		"id": created.ID, "subdomain": "*",
	}); !strings.Contains(text, reconciler.TunnelRefusalWildcard) {
		t.Fatalf("update wildcard: %s", text)
	}
	// Moving the anchored wildcard onto the tunnel edge is refused too.
	if text := toolErrorText(t, h, "update_domain", map[string]any{
		"id": plain.ID, "server_id": "srv-t",
	}); !strings.Contains(text, reconciler.TunnelRefusalWildcard) {
		t.Fatalf("move wildcard: %s", text)
	}
	if got, _ := d.GetDomain(plain.ID); got.ServerID != anchored {
		t.Fatalf("refused move was stored: server %s", got.ServerID)
	}
	if want := []bool{false, true, true}; len(fc.zoneChecks) != 3 || fc.zoneChecks[0] != want[0] || fc.zoneChecks[1] != want[1] || fc.zoneChecks[2] != want[2] {
		t.Fatalf("zoneChecks = %v, want %v", fc.zoneChecks, want)
	}
	if isErr := callTool(t, h, "update_domain", map[string]any{"id": created.ID, "port": 8081}, nil); isErr {
		t.Fatal("harmless update on the tunnel edge refused")
	}
	if isErr := callTool(t, h, "update_domain", map[string]any{"id": plain.ID, "port": 8081}, nil); isErr {
		t.Fatal("update on the anchored agent refused")
	}
}

// TestDomainToolsTunnelNoChecker: without a checker the tools refuse domains
// on tunnel edges instead of skipping the check.
func TestDomainToolsTunnelNoChecker(t *testing.T) {
	h, d := testHandler(t)
	enable(t, d)
	zoneID, anchored := tunnelSeed(t, d)

	if text := toolErrorText(t, h, "create_domain", map[string]any{
		"subdomain": "web", "zone_id": zoneID, "server_id": "srv-t", "port": 80,
	}); !strings.Contains(text, "tunnel edge") {
		t.Fatalf("create: %s", text)
	}
	var dom models.Domain
	if isErr := callTool(t, h, "create_domain", map[string]any{
		"subdomain": "web", "zone_id": zoneID, "server_id": anchored, "port": 80,
	}, &dom); isErr {
		t.Fatal("anchored domain refused")
	}
	if text := toolErrorText(t, h, "update_domain", map[string]any{
		"id": dom.ID, "server_id": "srv-t",
	}); !strings.Contains(text, "tunnel edge") {
		t.Fatalf("move: %s", text)
	}
	if isErr := callTool(t, h, "update_domain", map[string]any{"id": dom.ID, "port": 8081}, nil); isErr {
		t.Fatal("anchored update refused")
	}
}

// TestSetDomainBackupsTunnel: backups that involve a tunnel edge, as primary
// or as backup, are refused like in the REST API; clearing them still works.
func TestSetDomainBackupsTunnel(t *testing.T) {
	h, d := testHandler(t)
	enable(t, d)
	zoneID, anchored := tunnelSeed(t, d)
	h.SetDomainChecker(&fakeChecker{d: d})

	var onAnchor, onTunnel models.Domain
	if isErr := callTool(t, h, "create_domain", map[string]any{"subdomain": "a", "zone_id": zoneID, "server_id": anchored, "port": 80}, &onAnchor); isErr {
		t.Fatal("create a")
	}
	if isErr := callTool(t, h, "create_domain", map[string]any{"subdomain": "t", "zone_id": zoneID, "server_id": "srv-t", "port": 80}, &onTunnel); isErr {
		t.Fatal("create t")
	}
	if text := toolErrorText(t, h, "set_domain_backups", map[string]any{"id": onAnchor.ID, "server_ids": []string{"srv-t"}}); !strings.Contains(text, "tunnel_failover_unsupported") {
		t.Fatalf("tunnel backup: %s", text)
	}
	if text := toolErrorText(t, h, "set_domain_backups", map[string]any{"id": onTunnel.ID, "server_ids": []string{anchored}}); !strings.Contains(text, "tunnel_failover_unsupported") {
		t.Fatalf("tunnel primary: %s", text)
	}
	if backups, _ := d.ListDomainBackups(onAnchor.ID); len(backups) != 0 {
		t.Fatalf("refused backups stored: %v", backups)
	}
	if isErr := callTool(t, h, "set_domain_backups", map[string]any{"id": onTunnel.ID, "server_ids": []string{}}, nil); isErr {
		t.Fatal("clearing backups refused")
	}
}
