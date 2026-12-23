package mcp

import (
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// set_domain_maintenance goes through the same checks as the REST API and
// audits the change as an MCP action.
func TestSetDomainMaintenanceTool(t *testing.T) {
	h, d := testHandler(t)
	enable(t, d)
	zoneID, serverID, _ := seed(t, d)
	dom := &models.Domain{Subdomain: "app", ZoneID: zoneID, ServerID: serverID, Port: 8080, SSLMode: models.SSLModeAuto, Status: models.DomainStatusActive}
	if err := d.CreateDomain(dom); err != nil {
		t.Fatal(err)
	}

	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	var out struct {
		Maintenance models.DomainMaintenance `json:"maintenance"`
		Active      bool                     `json:"active"`
		OwnPage     bool                     `json:"own_page"`
	}
	if callTool(t, h, "set_domain_maintenance", map[string]any{"id": dom.ID, "enabled": true, "until": until, "allow": []string{"192.0.2.1"}}, &out) {
		t.Fatal("set_domain_maintenance failed")
	}
	if !out.Active || !out.Maintenance.Enabled || out.Maintenance.Until == nil || out.OwnPage || len(out.Maintenance.Allow) != 1 {
		t.Fatalf("result = %+v", out)
	}
	got, _ := d.GetDomain(dom.ID)
	if !got.Maintenance.Enabled {
		t.Fatal("maintenance not stored")
	}

	for name, args := range map[string]map[string]any{
		"bad allow entry": {"allow": []string{"nope"}},
		"past end time":   {"until": "2000-01-01T00:00:00Z"},
	} {
		args["id"] = dom.ID
		if !callTool(t, h, "set_domain_maintenance", args, nil) {
			t.Errorf("%s accepted", name)
		}
	}
	got, _ = d.GetDomain(dom.ID)
	if len(got.Maintenance.Allow) != 1 || got.Maintenance.Allow[0] != "192.0.2.1" {
		t.Fatalf("refused call changed the allow list: %+v", got.Maintenance)
	}
	if !callTool(t, h, "set_domain_maintenance", map[string]any{"id": 9999, "enabled": true}, nil) {
		t.Fatal("unknown domain accepted")
	}

	entries, _, err := d.QueryAuditLog(db.AuditFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		found = found || (e.Action == "maintenance_set" && e.Source == models.AuditSourceMCP && strings.Contains(e.Details, "→ on"))
	}
	if !found {
		t.Fatalf("no MCP maintenance_set audit: %+v", entries)
	}
}
