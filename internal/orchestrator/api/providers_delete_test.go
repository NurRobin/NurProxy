package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestProviderDelete_withZones(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	mustOK := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	mustOK(database.CreateProvider(&models.Provider{ID: "prov-z", Type: "cloudflare", Name: "CF", Config: `{"api_token":"t"}`}))
	mustOK(database.CreateZone(&models.Zone{ID: "zone-empty", ProviderID: "prov-z", Name: "empty.test"}))
	mustOK(database.CreateZone(&models.Zone{ID: "zone-used", ProviderID: "prov-z", Name: "used.test"}))
	mustOK(database.CreateAgent(&models.Agent{ID: "agent-1", Name: "edge1", FQDN: "edge1.used.test", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}))
	mustOK(database.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "nas", Address: "10.0.0.1"}))
	d := &models.Domain{Subdomain: "app", ZoneID: "zone-used", ServerID: "srv-1", Port: 80}
	mustOK(database.CreateDomain(d))

	// A zone with domains blocks even with_zones, and says which one.
	w := doRequest(t, handler, http.MethodDelete, "/api/v1/providers/prov-z?with_zones=true", nil, cookie)
	if w.Code != http.StatusConflict {
		t.Fatalf("with used zone: %d %s, want 409", w.Code, w.Body.String())
	}
	var body struct {
		Zones            []string `json:"zones"`
		ZonesWithDomains []string `json:"zones_with_domains"`
	}
	_ = json.NewDecoder(w.Body).Decode(&body)
	if len(body.Zones) != 2 || len(body.ZonesWithDomains) != 1 || body.ZonesWithDomains[0] != "used.test" {
		t.Errorf("409 body = %+v", body)
	}
	if _, err := database.GetZone("zone-empty"); err != nil {
		t.Errorf("refused delete removed a zone: %v", err)
	}

	// Without domains, with_zones removes the zones and the provider.
	mustOK(database.DeleteDomain(d.ID))
	w = doRequest(t, handler, http.MethodDelete, "/api/v1/providers/prov-z?with_zones=true", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("with empty zones: %d %s", w.Code, w.Body.String())
	}
	if zs, _ := database.ListZonesByProvider("prov-z"); len(zs) != 0 {
		t.Errorf("zones left: %+v", zs)
	}
	if _, err := database.GetProvider("prov-z"); err == nil {
		t.Error("provider still there")
	}
}
