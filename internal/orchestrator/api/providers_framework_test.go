package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	_ "github.com/NurRobin/NurProxy/internal/provider/cloudflare" // registers "cloudflare"
	"github.com/NurRobin/NurProxy/internal/provider/fakedns"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestProviderTypes(t *testing.T) {
	fakedns.Register()
	srv, _ := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	w := doRequest(t, handler, http.MethodGet, "/api/v1/providers/types", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	var types []struct {
		ID           string `json:"id"`
		ListsZones   bool   `json:"lists_zones"`
		ApexCNAME    bool   `json:"apex_cname"`
		ConfigFields []struct {
			Key    string `json:"key"`
			Secret bool   `json:"secret"`
		} `json:"config_fields"`
		Permissions  []string        `json:"permissions"`
		ConfigSchema json.RawMessage `json:"config_schema"`
	}
	if err := json.NewDecoder(w.Body).Decode(&types); err != nil {
		t.Fatal(err)
	}
	byID := map[string]int{}
	for i, ty := range types {
		byID[ty.ID] = i
		if len(ty.ConfigFields) == 0 || len(ty.Permissions) == 0 || !json.Valid(ty.ConfigSchema) {
			t.Errorf("%s: fields %d, permissions %d, schema %s", ty.ID, len(ty.ConfigFields), len(ty.Permissions), ty.ConfigSchema)
		}
	}
	tests := []struct {
		id               string
		listsZones, apex bool
		secretKey        string
	}{
		{"cloudflare", true, true, "api_token"},
		{fakedns.ID, false, false, "secret"},
	}
	for _, tc := range tests {
		i, ok := byID[tc.id]
		if !ok {
			t.Fatalf("type %s missing from %v", tc.id, byID)
		}
		ty := types[i]
		if ty.ListsZones != tc.listsZones || ty.ApexCNAME != tc.apex {
			t.Errorf("%s: lists_zones=%v apex_cname=%v", tc.id, ty.ListsZones, ty.ApexCNAME)
		}
		found := false
		for _, f := range ty.ConfigFields {
			if f.Key == tc.secretKey {
				found = f.Secret
			}
		}
		if !found {
			t.Errorf("%s: %s not declared secret", tc.id, tc.secretKey)
		}
	}
}

// apexFixture seeds a Cloudflare zone, a zone on the fake provider (no CNAME
// at the apex), a server and a server on a tunnel edge.
func apexFixture(t *testing.T, database *db.DB) {
	t.Helper()
	fakedns.Register()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(database.CreateProvider(&models.Provider{ID: "prov-cf", Type: "cloudflare", Name: "CF", Config: `{"api_token":"x"}`}))
	must(database.CreateProvider(&models.Provider{ID: "prov-fake", Type: fakedns.ID, Name: "Fake", Config: `{"server":"ns:53","key_name":"k","secret":"s"}`}))
	must(database.CreateZone(&models.Zone{ID: "zone-cf", ProviderID: "prov-cf", ExternalID: "e1", Name: "example.com"}))
	must(database.CreateZone(&models.Zone{ID: "zone-fake", ProviderID: "prov-fake", ExternalID: "fake.test", Name: "fake.test"}))
	must(database.CreateAgent(&models.Agent{ID: "agent-1", Name: "A", FQDN: "agent.example.com", DNSMode: models.DNSModeStatic, Status: models.AgentStatusAdopted}))
	must(database.CreateServer(&models.Server{ID: "srv-1", AgentID: "agent-1", Name: "B", Address: "10.0.0.1"}))
	must(database.CreateAgent(&models.Agent{ID: "agent-t", Name: "Edge", FQDN: "edge.example.com", DNSMode: models.DNSModeTunnel, Status: models.AgentStatusAdopted}))
	must(database.CreateServer(&models.Server{ID: "srv-t", AgentID: "agent-t", Name: "T", Address: "10.0.0.2"}))
}

func TestDomainApex(t *testing.T) {
	tests := []struct {
		name      string
		zone, sub string
		server    string
		certOnly  bool
		wantCode  int
	}{
		{"apex on cloudflare", "zone-cf", "@", "srv-1", false, http.StatusCreated},
		// It gets A/AAAA records with the agent's addresses (REQ-778).
		{"apex without flattening", "zone-fake", "@", "srv-1", false, http.StatusCreated},
		{"apex without flattening on a tunnel edge", "zone-fake", "@", "srv-t", false, http.StatusBadRequest},
		{"apex cert-only without flattening", "zone-fake", "@", "srv-1", true, http.StatusCreated},
		{"subdomain without flattening", "zone-fake", "www", "srv-1", false, http.StatusCreated},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			apexFixture(t, database)

			w := doRequest(t, handler, http.MethodPost, "/api/v1/domains", map[string]any{
				"subdomain": tc.sub, "zone_id": tc.zone, "server_id": tc.server, "port": 8080, "cert_only": tc.certOnly,
			}, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantCode, w.Body.String())
			}
			if w.Code == http.StatusBadRequest && !strings.Contains(w.Body.String(), "zone apex") {
				t.Fatalf("refused for another reason: %s", w.Body.String())
			}
		})
	}

	for _, tc := range []struct {
		name, server string
		wantCode     int
	}{
		{"rename onto apex", "srv-1", http.StatusOK},
		{"rename onto apex and move to a tunnel edge", "srv-t", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			apexFixture(t, database)
			w := doRequest(t, handler, http.MethodPost, "/api/v1/domains", map[string]any{
				"subdomain": "www", "zone_id": "zone-fake", "server_id": "srv-1", "port": 8080,
			}, cookie)
			if w.Code != http.StatusCreated {
				t.Fatalf("create = %d: %s", w.Code, w.Body.String())
			}
			var dom models.Domain
			if err := json.NewDecoder(w.Body).Decode(&dom); err != nil {
				t.Fatal(err)
			}
			w = doRequest(t, handler, http.MethodPut, "/api/v1/domains/"+strconv.FormatInt(dom.ID, 10), map[string]any{"subdomain": "@", "server_id": tc.server}, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("rename = %d, want %d: %s", w.Code, tc.wantCode, w.Body.String())
			}
			if w.Code == http.StatusBadRequest && !strings.Contains(w.Body.String(), "zone apex") {
				t.Fatalf("rename refused for another reason: %s", w.Body.String())
			}
		})
	}
}

func TestManualZones(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		zone     map[string]string
		wantCode int
		wantName string
		wantExt  string
	}{
		{"normalised", "prov-fake", map[string]string{"name": " Example.ORG. "}, http.StatusCreated, "example.org", "example.org"},
		{"typed id ignored", "prov-fake", map[string]string{"name": "b.example", "external_id": "other"}, http.StatusCreated, "b.example", "b.example"},
		{"wildcard", "prov-fake", map[string]string{"name": "*.example.org"}, http.StatusBadRequest, "", ""},
		{"single label", "prov-fake", map[string]string{"name": "localhost"}, http.StatusBadRequest, "", ""},
		{"invalid label", "prov-fake", map[string]string{"name": "bad_label!.org"}, http.StatusBadRequest, "", ""},
		{"listing provider unchanged", "prov-cf", map[string]string{"name": "c.example", "external_id": "cf-id"}, http.StatusCreated, "c.example", "cf-id"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			apexFixture(t, database)

			w := doRequest(t, handler, http.MethodPost, "/api/v1/zones/batch", map[string]any{
				"provider_id": tc.provider, "zones": []map[string]string{tc.zone},
			}, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantCode, w.Body.String())
			}
			if w.Code != http.StatusCreated {
				return
			}
			zones, err := database.ListZones()
			if err != nil {
				t.Fatal(err)
			}
			for _, z := range zones {
				if z.Name == tc.wantName {
					if z.ExternalID != tc.wantExt {
						t.Errorf("external id = %q, want %q", z.ExternalID, tc.wantExt)
					}
					return
				}
			}
			t.Errorf("zone %q not stored", tc.wantName)
		})
	}
}

func TestProviderConfigFields(t *testing.T) {
	fakedns.Register()
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	w := doRequest(t, handler, http.MethodPost, "/api/v1/providers", map[string]any{
		"type": fakedns.ID, "name": "Fake", "config": map[string]string{"server": "ns:53", "key_name": "k"},
	}, cookie)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing secret = %d, want 400", w.Code)
	}
	var missing map[string]string
	_ = json.NewDecoder(w.Body).Decode(&missing)
	if missing["config_field"] != "secret" {
		t.Errorf("config_field = %q, want secret", missing["config_field"])
	}

	w = doRequest(t, handler, http.MethodPost, "/api/v1/providers", map[string]any{
		"type": fakedns.ID, "name": "Fake", "config": map[string]string{"server": "ns:53", "key_name": "k", "secret": "s3cret"},
	}, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", w.Code, w.Body.String())
	}
	var created struct{ ID string }
	_ = json.NewDecoder(w.Body).Decode(&created)

	// An edit that leaves the secret empty keeps the stored one.
	w = doRequest(t, handler, http.MethodPut, "/api/v1/providers/"+created.ID, map[string]any{
		"config": map[string]string{"server": "ns2:53", "key_name": "k", "secret": ""},
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("update = %d: %s", w.Code, w.Body.String())
	}
	stored, err := database.GetProvider(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]string
	if err := json.Unmarshal([]byte(stored.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["secret"] != "s3cret" || cfg["server"] != "ns2:53" {
		t.Errorf("stored config = %v", cfg)
	}

	w = doRequest(t, handler, http.MethodGet, "/api/v1/providers/"+created.ID, nil, cookie)
	var got struct {
		Config       string         `json:"config"`
		PublicConfig map[string]any `json:"public_config"`
	}
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Config != "" || got.PublicConfig["secret"] != nil || got.PublicConfig["server"] != "ns2:53" {
		t.Errorf("GET leaks or misses config: %+v", got)
	}

	w = doRequest(t, handler, http.MethodPost, "/api/v1/providers/test", map[string]any{
		"type": fakedns.ID, "config": map[string]string{"server": "ns:53", "key_name": "k", "secret": "s"},
	}, cookie)
	var test map[string]any
	_ = json.NewDecoder(w.Body).Decode(&test)
	if test["valid"] != true || test["lists_zones"] != false {
		t.Errorf("test = %v", test)
	}
}
