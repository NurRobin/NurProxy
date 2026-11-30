package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestCreateZonesBatch_reconnectDoesNotDuplicate checks that connecting the
// same account again (the setup wizard after a reload) reuses the zones it
// already has, also when the second request names a new provider row.
func TestCreateZonesBatch_reconnectDoesNotDuplicate(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	for _, id := range []string{"prov-1", "prov-2"} {
		if err := database.CreateProvider(&models.Provider{ID: id, Type: "cloudflare", Name: "cf", Config: `{"api_token":"x"}`}); err != nil {
			t.Fatal(err)
		}
	}

	type zoneResp struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Existing bool   `json:"existing"`
	}
	batch := func(provider string, zones ...map[string]string) []zoneResp {
		t.Helper()
		w := doRequest(t, handler, http.MethodPost, "/api/v1/zones/batch", map[string]any{"provider_id": provider, "zones": zones}, cookie)
		if w.Code != http.StatusCreated {
			t.Fatalf("batch = %d %s", w.Code, w.Body.String())
		}
		var out []zoneResp
		if err := json.NewDecoder(w.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	a := map[string]string{"external_id": "ext-a", "name": "a.example"}
	b := map[string]string{"external_id": "ext-b", "name": "b.example"}

	first := batch("prov-1", a)
	if len(first) != 1 || first[0].Existing {
		t.Fatalf("first connect = %+v", first)
	}

	tests := []struct {
		name         string
		provider     string
		zones        []map[string]string
		wantExisting []bool
	}{
		{"same provider again", "prov-1", []map[string]string{a}, []bool{true}},
		{"second provider row, same zone", "prov-2", []map[string]string{a}, []bool{true}},
		{"one known, one new", "prov-1", []map[string]string{a, b}, []bool{true, false}},
		{"new zone repeated", "prov-1", []map[string]string{b}, []bool{true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := batch(tc.provider, tc.zones...)
			if len(got) != len(tc.wantExisting) {
				t.Fatalf("got %d zones, want %d", len(got), len(tc.wantExisting))
			}
			for i, z := range got {
				if z.Existing != tc.wantExisting[i] {
					t.Errorf("zone %s existing = %v, want %v", z.Name, z.Existing, tc.wantExisting[i])
				}
				if z.Name == "a.example" && z.ID != first[0].ID {
					t.Errorf("a.example id = %s, want the first one %s", z.ID, first[0].ID)
				}
			}
		})
	}

	all, err := database.ListZones()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("have %d zones after reconnects, want 2: %+v", len(all), all)
	}
}

// TestCreateZone_existingUnderAnotherProviderNamesTheOwner: a zone that is
// already connected through another provider is not moved to the requested
// one; the answer must say which provider owns it instead of a bare "existing".
func TestCreateZone_existingUnderAnotherProviderNamesTheOwner(t *testing.T) {
	type zoneResp struct {
		Existing     bool   `json:"existing"`
		ProviderID   string `json:"provider_id"`
		ProviderName string `json:"provider_name"`
	}
	tests := []struct {
		name      string
		batch     bool
		provider  string
		wantOwner string // provider_id in the answer; "" = not named
		wantName  string
	}{
		{"single, same provider", false, "prov-1", "", ""},
		{"single, other provider", false, "prov-2", "prov-1", "old token"},
		{"batch, same provider", true, "prov-1", "", ""},
		{"batch, other provider", true, "prov-2", "prov-1", "old token"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			for id, name := range map[string]string{"prov-1": "old token", "prov-2": "new token"} {
				if err := database.CreateProvider(&models.Provider{ID: id, Type: "cloudflare", Name: name, Config: `{"api_token":"x"}`}); err != nil {
					t.Fatal(err)
				}
			}
			if err := database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-1", ExternalID: "ext-a", Name: "a.example"}); err != nil {
				t.Fatal(err)
			}

			var got zoneResp
			if tc.batch {
				w := doRequest(t, handler, http.MethodPost, "/api/v1/zones/batch", map[string]any{
					"provider_id": tc.provider,
					"zones":       []map[string]string{{"external_id": "ext-a", "name": "a.example"}},
				}, cookie)
				var list []zoneResp
				if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 {
					t.Fatalf("batch = %d %s", w.Code, w.Body.String())
				}
				got = list[0]
			} else {
				w := doRequest(t, handler, http.MethodPost, "/api/v1/zones", map[string]string{
					"provider_id": tc.provider, "external_id": "ext-a", "name": "a.example",
				}, cookie)
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
					t.Fatalf("create = %d %s", w.Code, w.Body.String())
				}
			}
			if !got.Existing || got.ProviderID != tc.wantOwner || got.ProviderName != tc.wantName {
				t.Fatalf("answer = %+v, want existing with owner %q (%q)", got, tc.wantOwner, tc.wantName)
			}
			zones, err := database.ListZonesByProvider("prov-2")
			if err != nil || len(zones) != 0 {
				t.Fatalf("prov-2 zones = %v (%v), want none", zones, err)
			}
		})
	}
}
