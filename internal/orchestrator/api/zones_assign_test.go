package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider"
	_ "github.com/NurRobin/NurProxy/internal/provider/cloudflare"
	_ "github.com/NurRobin/NurProxy/internal/provider/desec"
	_ "github.com/NurRobin/NurProxy/internal/provider/hetzner"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestCreateZone_sameNameAtAnotherProvider: most providers use the zone name
// as the zone's ID, so the same ID at another provider is another zone. Only
// where both rows mean the same zone does it stay with its first provider.
func TestCreateZone_sameNameAtAnotherProvider(t *testing.T) {
	type prov struct{ typ, config string }
	for _, tc := range []struct {
		name     string
		old, new prov
		zoneID   string
		moved    bool // the zone is added to the new provider
	}{
		{"another provider type", prov{"hetzner", `{"api_token":"a"}`}, prov{"desec", `{"token":"b"}`}, "example.net", true},
		{"another account", prov{"hetzner", `{"api_token":"a"}`}, prov{"hetzner", `{"api_token":"b"}`}, "example.net", true},
		{"the same account twice", prov{"hetzner", `{"api_token":"a"}`}, prov{"hetzner", `{"api_token":"a"}`}, "example.net", false},
		{"cloudflare with a new token", prov{"cloudflare", `{"api_token":"a"}`}, prov{"cloudflare", `{"api_token":"b"}`}, "0123abcd", false},
	} {
		for _, path := range []string{"/api/v1/zones", "/api/v1/zones/batch"} {
			t.Run(tc.name+" "+path, func(t *testing.T) {
				srv, database := testServer(t)
				h := srv.Handler()
				cookie := setupAdmin(t, h)
				for id, p := range map[string]prov{"old": tc.old, "new": tc.new} {
					if err := database.CreateProvider(&models.Provider{ID: id, Type: p.typ, Name: id, Config: p.config}); err != nil {
						t.Fatal(err)
					}
				}
				if err := database.CreateZone(&models.Zone{ID: "z", ProviderID: "old", ExternalID: tc.zoneID, Name: "example.net"}); err != nil {
					t.Fatal(err)
				}
				zone := map[string]any{"external_id": tc.zoneID, "name": "example.net"}
				body := map[string]any{"provider_id": "new", "external_id": tc.zoneID, "name": "example.net"}
				if strings.HasSuffix(path, "batch") {
					body = map[string]any{"provider_id": "new", "zones": []any{zone}}
				}
				w := doRequest(t, h, http.MethodPost, path, body, cookie)
				if w.Code >= 300 {
					t.Fatalf("create: %d %s", w.Code, w.Body.String())
				}
				if named := strings.Contains(w.Body.String(), `"provider_id":"old"`); named == tc.moved {
					t.Errorf("answer = %s, want it to name the old provider: %t", w.Body.String(), !tc.moved)
				}
				zones, err := database.ListZonesByProvider("new")
				if err != nil {
					t.Fatal(err)
				}
				if (len(zones) == 1) != tc.moved {
					t.Errorf("zones of the new provider = %+v, want added = %t", zones, tc.moved)
				}
			})
		}
	}
}

// TestCreateZone_resolvesMissingID: a zone named without its provider ID gets
// it from the provider's list; one that cannot be found is refused, since no
// DNS call for it could ever work.
func TestCreateZone_resolvesMissingID(t *testing.T) {
	listed := []provider.Zone{{ID: "id-1", Name: "one.example"}, {ID: "id-2", Name: "two.example"}, {ID: "id-3", Name: "two.example"}}
	for _, tc := range []struct {
		name     string
		zone     string
		listed   []provider.Zone
		dryRun   bool
		legacy   bool // the zone is already stored, without an ID
		wantCode int
		wantID   string
		wantMsg  string
	}{
		{name: "found", zone: "One.Example.", listed: listed, wantCode: http.StatusCreated, wantID: "id-1"},
		{name: "not in the account", zone: "other.example", listed: listed, wantCode: http.StatusBadRequest, wantMsg: "does not list"},
		{name: "name is not unique", zone: "two.example", listed: listed, wantCode: http.StatusBadRequest, wantMsg: "more than one"},
		{name: "listing fails", zone: "one.example", wantCode: http.StatusBadRequest, wantMsg: "external_id"},
		{name: "DNS dry-run needs none", zone: "one.example", dryRun: true, wantCode: http.StatusCreated},
		{name: "a stored zone without ID is repaired", zone: "one.example", listed: listed, legacy: true, wantCode: http.StatusOK, wantID: "id-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			srv.dnsDryRun = tc.dryRun
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			if err := database.CreateProvider(&models.Provider{ID: "prov", Type: listingStub.id, Name: "dns", Config: `{"server":"dns.invalid"}`}); err != nil {
				t.Fatal(err)
			}
			if tc.legacy {
				if err := database.CreateZone(&models.Zone{ID: "z", ProviderID: "prov", Name: tc.zone}); err != nil {
					t.Fatal(err)
				}
			}
			listingStub.reset()
			listingStub.listed = tc.listed
			defer listingStub.reset()

			w := doRequest(t, h, http.MethodPost, "/api/v1/zones", map[string]any{"provider_id": "prov", "name": tc.zone}, cookie)
			if w.Code != tc.wantCode || !strings.Contains(w.Body.String(), tc.wantMsg) {
				t.Fatalf("create: %d %s, want %d with %q", w.Code, w.Body.String(), tc.wantCode, tc.wantMsg)
			}
			zones, err := database.ListZones()
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantCode >= 400 {
				if len(zones) != 0 {
					t.Errorf("a refused create stored %+v", zones)
				}
				return
			}
			if len(zones) != 1 || zones[0].ExternalID != tc.wantID {
				t.Errorf("zones = %+v, want one with ID %q", zones, tc.wantID)
			}
		})
	}
}
