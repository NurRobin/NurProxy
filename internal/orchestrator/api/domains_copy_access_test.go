package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
)

// TestUpdateDomainBasicAuthFrom covers "copy access from domain": a
// basic_auth without a password plus basic_auth_from takes the other
// domain's stored hash, which never appears in a response.
func TestUpdateDomainBasicAuthFrom(t *testing.T) {
	cases := []struct {
		name string
		// srcAuth is the basic auth of the domain copied from.
		srcAuth   *models.BasicAuthConfig
		auth      map[string]any
		wantCode  int
		wantField string
		wantHash  string
	}{
		{
			name:     "password hash is copied",
			srcAuth:  &models.BasicAuthConfig{Username: "ops", Password: storedAccessHash},
			auth:     map[string]any{"username": "ops"},
			wantCode: http.StatusOK,
			wantHash: storedAccessHash,
		},
		{
			name:     "a typed password wins over the copy",
			srcAuth:  &models.BasicAuthConfig{Username: "ops", Password: storedAccessHash},
			auth:     map[string]any{"username": "ops", "password": "typed"},
			wantCode: http.StatusOK,
		},
		{
			name:      "source without a password is refused",
			auth:      map[string]any{"username": "ops"},
			wantCode:  http.StatusBadRequest,
			wantField: "basic_auth.password",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			handler := srv.Handler()
			cookie := setupAdmin(t, handler)
			domainID, _ := seedDomainTopology(t, srv, cookie)

			w := doRequest(t, handler, http.MethodPost, "/api/v1/domains", map[string]any{
				"subdomain": "source", "zone_id": "zone-1", "server_id": "srv-1", "port": 8081,
			}, cookie)
			if w.Code != http.StatusCreated {
				t.Fatalf("create source: %d: %s", w.Code, w.Body.String())
			}
			var src models.Domain
			if err := json.NewDecoder(w.Body).Decode(&src); err != nil {
				t.Fatal(err)
			}
			if tc.srcAuth != nil {
				stored, err := database.GetDomain(src.ID)
				if err != nil {
					t.Fatal(err)
				}
				stored.ProxyConfig.BasicAuth = tc.srcAuth
				if err := database.UpdateDomain(stored); err != nil {
					t.Fatal(err)
				}
			}

			w = doRequest(t, handler, http.MethodPut, "/api/v1/domains/"+strconv.FormatInt(domainID, 10), map[string]any{
				"proxy_config":    map[string]any{"basic_auth": tc.auth},
				"basic_auth_from": src.ID,
			}, cookie)
			if w.Code != tc.wantCode {
				t.Fatalf("PUT: %d, want %d: %s", w.Code, tc.wantCode, w.Body.String())
			}
			if tc.wantField != "" {
				var body map[string]string
				_ = json.Unmarshal(w.Body.Bytes(), &body)
				if body["field"] != tc.wantField {
					t.Fatalf("field = %q, want %q", body["field"], tc.wantField)
				}
				return
			}
			if got := w.Body.String(); strings.Contains(got, "$2a$") {
				t.Fatalf("response carries a hash: %s", got)
			}
			dom, err := database.GetDomain(domainID)
			if err != nil || dom.ProxyConfig.BasicAuth == nil {
				t.Fatalf("stored auth = %+v, err=%v", dom, err)
			}
			if tc.wantHash != "" && dom.ProxyConfig.BasicAuth.Password != tc.wantHash {
				t.Fatalf("hash = %q, want %q", dom.ProxyConfig.BasicAuth.Password, tc.wantHash)
			}
			if tc.wantHash == "" && dom.ProxyConfig.BasicAuth.Password == storedAccessHash {
				t.Fatal("typed password was replaced by the copied hash")
			}
		})
	}
}

// A rename onto a name another domain of the zone already has is a 409, and
// the domain keeps its name.
func TestUpdateDomainRenameConflict(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	domainID, _ := seedDomainTopology(t, srv, cookie)
	w := doRequest(t, handler, http.MethodPost, "/api/v1/domains", map[string]any{
		"subdomain": "taken", "zone_id": "zone-1", "server_id": "srv-1", "port": 8081,
	}, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d: %s", w.Code, w.Body.String())
	}
	for _, name := range []string{"taken", "TAKEN"} {
		w = doRequest(t, handler, http.MethodPut, "/api/v1/domains/"+strconv.FormatInt(domainID, 10),
			map[string]any{"subdomain": name}, cookie)
		if w.Code != http.StatusConflict {
			t.Fatalf("rename to %q: %d, want 409: %s", name, w.Code, w.Body.String())
		}
	}
	dom, err := database.GetDomain(domainID)
	if err != nil || dom.Subdomain != "health" {
		t.Fatalf("domain after refused rename = %+v, err=%v", dom, err)
	}
}
