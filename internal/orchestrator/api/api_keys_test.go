package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/auth"
)

func TestNamedAPIKeys_Lifecycle(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)

	// Legacy endpoint mints "default".
	w := doRequest(t, h, http.MethodPost, "/api/v1/api-key", nil, cookie)
	var legacy map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &legacy)
	defaultKey := legacy["api_key"]
	if w.Code != http.StatusCreated || !strings.HasPrefix(defaultKey, "np_ak_") {
		t.Fatalf("legacy create = %d %s", w.Code, w.Body.String())
	}

	w = doRequest(t, h, http.MethodPost, "/api/v1/api-keys", map[string]string{"name": "  ci  "}, cookie)
	var created struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		Hint   string `json:"hint"`
		APIKey string `json:"api_key"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if w.Code != http.StatusCreated || created.Name != "ci" || created.APIKey == "" || created.Hint == "" {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}

	// Both keys work; the actor names the key.
	for _, key := range []string{defaultKey, created.APIKey} {
		if w := doRequestWithAuth(t, h, http.MethodGet, "/api/v1/providers", nil, key); w.Code != http.StatusOK {
			t.Fatalf("key %s… = %d", key[:8], w.Code)
		}
	}

	w = doRequest(t, h, http.MethodGet, "/api/v1/api-keys", nil, cookie)
	var keys []db.APIKey
	_ = json.Unmarshal(w.Body.Bytes(), &keys)
	if len(keys) != 2 || keys[0].Name != "default" || keys[1].Name != "ci" {
		t.Fatalf("list = %s", w.Body.String())
	}
	if keys[1].LastUsedAt == nil {
		t.Fatal("ci key has no last use after a request")
	}
	if strings.Contains(w.Body.String(), created.APIKey) || strings.Contains(w.Body.String(), auth.HashToken(created.APIKey)) {
		t.Fatal("list leaks the key or its hash")
	}

	// Revoking "ci" leaves "default" working.
	if w := doRequest(t, h, http.MethodDelete, fmt.Sprintf("/api/v1/api-keys/%d", created.ID), nil, cookie); w.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", w.Code, w.Body.String())
	}
	if w := doRequestWithAuth(t, h, http.MethodGet, "/api/v1/providers", nil, created.APIKey); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key = %d, want 401", w.Code)
	}
	if w := doRequestWithAuth(t, h, http.MethodGet, "/api/v1/providers", nil, defaultKey); w.Code != http.StatusOK {
		t.Fatalf("default key after revoking ci = %d", w.Code)
	}

	entries, _, err := database.ListAuditLog(50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, e := range entries {
		if e.Action == "generate_api_key" || e.Action == "revoke_api_key" {
			seen = append(seen, e.Action+" "+e.Details)
		}
	}
	for _, want := range []string{"generate_api_key name: default", "generate_api_key name: ci", "revoke_api_key name: ci"} {
		if !strings.Contains(strings.Join(seen, "|"), want) {
			t.Fatalf("audit %v lacks %q", seen, want)
		}
	}
}

func TestNamedAPIKeys_Validation(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	if w := doRequest(t, h, http.MethodPost, "/api/v1/api-keys", map[string]string{"name": "ci"}, cookie); w.Code != http.StatusCreated {
		t.Fatalf("first create = %d", w.Code)
	}
	tests := []struct {
		name string
		body map[string]string
		want int
	}{
		{"empty", map[string]string{"name": " "}, http.StatusBadRequest},
		{"too long", map[string]string{"name": strings.Repeat("x", maxAPIKeyName+1)}, http.StatusBadRequest},
		{"taken", map[string]string{"name": "ci"}, http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if w := doRequest(t, h, http.MethodPost, "/api/v1/api-keys", tt.body, cookie); w.Code != tt.want {
				t.Fatalf("create = %d %s, want %d", w.Code, w.Body.String(), tt.want)
			}
		})
	}
	if w := doRequest(t, h, http.MethodDelete, "/api/v1/api-keys/9999", nil, cookie); w.Code != http.StatusNotFound {
		t.Fatalf("delete unknown = %d, want 404", w.Code)
	}
}

// A key written to the old setting (pre-migration tooling) is adopted as
// "default" and keeps working.
func TestNamedAPIKeys_LegacySettingAdopted(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	setupAdmin(t, h)
	const key = "np_ak_legacyplain"
	if err := database.SetSetting("admin_api_key", key); err != nil {
		t.Fatal(err)
	}
	if w := doRequestWithAuth(t, h, http.MethodGet, "/api/v1/providers", nil, key); w.Code != http.StatusOK {
		t.Fatalf("legacy key = %d", w.Code)
	}
	if v, _ := database.GetSetting("admin_api_key"); v != "" {
		t.Fatalf("old setting still holds %q", v)
	}
	if _, err := database.GetAPIKeyByName(db.DefaultAPIKeyName); err != nil {
		t.Fatalf("default key not adopted: %v", err)
	}
	// The stored digest is not a credential.
	if w := doRequestWithAuth(t, h, http.MethodGet, "/api/v1/providers", nil, auth.HashToken(key)); w.Code != http.StatusUnauthorized {
		t.Fatalf("hash as bearer = %d, want 401", w.Code)
	}
}

// The single-key endpoints keep answering as before and say that they are
// deprecated and what replaces them.
func TestLegacyAPIKeyEndpointsDeprecated(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	tests := []struct {
		method   string
		wantCode int
		wantBody string
	}{
		{http.MethodGet, http.StatusOK, `"exists":false`},
		{http.MethodPost, http.StatusCreated, `"api_key":"np_`},
		{http.MethodGet, http.StatusOK, `"exists":true`},
		{http.MethodDelete, http.StatusOK, "revoked"},
	}
	for _, tt := range tests {
		w := doRequest(t, h, tt.method, "/api/v1/api-key", nil, cookie)
		if w.Code != tt.wantCode || !strings.Contains(w.Body.String(), tt.wantBody) {
			t.Errorf("%s /api-key = %d %s, want %d with %s", tt.method, w.Code, w.Body.String(), tt.wantCode, tt.wantBody)
		}
		if got := w.Header().Get("Deprecation"); got != "true" {
			t.Errorf("%s /api-key: Deprecation = %q, want true", tt.method, got)
		}
		if got := w.Header().Get("Link"); got != `</api/v1/api-keys>; rel="successor-version"` {
			t.Errorf("%s /api-key: Link = %q", tt.method, got)
		}
	}
	if w := doRequest(t, h, http.MethodGet, "/api/v1/api-keys", nil, cookie); w.Header().Get("Deprecation") != "" {
		t.Error("the successor endpoint is marked deprecated")
	}
	w := doRequest(t, h, http.MethodPut, "/api/v1/settings/admin_api_key", map[string]string{"value": "x"}, cookie)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "/api/v1/api-keys") {
		t.Errorf("writing the key through settings = %d %s, want 403 naming /api/v1/api-keys", w.Code, w.Body.String())
	}
}

// replace rotates a key in one step: the old secret stops, the new one works,
// and the request may be authenticated with the very key it replaces.
func TestNamedAPIKeys_Replace(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	create := func(body map[string]any, token string) (int, string) {
		t.Helper()
		var w *httptest.ResponseRecorder
		if token != "" {
			w = doRequestWithAuth(t, h, http.MethodPost, "/api/v1/api-keys", body, token)
		} else {
			w = doRequest(t, h, http.MethodPost, "/api/v1/api-keys", body, cookie)
		}
		var got struct {
			APIKey string `json:"api_key"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		return w.Code, got.APIKey
	}
	code, first := create(map[string]any{"name": "default", "replace": true}, "")
	if code != http.StatusCreated || first == "" {
		t.Fatalf("replace of a key that does not exist yet = %d, want it created", code)
	}
	if code, _ := create(map[string]any{"name": "default"}, ""); code != http.StatusConflict {
		t.Fatalf("create without replace = %d, want 409", code)
	}
	code, second := create(map[string]any{"name": "default", "replace": true}, first)
	if code != http.StatusCreated || second == "" || second == first {
		t.Fatalf("rotating with the key itself = %d", code)
	}
	if w := doRequestWithAuth(t, h, http.MethodGet, "/api/v1/api-keys", nil, first); w.Code != http.StatusUnauthorized {
		t.Errorf("old secret = %d, want 401", w.Code)
	}
	w := doRequestWithAuth(t, h, http.MethodGet, "/api/v1/api-keys", nil, second)
	if w.Code != http.StatusOK || strings.Count(w.Body.String(), `"name":"default"`) != 1 {
		t.Errorf("new secret = %d %s, want one default key", w.Code, w.Body.String())
	}
}
