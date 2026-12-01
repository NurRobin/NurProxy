package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	_ "github.com/NurRobin/NurProxy/internal/provider/cloudflare" // registers "cloudflare"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

func TestValidateSetting(t *testing.T) {
	tests := []struct {
		key, value string
		want       string
		wantErr    bool
	}{
		{"reconciler_interval", "60", "60", false},
		{"reconciler_interval", " 5 ", "5", false},
		{"reconciler_interval", "4", "", true},
		{"reconciler_interval", "abc", "", true},
		{"agent_offline_timeout", "90", "90", false},
		{"agent_offline_timeout", "0", "", true},
		{"audit_retention_days", "90", "90", false},
		{"audit_retention_days", " 0 ", "0", false},
		{"audit_retention_days", "7", "7", false},
		{"audit_retention_days", "3650", "3650", false},
		{"audit_retention_days", "6", "", true},
		{"audit_retention_days", "3651", "", true},
		{"audit_retention_days", "-1", "", true},
		{"audit_retention_days", "", "", true},
		{"acme_email", "ops@example.com", "ops@example.com", false},
		{"acme_email", "", "", false},
		{"acme_email", "kein-mail", "", true},
		{"acme_email", "a@b", "", true},
		{"acme_email", "Ops <ops@example.com>", "", true},
		{"acme_directory", "", "", false},
		{"acme_directory", "https://acme-staging-v02.api.letsencrypt.org/directory", "https://acme-staging-v02.api.letsencrypt.org/directory", false},
		{"acme_directory", "ftp://x", "", true},
		{"webhook_url", "https://ntfy.sh/topic", "https://ntfy.sh/topic", false},
		{"webhook_url", "http://10.0.0.5:8080/hook", "http://10.0.0.5:8080/hook", false},
		{"webhook_url", "ntfy.sh/topic", "", true},
		{"webhook_format", "discord", "discord", false},
		{"webhook_format", "telegram", "", true},
		{"webhook_events", " Status_Change, renewed,renewed ", "status_change,renewed", false},
		{"webhook_events", "none", "none", false},
		{"webhook_events", "none,renewed", "", true},
		{"webhook_events", "rm -rf", "", true},
		{"safe_auto_repair", "true", "true", false},
		{"safe_auto_repair", "yes", "", true},
		{"failover_grace", "-1", "", true},
		{"setup_complete", "true", "true", false},
		{"acme_emial", "x", "", true},
		{"admin_password_hash", "x", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.key+"="+tt.value, func(t *testing.T) {
			got, err := validateSetting(tt.key, tt.value)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("value = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSettings_maskSecretAndRejectUnknown(t *testing.T) {
	srv, _ := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	w := doRequest(t, handler, http.MethodPut, "/api/v1/settings/webhook_secret", map[string]string{"value": "hunter2"}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("set secret: %d %s", w.Code, w.Body.String())
	}
	var put map[string]string
	_ = json.NewDecoder(w.Body).Decode(&put)
	if put["value"] != "" {
		t.Errorf("PUT echoed the secret: %v", put)
	}

	w = doRequest(t, handler, http.MethodGet, "/api/v1/settings", nil, cookie)
	var list []map[string]any
	_ = json.NewDecoder(w.Body).Decode(&list)
	found := false
	for _, s := range list {
		switch s["key"] {
		case "webhook_secret":
			found = true
			if s["value"] != "" || s["is_set"] != true {
				t.Errorf("webhook_secret listed as %v, want masked with is_set", s)
			}
		case "admin_password_hash", "session_secret", revokedSessionsKey:
			t.Errorf("hidden setting %v listed", s["key"])
		}
	}
	if !found {
		t.Error("webhook_secret missing from list")
	}

	for _, tc := range []struct{ key, value string }{
		{"reconciler_interval", "abc"},
		{"acme_email", "kein-mail"},
		{"zz-probe", "1"},
	} {
		w = doRequest(t, handler, http.MethodPut, "/api/v1/settings/"+tc.key, map[string]string{"value": tc.value}, cookie)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s=%s: %d, want 400", tc.key, tc.value, w.Code)
		}
		var body map[string]string
		_ = json.NewDecoder(w.Body).Decode(&body)
		if body["field"] != tc.key || body["error"] == "" {
			t.Errorf("%s: error body %v, want field + message", tc.key, body)
		}
	}
}

func TestWebhookEndpoints(t *testing.T) {
	var calls atomic.Int32
	var lastBody atomic.Value
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastBody.Store(string(b))
		if r.URL.Path == "/gone" {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer receiver.Close()

	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	w := doRequest(t, handler, http.MethodGet, "/api/v1/notifications/webhook", nil, cookie)
	var cfg struct {
		URL           string   `json:"url"`
		Format        string   `json:"format"`
		Events        []string `json:"events"`
		Custom        bool     `json:"custom"`
		DefaultEvents []string `json:"default_events"`
	}
	_ = json.NewDecoder(w.Body).Decode(&cfg)
	if cfg.Custom || len(cfg.Events) == 0 || len(cfg.Events) != len(cfg.DefaultEvents) || cfg.Format != "generic" {
		t.Fatalf("unconfigured webhook = %+v, want defaults", cfg)
	}

	// Without a URL the test is refused with a field error.
	w = doRequest(t, handler, http.MethodPost, "/api/v1/notifications/webhook/test", map[string]string{}, cookie)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("test without URL: %d", w.Code)
	}

	// An unsaved URL from the body is tested as-is.
	w = doRequest(t, handler, http.MethodPost, "/api/v1/notifications/webhook/test", map[string]string{"url": receiver.URL + "/ok", "format": "slack"}, cookie)
	var res struct {
		Delivered bool   `json:"delivered"`
		Error     string `json:"error"`
	}
	_ = json.NewDecoder(w.Body).Decode(&res)
	if w.Code != http.StatusOK || !res.Delivered {
		t.Fatalf("test delivery: %d %+v", w.Code, res)
	}
	if b, _ := lastBody.Load().(string); b == "" || !json.Valid([]byte(b)) {
		t.Errorf("receiver got %q", b)
	}

	// A failing receiver is reported, not hidden.
	if err := database.SetSetting("webhook_url", receiver.URL+"/gone"); err != nil {
		t.Fatal(err)
	}
	w = doRequest(t, handler, http.MethodPost, "/api/v1/notifications/webhook/test", map[string]string{}, cookie)
	res = struct {
		Delivered bool   `json:"delivered"`
		Error     string `json:"error"`
	}{}
	_ = json.NewDecoder(w.Body).Decode(&res)
	if res.Delivered || res.Error == "" {
		t.Fatalf("failing receiver reported as %+v", res)
	}

	// "none" switches every event off and is reported as an empty list.
	if err := database.SetSetting("webhook_events", "none"); err != nil {
		t.Fatal(err)
	}
	w = doRequest(t, handler, http.MethodGet, "/api/v1/notifications/webhook", nil, cookie)
	cfg.Events = nil
	_ = json.NewDecoder(w.Body).Decode(&cfg)
	if !cfg.Custom || len(cfg.Events) != 0 {
		t.Errorf("none = %+v, want custom with no events", cfg)
	}
}

func TestProviderDelete_withZonesConflicts(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	p := &models.Provider{ID: "prov-z", Type: "cloudflare", Name: "CF", Config: `{"api_token":"t"}`}
	if err := database.CreateProvider(p); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateZone(&models.Zone{ID: "zone-1", ProviderID: "prov-z", Name: "example.test"}); err != nil {
		t.Fatal(err)
	}

	w := doRequest(t, handler, http.MethodDelete, "/api/v1/providers/prov-z", nil, cookie)
	if w.Code != http.StatusConflict {
		t.Fatalf("delete with zones: %d %s, want 409", w.Code, w.Body.String())
	}
	var body struct {
		Error string   `json:"error"`
		Zones []string `json:"zones"`
	}
	_ = json.NewDecoder(w.Body).Decode(&body)
	if len(body.Zones) != 1 || body.Zones[0] != "example.test" || body.Error == "" {
		t.Errorf("409 body = %+v", body)
	}

	w = doRequest(t, handler, http.MethodDelete, "/api/v1/providers/nope", nil, cookie)
	if w.Code != http.StatusNotFound {
		t.Errorf("delete unknown: %d, want 404", w.Code)
	}

	if err := database.DeleteZone("zone-1"); err != nil {
		t.Fatal(err)
	}
	w = doRequest(t, handler, http.MethodDelete, "/api/v1/providers/prov-z", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("delete without zones: %d %s", w.Code, w.Body.String())
	}
}

// The CLI decodes GET /providers straight into models.Provider; created_at
// must therefore be RFC 3339, not Go's time.String() format.
func TestProviderList_decodesIntoModel(t *testing.T) {
	srv, database := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	if err := database.CreateProvider(&models.Provider{ID: "p1", Type: "cloudflare", Name: "CF", Config: `{"api_token":"t"}`}); err != nil {
		t.Fatal(err)
	}
	w := doRequest(t, handler, http.MethodGet, "/api/v1/providers", nil, cookie)
	var provs []models.Provider
	if err := json.NewDecoder(w.Body).Decode(&provs); err != nil {
		t.Fatalf("decoding provider list into models.Provider: %v", err)
	}
	if len(provs) != 1 || provs[0].CreatedAt.IsZero() || provs[0].Name != "CF" {
		t.Errorf("decoded %+v", provs)
	}
}

func TestProviderEditAndTestExisting(t *testing.T) {
	srv, database := testServer(t)
	srv.SetDryRun(true, false)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)
	if err := database.CreateProvider(&models.Provider{ID: "p1", Type: "cloudflare", Name: "cloudflare", Config: `{"api_token":"old"}`}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateZone(&models.Zone{ID: "z1", ProviderID: "p1", ExternalID: "dryrun-zone", Name: "dryrun.invalid"}); err != nil {
		t.Fatal(err)
	}

	w := doRequest(t, handler, http.MethodPut, "/api/v1/providers/p1", map[string]any{"name": "  "}, cookie)
	if w.Code != http.StatusBadRequest {
		t.Errorf("blank rename: %d, want 400", w.Code)
	}
	w = doRequest(t, handler, http.MethodPut, "/api/v1/providers/p1", map[string]any{"name": "Home CF", "config": map[string]string{"api_token": "new"}}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("rename + rotate: %d %s", w.Code, w.Body.String())
	}
	p, _ := database.GetProvider("p1")
	if p.Name != "Home CF" || p.Config != `{"api_token":"new"}` {
		t.Errorf("provider after edit = %q %q", p.Name, p.Config)
	}

	// Stored token: zones come back marked as already added.
	w = doRequest(t, handler, http.MethodPost, "/api/v1/providers/p1/test", nil, cookie)
	var res struct {
		Valid bool `json:"valid"`
		Zones []struct {
			ID    string `json:"id"`
			Added bool   `json:"added"`
		} `json:"zones"`
	}
	_ = json.NewDecoder(w.Body).Decode(&res)
	if !res.Valid || len(res.Zones) != 1 || !res.Zones[0].Added {
		t.Errorf("test existing = %d %+v", w.Code, res)
	}

	// A candidate config is checked without being saved.
	w = doRequest(t, handler, http.MethodPost, "/api/v1/providers/p1/test", map[string]any{"config": map[string]string{"api_token": "candidate"}}, cookie)
	if w.Code != http.StatusOK {
		t.Errorf("test candidate: %d %s", w.Code, w.Body.String())
	}
	p, _ = database.GetProvider("p1")
	if p.Config != `{"api_token":"new"}` {
		t.Errorf("test changed the stored config to %q", p.Config)
	}
}

func TestLogout_endsOnlyOwnSession(t *testing.T) {
	srv, _ := testServer(t)
	handler := srv.Handler()
	first := setupAdmin(t, handler)

	w := doRequest(t, handler, http.MethodPost, "/api/v1/auth/login", map[string]string{"password": "testpassword123"})
	var second *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "nurproxy_session" {
			second = c
		}
	}
	if second == nil {
		t.Fatal("no cookie from login")
	}

	doRequest(t, handler, http.MethodPost, "/api/v1/auth/logout", nil, first)
	if w := doRequest(t, handler, http.MethodGet, "/api/v1/settings", nil, first); w.Code != http.StatusUnauthorized {
		t.Errorf("logged-out session: %d, want 401", w.Code)
	}
	if w := doRequest(t, handler, http.MethodGet, "/api/v1/settings", nil, second); w.Code != http.StatusOK {
		t.Errorf("other session after logout: %d, want 200", w.Code)
	}

	// The revocation survives a restart (a new Server over the same DB).
	srv2 := NewServer(srv.db, "test")
	if w := doRequest(t, srv2.Handler(), http.MethodGet, "/api/v1/settings", nil, first); w.Code != http.StatusUnauthorized {
		t.Errorf("revoked session after restart: %d, want 401", w.Code)
	}

	doRequest(t, handler, http.MethodPost, "/api/v1/auth/logout-all", nil, second)
	if w := doRequest(t, handler, http.MethodGet, "/api/v1/settings", nil, second); w.Code != http.StatusUnauthorized {
		t.Errorf("after logout-all: %d, want 401", w.Code)
	}
}

func TestChangePassword_keepsCallerSignedIn(t *testing.T) {
	srv, _ := testServer(t)
	handler := srv.Handler()
	cookie := setupAdmin(t, handler)

	w := doRequest(t, handler, http.MethodPost, "/api/v1/auth/change-password", map[string]string{
		"current_password": "testpassword123",
		"new_password":     "newtestpassword456",
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("change-password: %d %s", w.Code, w.Body.String())
	}
	var fresh *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "nurproxy_session" && c.Value != "" {
			fresh = c
		}
	}
	if fresh == nil {
		t.Fatal("no fresh cookie after password change")
	}
	if w := doRequest(t, handler, http.MethodGet, "/api/v1/settings", nil, fresh); w.Code != http.StatusOK {
		t.Errorf("fresh cookie: %d, want 200", w.Code)
	}
	if w := doRequest(t, handler, http.MethodGet, "/api/v1/settings", nil, cookie); w.Code != http.StatusUnauthorized {
		t.Errorf("old cookie: %d, want 401", w.Code)
	}
}
