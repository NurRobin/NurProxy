package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/NurRobin/NurProxy/internal/orchestrator/reconciler"
	"github.com/NurRobin/NurProxy/internal/shared/caddygen"
	"github.com/NurRobin/NurProxy/internal/shared/models"
)

const storedAccessHash = "$2a$10$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012"

// TestUpdateDomainAccess covers the access settings of PUT /domains/{id}:
// password hashing and keeping, normalization, and 400s that name the field.
func TestUpdateDomainAccess(t *testing.T) {
	cases := []struct {
		name string
		// stored is the basic auth the domain has before the request.
		stored    *models.BasicAuthConfig
		patch     map[string]any
		wantField string // non-empty: 400 naming this field
		// check inspects the stored proxy config after a successful request.
		check func(t *testing.T, pc models.ProxyConfig)
	}{
		{
			name:  "plaintext password is hashed",
			patch: map[string]any{"basic_auth": map[string]string{"username": " ops ", "password": "s3cret"}},
			check: func(t *testing.T, pc models.ProxyConfig) {
				if pc.BasicAuth == nil || pc.BasicAuth.Username != "ops" {
					t.Fatalf("basic auth = %+v", pc.BasicAuth)
				}
				if err := bcrypt.CompareHashAndPassword([]byte(pc.BasicAuth.Password), []byte("s3cret")); err != nil {
					t.Errorf("stored password is not a bcrypt hash of the plaintext: %v", err)
				}
			},
		},
		{
			name:   "omitted password keeps the stored hash",
			stored: &models.BasicAuthConfig{Username: "admin", Password: storedAccessHash},
			patch:  map[string]any{"basic_auth": map[string]any{"username": "admin2", "password_set": true}},
			check: func(t *testing.T, pc models.ProxyConfig) {
				want := &models.BasicAuthConfig{Username: "admin2", Password: storedAccessHash}
				if !reflect.DeepEqual(pc.BasicAuth, want) {
					t.Errorf("basic auth = %+v, want %+v", pc.BasicAuth, want)
				}
			},
		},
		{
			name:   "other fields leave basic auth alone",
			stored: &models.BasicAuthConfig{Username: "admin", Password: storedAccessHash},
			patch:  map[string]any{"timeout_read": 30},
			check: func(t *testing.T, pc models.ProxyConfig) {
				if pc.BasicAuth == nil || pc.BasicAuth.Password != storedAccessHash || pc.TimeoutRead != 30 {
					t.Errorf("proxy config = %+v", pc)
				}
			},
		},
		{
			name:   "null removes basic auth",
			stored: &models.BasicAuthConfig{Username: "admin", Password: storedAccessHash},
			patch:  map[string]any{"basic_auth": nil},
			check: func(t *testing.T, pc models.ProxyConfig) {
				if pc.BasicAuth != nil {
					t.Errorf("basic auth = %+v, want none", pc.BasicAuth)
				}
			},
		},
		{
			name:  "a hash sent by an API client is stored as is",
			patch: map[string]any{"basic_auth": map[string]string{"username": "ops", "password": storedAccessHash}},
			check: func(t *testing.T, pc models.ProxyConfig) {
				if pc.BasicAuth == nil || pc.BasicAuth.Password != storedAccessHash {
					t.Errorf("basic auth = %+v", pc.BasicAuth)
				}
			},
		},
		{
			name: "ip lists are trimmed and empty lines dropped",
			patch: map[string]any{
				"ip_allowlist": []string{" 192.168.1.0/24", "", "10.0.0.5 ", "fd00::/8"},
				"ip_blocklist": []string{"192.168.1.66"},
			},
			check: func(t *testing.T, pc models.ProxyConfig) {
				if want := []string{"192.168.1.0/24", "10.0.0.5", "fd00::/8"}; !reflect.DeepEqual(pc.IPAllowlist, want) {
					t.Errorf("allowlist = %q, want %q", pc.IPAllowlist, want)
				}
				if want := []string{"192.168.1.66"}; !reflect.DeepEqual(pc.IPBlocklist, want) {
					t.Errorf("blocklist = %q, want %q", pc.IPBlocklist, want)
				}
			},
		},
		{
			name: "response headers, rate limit and timeouts are stored",
			patch: map[string]any{
				"custom_response_headers": map[string]string{"Strict-Transport-Security": "max-age=31536000", "X-Frame-Options": "DENY"},
				"rate_limit":              20, "timeout_read": 60, "timeout_write": 60, "timeout_idle": 300,
			},
			check: func(t *testing.T, pc models.ProxyConfig) {
				if pc.CustomResponseHeaders["Strict-Transport-Security"] != "max-age=31536000" || pc.RateLimit != 20 ||
					pc.TimeoutRead != 60 || pc.TimeoutWrite != 60 || pc.TimeoutIdle != 300 {
					t.Errorf("proxy config = %+v", pc)
				}
			},
		},
		{name: "new basic auth needs a password", patch: map[string]any{"basic_auth": map[string]string{"username": "ops"}}, wantField: "basic_auth.password"},
		{name: "basic auth needs a username", patch: map[string]any{"basic_auth": map[string]string{"password": "x"}}, wantField: "basic_auth.username"},
		{name: "username with colon", patch: map[string]any{"basic_auth": map[string]string{"username": "a:b", "password": "x"}}, wantField: "basic_auth.username"},
		{name: "password longer than bcrypt reads", patch: map[string]any{"basic_auth": map[string]string{"username": "ops", "password": strings.Repeat("p", 73)}}, wantField: "basic_auth.password"},
		{name: "invalid allowlist entry", patch: map[string]any{"ip_allowlist": []string{"10.0.0.0/8", "10.0.0.300"}}, wantField: "ip_allowlist"},
		{name: "invalid blocklist prefix", patch: map[string]any{"ip_blocklist": []string{"10.0.0.0/33"}}, wantField: "ip_blocklist"},
		{name: "keyword in ip list", patch: map[string]any{"ip_allowlist": []string{"all"}}, wantField: "ip_allowlist"},
		{name: "invalid response header name", patch: map[string]any{"custom_response_headers": map[string]string{"X Bad": "1"}}, wantField: "custom_response_headers"},
		{name: "negative rate limit", patch: map[string]any{"rate_limit": -1}, wantField: "rate_limit"},
		{name: "rate limit too high", patch: map[string]any{"rate_limit": 1e9}, wantField: "rate_limit"},
		{name: "negative timeout", patch: map[string]any{"timeout_write": -5}, wantField: "timeout_write"},
		{name: "timeout over a day", patch: map[string]any{"timeout_idle": 90000}, wantField: "timeout_idle"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, database := testServer(t)
			h := srv.Handler()
			cookie := setupAdmin(t, h)
			dom := makePreviewDomain(t, srv, "", "")
			if tc.stored != nil {
				dom.ProxyConfig.BasicAuth = tc.stored
				if err := database.UpdateDomain(dom); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := database.GetDomain(dom.ID)

			w := doRequest(t, h, http.MethodPut, fmt.Sprintf("/api/v1/domains/%d", dom.ID), map[string]any{"proxy_config": tc.patch}, cookie)
			if tc.wantField != "" {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400: %s", w.Code, w.Body.String())
				}
				var body struct{ Error, Field string }
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Field != tc.wantField || body.Error == "" {
					t.Errorf("body = %s, want field %q", w.Body.String(), tc.wantField)
				}
				after, _ := database.GetDomain(dom.ID)
				if !reflect.DeepEqual(after.ProxyConfig, before.ProxyConfig) {
					t.Errorf("refused request changed the config: %+v", after.ProxyConfig)
				}
				return
			}
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", w.Code, w.Body.String())
			}
			assertNoHash(t, w.Body.String())
			got, err := database.GetDomain(dom.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.ProxyConfig.BasicAuth != nil && got.ProxyConfig.BasicAuth.PasswordSet {
				t.Error("password_set was stored")
			}
			tc.check(t, got.ProxyConfig)
		})
	}
}

// assertNoHash fails when a response body carries a bcrypt hash.
func assertNoHash(t *testing.T, body string) {
	t.Helper()
	if strings.Contains(body, "$2a$") || strings.Contains(body, "$2b$") || strings.Contains(body, "$2y$") {
		t.Errorf("response carries a password hash: %s", body)
	}
}

// No domain response carries the basic-auth hash; each says password_set.
func TestDomainResponsesHidePasswordHash(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	dom := makePreviewDomain(t, srv, "", "")

	w := doRequest(t, h, http.MethodPost, "/api/v1/domains", map[string]any{
		"subdomain": "locked", "zone_id": "z1", "server_id": "s1", "port": 8081,
		"proxy_config": map[string]any{"basic_auth": map[string]string{"username": "ops", "password": "hunter2"}},
	}, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	assertNoHash(t, w.Body.String())
	var created models.Domain
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ProxyConfig.BasicAuth == nil || !created.ProxyConfig.BasicAuth.PasswordSet || created.ProxyConfig.BasicAuth.Password != "" {
		t.Errorf("create response basic auth = %+v, want password_set only", created.ProxyConfig.BasicAuth)
	}
	stored, _ := database.GetDomain(created.ID)
	if bcrypt.CompareHashAndPassword([]byte(stored.ProxyConfig.BasicAuth.Password), []byte("hunter2")) != nil {
		t.Fatal("create did not store the hash of the password")
	}

	w = doRequest(t, h, http.MethodPut, fmt.Sprintf("/api/v1/domains/%d", dom.ID), map[string]any{
		"proxy_config": map[string]any{"basic_auth": map[string]string{"username": "u", "password": "p"}},
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	assertNoHash(t, w.Body.String())

	for _, path := range []string{"/api/v1/domains", fmt.Sprintf("/api/v1/domains/%d", created.ID), fmt.Sprintf("/api/v1/domains/%d", dom.ID)} {
		w = doRequest(t, h, http.MethodGet, path, nil, cookie)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
		assertNoHash(t, w.Body.String())
		if !strings.Contains(w.Body.String(), `"password_set":true`) {
			t.Errorf("GET %s does not say password_set: %s", path, w.Body.String())
		}
	}
}

// Access settings saved through the API reach the agent's intent and render
// into Caddy's authentication handler and remote_ip guard.
func TestDomainAccessRendersForAgent(t *testing.T) {
	srv, database := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	dom := makePreviewDomain(t, srv, "", "")

	w := doRequest(t, h, http.MethodPut, fmt.Sprintf("/api/v1/domains/%d", dom.ID), map[string]any{
		"proxy_config": map[string]any{
			"basic_auth":   map[string]string{"username": "ops", "password": "open sesame"},
			"ip_allowlist": []string{"192.168.1.0/24"},
		},
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}

	hub := &captureHub{}
	rec := reconciler.New(database, nil, time.Minute)
	rec.SetHub(hub)
	if err := rec.PushAgentRoutes("a1"); err != nil {
		t.Fatalf("PushAgentRoutes: %v", err)
	}
	set, ok := hub.last()
	if !ok || len(set.Intents) != 1 {
		t.Fatalf("expected 1 pushed intent, got %+v", set)
	}
	route := set.Intents[0].Route
	if route.BasicAuth == nil || route.BasicAuth.Username != "ops" ||
		bcrypt.CompareHashAndPassword([]byte(route.BasicAuth.PasswordHash), []byte("open sesame")) != nil {
		t.Fatalf("intent basic auth = %+v", route.BasicAuth)
	}
	if !reflect.DeepEqual(route.IPAllowlist, []string{"192.168.1.0/24"}) {
		t.Fatalf("intent allowlist = %q", route.IPAllowlist)
	}
	rendered, err := caddygen.GenerateRoute(route)
	if err != nil {
		t.Fatalf("GenerateRoute: %v", err)
	}
	js, _ := json.Marshal(rendered)
	for _, want := range []string{`"handler":"authentication"`, `"http_basic"`, `"remote_ip"`, `192.168.1.0/24`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("rendered route lacks %s: %s", want, js)
		}
	}
}
