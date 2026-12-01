package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/api"
	"github.com/NurRobin/NurProxy/internal/orchestrator/db"
	"github.com/NurRobin/NurProxy/internal/shared/crypto"
)

// apiKeyTestOrchestrator runs the real API with the admin password set. With
// legacy, /api/v1/api-keys answers 404 as an orchestrator up to 0.6 does.
func apiKeyTestOrchestrator(t *testing.T, legacy bool) (*client, *[]string) {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// A file-backed database, so the server writes its setup token to disk.
	dir := t.TempDir()
	database, err := db.Open(filepath.Join(dir, "nurproxy.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	h := api.NewServer(database, "test").Handler()
	token, err := os.ReadFile(filepath.Join(dir, "setup-token"))
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		if legacy && strings.HasPrefix(r.URL.Path, "/api/v1/api-keys") {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	const password = "testpassword123"
	resp, err := http.Post(srv.URL+"/api/v1/auth/setup", "application/json", strings.NewReader(`{"password":"`+password+`","setup_token":"`+strings.TrimSpace(string(token))+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup = %d", resp.StatusCode)
	}
	return newClient(srv.URL, "", password, false), &paths
}

func TestAPIKeyCommands(t *testing.T) {
	c, _ := apiKeyTestOrchestrator(t, false)
	names := func() []string {
		t.Helper()
		_, keys, err := listAPIKeys(c)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, k := range keys {
			out = append(out, k.Name)
		}
		return out
	}

	if _, human, err := apiKeyList(c); err != nil || !strings.Contains(human, "No API keys") {
		t.Fatalf("empty list = %q, %v", human, err)
	}
	raw, human, err := apiKeyCreate(c, "ci", true)
	if err != nil {
		t.Fatal(err)
	}
	ci := gjson(raw, "api_key")
	if !strings.HasPrefix(ci, "np_") || !strings.Contains(human, ci) || !strings.Contains(human, `"ci"`) {
		t.Fatalf("create --name ci: %q", human)
	}
	if _, _, err := apiKeyCreate(c, "ci", true); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second create --name ci: %v, want a name conflict", err)
	}
	raw, _, err = apiKeyCreate(c, defaultAPIKeyName, false)
	if err != nil {
		t.Fatal(err)
	}
	first := gjson(raw, "api_key")

	raw, human, err = apiKeyList(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NAME", "LAST USED", "ci", "default", "never"} {
		if !strings.Contains(human, want) {
			t.Errorf("list lacks %q:\n%s", want, human)
		}
	}
	if strings.Contains(human, ci) || strings.Contains(string(raw), ci) {
		t.Error("list shows a key's secret")
	}
	var listed []map[string]any
	if err := json.Unmarshal(raw, &listed); err != nil || len(listed) != 2 {
		t.Errorf("--json output is not the API's key list: %s", raw)
	}

	// Creating the default key again replaces its secret, also when the
	// command authenticates with that very key.
	withKey := newClient(c.baseURL, first, "", false)
	raw, _, err = apiKeyCreate(withKey, defaultAPIKeyName, false)
	if err != nil {
		t.Fatalf("rotating the default key with itself: %v", err)
	}
	if second := gjson(raw, "api_key"); second == "" || second == first {
		t.Fatal("the default key was not rotated")
	}
	if _, _, err := listAPIKeys(withKey); err == nil {
		t.Error("the replaced secret still works")
	}

	if _, human, err = apiKeyRevoke(c, "ci"); err != nil || !strings.Contains(human, `"ci" revoked`) {
		t.Fatalf("revoke ci = %q, %v", human, err)
	}
	if got := names(); len(got) != 1 || got[0] != "default" {
		t.Fatalf("after revoking ci: %v, want only default", got)
	}
	if _, _, err := apiKeyRevoke(c, "ci"); err == nil {
		t.Error("revoking a name that does not exist must fail")
	}
	if _, _, err := apiKeyRevoke(c, ""); err != nil {
		t.Fatalf("revoke (default): %v", err)
	}
	if got := names(); len(got) != 0 {
		t.Fatalf("after revoking default: %v", got)
	}
	if _, human, err := apiKeyRevoke(c, ""); err != nil || !strings.Contains(human, "No default API key") {
		t.Errorf("revoking the missing default = %q, %v; want no error", human, err)
	}
	if st, err := authStatus(c); err != nil || st["authenticated"] != true {
		t.Errorf("auth status = %v, %v", st, err)
	}
}

// Against an orchestrator without /api/v1/api-keys the commands fall back to
// the single-key endpoint; only --name cannot work there.
func TestAPIKeyCommands_legacyOrchestrator(t *testing.T) {
	c, paths := apiKeyTestOrchestrator(t, true)

	raw, human, err := apiKeyCreate(c, defaultAPIKeyName, false)
	if err != nil || !strings.HasPrefix(gjson(raw, "api_key"), "np_") || !strings.Contains(human, "shown once") {
		t.Fatalf("create = %q, %v", human, err)
	}
	if raw, human, err = apiKeyList(c); err != nil || gjson(raw, "exists") != "true" {
		t.Fatalf("show = %s, %v", raw, err)
	}
	if !strings.HasPrefix(human, "NAME") || !strings.Contains(human, "default") || strings.Contains(human, "{") {
		t.Errorf("legacy list is not a table:\n%s", human)
	}
	if st, err := authStatus(c); err != nil || st["authenticated"] != true {
		t.Errorf("auth status = %v, %v", st, err)
	}
	if _, _, err := apiKeyCreate(c, "ci", true); err == nil || !strings.Contains(err.Error(), "does not support named API keys") {
		t.Errorf("create --name ci = %v, want a plain refusal", err)
	}
	if _, _, err := apiKeyRevoke(c, "ci"); err == nil || !strings.Contains(err.Error(), "does not support named API keys") {
		t.Errorf("revoke ci = %v, want a plain refusal", err)
	}
	if _, human, err = apiKeyRevoke(c, ""); err != nil || human != "API key revoked" {
		t.Fatalf("revoke = %q, %v", human, err)
	}
	if raw, human, err = apiKeyList(c); err != nil || gjson(raw, "exists") != "false" || human != noAPIKeys {
		t.Fatalf("show after revoke = %s, %v", raw, err)
	}
	// Every fallback was preceded by a try of the new endpoint.
	joined := strings.Join(*paths, "\n")
	for _, want := range []string{"POST /api/v1/api-keys", "POST /api/v1/api-key\n", "DELETE /api/v1/api-key"} {
		if !strings.Contains(joined+"\n", want) {
			t.Errorf("requests lack %q:\n%s", want, joined)
		}
	}
}

// "apikey show --json" keeps its old shape {"exists", "masked"} for scripts;
// key_count is only added where named keys exist.
func TestAPIKeyShow_keepsJSONShape(t *testing.T) {
	tests := []struct {
		name       string
		legacy     bool
		create     []string
		wantExists bool
		wantCount  int // -1: no key_count field
	}{
		{"no keys", false, nil, false, 0},
		{"default key", false, []string{defaultAPIKeyName}, true, 1},
		{"only a named key", false, []string{"ci"}, false, 1},
		{"default and a named key", false, []string{defaultAPIKeyName, "ci"}, true, 2},
		{"legacy orchestrator without a key", true, nil, false, -1},
		{"legacy orchestrator with its key", true, []string{defaultAPIKeyName}, true, -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := apiKeyTestOrchestrator(t, tt.legacy)
			var hint string
			for _, name := range tt.create {
				raw, _, err := apiKeyCreate(c, name, name != defaultAPIKeyName)
				if err != nil {
					t.Fatal(err)
				}
				if name == defaultAPIKeyName {
					key := gjson(raw, "api_key")
					hint = key[len(key)-4:]
				}
			}
			raw, human, err := apiKeyShow(c)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatalf("--json output is not an object: %s", raw)
			}
			if got["exists"] != tt.wantExists {
				t.Errorf("exists = %v, want %v (%s)", got["exists"], tt.wantExists, raw)
			}
			masked, hasMasked := got["masked"].(string)
			if tt.wantExists && (!hasMasked || !strings.HasSuffix(masked, hint)) {
				t.Errorf("masked = %v, want the default key's preview ending in %q", got["masked"], hint)
			}
			if !tt.wantExists && hasMasked {
				t.Errorf("masked = %q without a default key", masked)
			}
			count, hasCount := got["key_count"].(float64)
			if tt.wantCount < 0 && hasCount || tt.wantCount >= 0 && (!hasCount || int(count) != tt.wantCount) {
				t.Errorf("key_count = %v, want %d", got["key_count"], tt.wantCount)
			}
			if !strings.Contains(human, `"exists"`) {
				t.Errorf("human output = %q", human)
			}
		})
	}
}
