package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/tunnel"
	_ "github.com/NurRobin/NurProxy/internal/tunnel/cloudflare" // registers "cloudflare"
)

const (
	tunnelTestSecret  = "tunnel-api-token-not-real"
	tunnelTestAccount = "0123456789abcdef0123456789abcdef"
)

// deniedTunnel is a tunnel type whose credentials always lack a permission.
type deniedTunnel struct{}

func (deniedTunnel) Info() tunnel.Info {
	return tunnel.Info{ID: "zz-denied", Name: "Denied", ConfigFields: []provider.ConfigField{
		{Key: "api_token", Label: "API token", Secret: true, Required: true},
	}}
}
func (deniedTunnel) ConfigSchema() json.RawMessage { return json.RawMessage(`{}`) }
func (deniedTunnel) ValidateConfig(context.Context, json.RawMessage) error {
	return &tunnel.PermissionError{Provider: "denied", Op: "read tunnels", Need: "Tunnel → Edit"}
}
func (deniedTunnel) EnsureTunnel(context.Context, json.RawMessage, tunnel.Spec) (tunnel.Tunnel, error) {
	return tunnel.Tunnel{}, nil
}
func (deniedTunnel) SetRoutes(context.Context, json.RawMessage, string, []tunnel.Route) error {
	return nil
}
func (deniedTunnel) CheckHostname(context.Context, json.RawMessage, string, string, tunnel.ZoneRef) error {
	return nil
}
func (deniedTunnel) Status(context.Context, json.RawMessage, string) (tunnel.Status, error) {
	return tunnel.Status{}, nil
}
func (deniedTunnel) DeleteTunnel(context.Context, json.RawMessage, string) error { return nil }

func tunnelConfig(token string) map[string]string {
	return map[string]string{"account_id": tunnelTestAccount, "api_token": token}
}

func TestTunnelTypes(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	w := doRequest(t, h, http.MethodGet, "/api/v1/tunnel-providers/types", nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	var types []struct {
		ID             string   `json:"id"`
		DNS            string   `json:"dns"`
		ZoneProviders  []string `json:"zone_providers"`
		TerminatesTLS  bool     `json:"terminates_tls"`
		ClientIPHeader string   `json:"client_ip_header"`
		Connector      string   `json:"connector"`
		ConfigFields   []struct {
			Key    string `json:"key"`
			Secret bool   `json:"secret"`
		} `json:"config_fields"`
		Permissions  []string        `json:"permissions"`
		SetupURL     string          `json:"setup_url"`
		HelpPage     string          `json:"help_page"`
		ConfigSchema json.RawMessage `json:"config_schema"`
	}
	if err := json.NewDecoder(w.Body).Decode(&types); err != nil {
		t.Fatal(err)
	}
	var cf *int
	for i := range types {
		if types[i].ID == "cloudflare" {
			cf = &i
		}
	}
	if cf == nil {
		t.Fatalf("cloudflare missing: %+v", types)
	}
	ty := types[*cf]
	if ty.DNS != "cname_proxied_same_account" || !ty.TerminatesTLS || ty.ClientIPHeader != "CF-Connecting-IP" ||
		ty.Connector != models.AgentFeatureTunnelCloudflared || len(ty.ZoneProviders) != 1 {
		t.Fatalf("cloudflare type = %+v", ty)
	}
	if len(ty.Permissions) == 0 || ty.SetupURL == "" || ty.HelpPage == "" || !json.Valid(ty.ConfigSchema) {
		t.Fatalf("form description incomplete: %+v", ty)
	}
	secret := map[string]bool{}
	for _, f := range ty.ConfigFields {
		secret[f.Key] = f.Secret
	}
	if !secret["api_token"] || secret["account_id"] {
		t.Fatalf("fields = %+v", ty.ConfigFields)
	}
}

func TestTunnelProvidersCRUDNeverReturnsSecret(t *testing.T) {
	srv, database := testServer(t)
	srv.SetTunnelDryRun(true)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	noSecret := func(where string, body string) {
		t.Helper()
		if strings.Contains(body, tunnelTestSecret) || strings.Contains(body, "rotated-token") {
			t.Fatalf("%s returned the API token: %s", where, body)
		}
	}

	// Missing fields are named.
	w := doRequest(t, h, http.MethodPost, "/api/v1/tunnel-providers", map[string]any{
		"type": "cloudflare", "name": "CF", "config": map[string]string{"account_id": tunnelTestAccount},
	}, cookie)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"config_field":"api_token"`) {
		t.Fatalf("missing token: %d %s", w.Code, w.Body.String())
	}
	w = doRequest(t, h, http.MethodPost, "/api/v1/tunnel-providers", map[string]any{
		"type": "nope", "name": "CF", "config": tunnelConfig("x"),
	}, cookie)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unknown type: %d", w.Code)
	}

	w = doRequest(t, h, http.MethodPost, "/api/v1/tunnel-providers", map[string]any{
		"type": "cloudflare", "name": " CF tunnel ", "config": tunnelConfig(tunnelTestSecret),
	}, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	noSecret("create", w.Body.String())
	var c struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		TypeName string `json:"type_name"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &c)
	if c.ID == "" || c.Name != "CF tunnel" || c.TypeName != "Cloudflare Tunnel" {
		t.Fatalf("created = %s", w.Body.String())
	}

	w = doRequest(t, h, http.MethodGet, "/api/v1/tunnel-providers", nil, cookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), c.ID) {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	noSecret("list", w.Body.String())

	w = doRequest(t, h, http.MethodGet, "/api/v1/tunnel-providers/"+c.ID, nil, cookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"account_id":"`+tunnelTestAccount+`"`) {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	noSecret("get", w.Body.String())

	// Edit without the token keeps it; with a new one replaces it.
	w = doRequest(t, h, http.MethodPut, "/api/v1/tunnel-providers/"+c.ID, map[string]any{
		"name": "CF2", "config": map[string]string{"account_id": tunnelTestAccount, "api_token": ""},
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("update: %d %s", w.Code, w.Body.String())
	}
	stored, err := database.GetTunnelProvider(c.ID)
	if err != nil || !strings.Contains(stored.Config, tunnelTestSecret) || stored.Name != "CF2" {
		t.Fatalf("stored after edit = %+v, %v", stored, err)
	}
	w = doRequest(t, h, http.MethodPut, "/api/v1/tunnel-providers/"+c.ID, map[string]any{
		"config": tunnelConfig("rotated-token"),
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate: %d %s", w.Code, w.Body.String())
	}
	noSecret("update", w.Body.String())

	w = doRequest(t, h, http.MethodPost, "/api/v1/tunnel-providers/"+c.ID+"/test", nil, cookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"valid":true`) {
		t.Fatalf("test stored: %d %s", w.Code, w.Body.String())
	}
	noSecret("test", w.Body.String())
	w = doRequest(t, h, http.MethodPost, "/api/v1/tunnel-providers/test", map[string]any{
		"type": "cloudflare", "config": map[string]string{"account_id": tunnelTestAccount},
	}, cookie)
	if !strings.Contains(w.Body.String(), `"valid":false`) || !strings.Contains(w.Body.String(), `"config_field":"api_token"`) {
		t.Fatalf("test new: %d %s", w.Code, w.Body.String())
	}

	// The activity log never carries the token either.
	entries, _, err := database.ListAuditLog(50, 0)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]bool{}
	for _, e := range entries {
		if e.EntityType == "tunnel_provider" {
			actions[e.Action] = true
		}
		noSecret("audit", e.Details)
	}
	if !actions["create"] || !actions["update"] {
		t.Fatalf("audit actions = %v", actions)
	}

	// In use: 409. Free again: deleted.
	if err := database.CreateAgent(&models.Agent{ID: "a1", Name: "A", FQDN: "a.example.com", DNSMode: models.DNSModeStatic}); err != nil {
		t.Fatal(err)
	}
	if err := database.UpsertAgentTunnel(&models.AgentTunnel{AgentID: "a1", TunnelProviderID: c.ID, Token: "connector-token-not-real"}); err != nil {
		t.Fatal(err)
	}
	w = doRequest(t, h, http.MethodGet, "/api/v1/tunnel-providers", nil, cookie)
	if !strings.Contains(w.Body.String(), `"tunnels":1`) || strings.Contains(w.Body.String(), "connector-token") {
		t.Fatalf("list with tunnel: %s", w.Body.String())
	}
	w = doRequest(t, h, http.MethodDelete, "/api/v1/tunnel-providers/"+c.ID, nil, cookie)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "tunnel_provider_in_use") {
		t.Fatalf("delete in use: %d %s", w.Code, w.Body.String())
	}
	if err := database.DeleteAgentTunnel("a1"); err != nil {
		t.Fatal(err)
	}
	w = doRequest(t, h, http.MethodDelete, "/api/v1/tunnel-providers/"+c.ID, nil, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	w = doRequest(t, h, http.MethodGet, "/api/v1/tunnel-providers/"+c.ID, nil, cookie)
	if w.Code != http.StatusNotFound {
		t.Fatalf("get after delete: %d", w.Code)
	}
}

func TestTunnelProviderPermissionError(t *testing.T) {
	tunnel.Register(deniedTunnel{})
	srv, _ := testServer(t)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	w := doRequest(t, h, http.MethodPost, "/api/v1/tunnel-providers", map[string]any{
		"type": "zz-denied", "name": "D", "config": map[string]string{"api_token": tunnelTestSecret},
	}, cookie)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":"tunnel_permission"`) ||
		!strings.Contains(w.Body.String(), `"permission":"Tunnel → Edit"`) {
		t.Fatalf("create denied: %d %s", w.Code, w.Body.String())
	}
	w = doRequest(t, h, http.MethodPost, "/api/v1/tunnel-providers/test", map[string]any{
		"type": "zz-denied", "config": map[string]string{"api_token": tunnelTestSecret},
	}, cookie)
	if !strings.Contains(w.Body.String(), `"valid":false`) || !strings.Contains(w.Body.String(), `"permission"`) {
		t.Fatalf("test denied: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), tunnelTestSecret) {
		t.Fatal("test answer returned the token")
	}
}

func TestHealthReportsTunnelDryRun(t *testing.T) {
	srv, _ := testServer(t)
	srv.SetTunnelDryRun(true)
	w := doRequest(t, srv.Handler(), http.MethodGet, "/api/v1/health", nil)
	if !strings.Contains(w.Body.String(), `"tunnel_dry_run":true`) || !strings.Contains(w.Body.String(), `"dry_run":true`) {
		t.Fatalf("health = %s", w.Body.String())
	}
}

// TestTunnelProviderAccountChangeInUse: the account of a tunnel access that
// carries agent tunnels cannot change (its tunnels live in the old account
// and could no longer be reached or deleted); a token change in the same
// account can, and a free access can move to another account.
func TestTunnelProviderAccountChangeInUse(t *testing.T) {
	srv, database := testServer(t)
	srv.SetTunnelDryRun(true)
	h := srv.Handler()
	cookie := setupAdmin(t, h)
	const otherAccount = "fedcba9876543210fedcba9876543210"

	w := doRequest(t, h, http.MethodPost, "/api/v1/tunnel-providers", map[string]any{
		"type": "cloudflare", "name": "CF", "config": tunnelConfig(tunnelTestSecret),
	}, cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var c struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &c)
	if err := database.CreateAgent(&models.Agent{ID: "a1", Name: "A", FQDN: "a.example.com", DNSMode: models.DNSModeTunnel}); err != nil {
		t.Fatal(err)
	}
	if err := database.UpsertAgentTunnel(&models.AgentTunnel{AgentID: "a1", TunnelProviderID: c.ID, ExternalID: "tun-1", Token: "connector-token-not-real"}); err != nil {
		t.Fatal(err)
	}

	w = doRequest(t, h, http.MethodPut, "/api/v1/tunnel-providers/"+c.ID, map[string]any{
		"config": map[string]string{"account_id": otherAccount, "api_token": ""},
	}, cookie)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"field":"account_id"`) {
		t.Fatalf("account change in use: %d %s", w.Code, w.Body.String())
	}
	if stored, _ := database.GetTunnelProvider(c.ID); !strings.Contains(stored.Config, tunnelTestAccount) {
		t.Fatalf("account changed anyway: %s", stored.Config)
	}

	// Same account, new token: allowed. Blanks around the account do not
	// count as a change.
	w = doRequest(t, h, http.MethodPut, "/api/v1/tunnel-providers/"+c.ID, map[string]any{
		"config": map[string]string{"account_id": " " + tunnelTestAccount + " ", "api_token": "rotated-token"},
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("token change: %d %s", w.Code, w.Body.String())
	}
	if stored, _ := database.GetTunnelProvider(c.ID); !strings.Contains(stored.Config, "rotated-token") {
		t.Fatalf("token not replaced: %s", stored.Config)
	}

	// The same account in upper case is the same account.
	w = doRequest(t, h, http.MethodPut, "/api/v1/tunnel-providers/"+c.ID, map[string]any{
		"config": map[string]string{"account_id": strings.ToUpper(tunnelTestAccount), "api_token": ""},
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("account in other case: %d %s", w.Code, w.Body.String())
	}

	// A config without the account is a missing field (400), not an account
	// change (409).
	w = doRequest(t, h, http.MethodPut, "/api/v1/tunnel-providers/"+c.ID, map[string]any{
		"config": map[string]string{"api_token": "rotated-again"},
	}, cookie)
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "tunnel_provider_account_in_use") {
		t.Fatalf("account left out: %d %s", w.Code, w.Body.String())
	}

	// Without tunnels the account may change.
	if err := database.DeleteAgentTunnel("a1"); err != nil {
		t.Fatal(err)
	}
	w = doRequest(t, h, http.MethodPut, "/api/v1/tunnel-providers/"+c.ID, map[string]any{
		"config": map[string]string{"account_id": otherAccount, "api_token": ""},
	}, cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("account change when free: %d %s", w.Code, w.Body.String())
	}
	if stored, _ := database.GetTunnelProvider(c.ID); !strings.Contains(stored.Config, otherAccount) {
		t.Fatalf("account not changed: %s", stored.Config)
	}
}
