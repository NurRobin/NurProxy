package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider"
	"github.com/NurRobin/NurProxy/internal/tunnel"
)

const (
	testAccount      = "0123456789abcdef0123456789abcdef"
	otherAccount     = "fedcba9876543210fedcba9876543210"
	testToken        = "test-api-token-not-real"
	testConnectorTok = "connector-token-not-real"
)

// fakeCF is a minimal Cloudflare API: tunnels, their token, configuration
// and connections, and zones with their account.
type fakeCF struct {
	mu        sync.Mutex
	tunnels   map[string]*fakeTunnel
	zones     []map[string]any
	nextID    int
	denyWrite bool // 403 on every write (token without Edit)
	denyAll   bool // 403 on everything
	connsUp   bool // tunnel connections still active: delete is refused
	requests  []string
}

type fakeTunnel struct {
	id, name, status string
	deleted          bool
	config           json.RawMessage
	conns            int
}

func newFakeCF(t *testing.T) (*fakeCF, *Provider) {
	t.Helper()
	f := &fakeCF{tunnels: map[string]*fakeTunnel{}}
	f.zones = []map[string]any{
		{"id": "zone-own", "name": "example.com", "account": map[string]any{"id": testAccount}},
		{"id": "zone-other", "name": "other.org", "account": map[string]any{"id": otherAccount}},
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, New(srv.URL, srv.Client())
}

func cfOK(w http.ResponseWriter, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result})
}

func cfErr(w http.ResponseWriter, status, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{map[string]any{"code": code, "message": msg}}, "result": nil})
}

func (f *fakeCF) tunnelJSON(t *fakeTunnel) map[string]any {
	m := map[string]any{"id": t.id, "name": t.name, "status": t.status, "deleted_at": nil}
	if t.deleted {
		m["deleted_at"] = "2026-12-01T00:00:00Z"
	}
	return m
}

func (f *fakeCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		cfErr(w, http.StatusBadRequest, 6003, "Invalid request headers")
		return
	}
	if f.denyAll || (f.denyWrite && r.Method != http.MethodGet) {
		cfErr(w, http.StatusForbidden, 10000, "Authentication error")
		return
	}
	path := r.URL.Path
	if strings.HasPrefix(path, "/zones") {
		f.serveZones(w, r)
		return
	}
	prefix := "/accounts/" + testAccount + "/cfd_tunnel"
	if !strings.HasPrefix(path, prefix) {
		cfErr(w, http.StatusForbidden, 10000, "Authentication error")
		return
	}
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			out := []any{}
			for _, t := range f.tunnels {
				if n := r.URL.Query().Get("name"); n != "" && n != t.name {
					continue
				}
				if r.URL.Query().Get("is_deleted") == "false" && t.deleted {
					continue
				}
				out = append(out, f.tunnelJSON(t))
			}
			cfOK(w, out)
		case http.MethodPost:
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["config_src"] != "cloudflare" {
				cfErr(w, http.StatusBadRequest, 1000, "config_src must be cloudflare")
				return
			}
			f.nextID++
			t := &fakeTunnel{id: fmt.Sprintf("00000000-0000-4000-8000-%012d", f.nextID), name: body["name"], status: "inactive"}
			f.tunnels[t.id] = t
			m := f.tunnelJSON(t)
			m["token"] = testConnectorTok
			cfOK(w, m)
		}
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(rest, "/"), "/", 2)
	t, ok := f.tunnels[parts[0]]
	if !ok || (t.deleted && len(parts) > 1) {
		cfErr(w, http.StatusNotFound, 1003, "tunnel not found")
		return
	}
	sub := ""
	if len(parts) == 2 {
		sub = parts[1]
	}
	switch {
	case sub == "" && r.Method == http.MethodGet:
		cfOK(w, f.tunnelJSON(t))
	case sub == "" && r.Method == http.MethodDelete:
		if f.connsUp {
			cfErr(w, http.StatusBadRequest, 1022, "Cannot delete tunnel because it has active connections")
			return
		}
		t.deleted = true
		cfOK(w, f.tunnelJSON(t))
	case sub == "token":
		cfOK(w, testConnectorTok)
	case sub == "configurations" && r.Method == http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		t.config = b
		cfOK(w, map[string]any{"tunnel_id": t.id, "version": 1})
	case sub == "connections" && r.Method == http.MethodGet:
		conns := []any{}
		for i := 0; i < t.conns; i++ {
			conns = append(conns, map[string]any{"is_pending_reconnect": false})
		}
		conns = append(conns, map[string]any{"is_pending_reconnect": true})
		cfOK(w, []any{map[string]any{"id": "client", "conns": conns}})
	case sub == "connections" && r.Method == http.MethodDelete:
		f.connsUp = false
		t.conns = 0
		cfOK(w, nil)
	default:
		cfErr(w, http.StatusNotFound, 7003, "no route")
	}
}

func (f *fakeCF) serveZones(w http.ResponseWriter, r *http.Request) {
	if id := strings.TrimPrefix(r.URL.Path, "/zones/"); id != r.URL.Path {
		for _, z := range f.zones {
			if z["id"] == id {
				// A token scoped to one account cannot read another
				// account's zones.
				if z["account"].(map[string]any)["id"] != testAccount {
					cfErr(w, http.StatusForbidden, 9109, "Unauthorized to access requested resource")
					return
				}
				cfOK(w, z)
				return
			}
		}
		cfErr(w, http.StatusNotFound, 1001, "Invalid zone identifier")
		return
	}
	out := []any{}
	for _, z := range f.zones {
		acc := z["account"].(map[string]any)["id"]
		if acc != testAccount {
			continue
		}
		if q := r.URL.Query().Get("account.id"); q != "" && q != acc {
			continue
		}
		if n := r.URL.Query().Get("name"); n != "" && n != z["name"] {
			continue
		}
		out = append(out, z)
	}
	cfOK(w, out)
}

func cfg() json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"account_id":%q,"api_token":%q}`, testAccount, testToken))
}

func TestInfoDescribesForm(t *testing.T) {
	info := New("", nil).Info()
	if info.ID != "cloudflare" || info.DNS != tunnel.DNSCNAMEProxiedSameAccount || !info.TerminatesTLS {
		t.Fatalf("info = %+v", info)
	}
	if info.ClientIPHeader != "CF-Connecting-IP" || info.Connector != "tunnel_cloudflared" {
		t.Fatalf("client ip header / connector = %q / %q", info.ClientIPHeader, info.Connector)
	}
	if info.AcceptsZoneProvider("hetzner") || !info.AcceptsZoneProvider("cloudflare") {
		t.Fatal("zone providers must be cloudflare only")
	}
	keys := map[string]provider.ConfigField{}
	for _, f := range info.ConfigFields {
		keys[f.Key] = f
	}
	if !keys["api_token"].Secret || !keys["api_token"].Required || keys["account_id"].Secret || !keys["account_id"].Required {
		t.Fatalf("config fields = %+v", info.ConfigFields)
	}
	if len(info.Permissions) == 0 || info.SetupURL == "" || info.HelpPage == "" {
		t.Fatal("permissions, setup URL and help page must be set")
	}
	if !json.Valid(New("", nil).ConfigSchema()) {
		t.Fatal("config schema is not valid JSON")
	}
}

func TestParseConfig(t *testing.T) {
	tests := []struct {
		name, cfg, wantField string
		wantErr              bool
	}{
		{"ok", fmt.Sprintf(`{"account_id":%q,"api_token":"x"}`, testAccount), "", false},
		{"no token", fmt.Sprintf(`{"account_id":%q}`, testAccount), "api_token", true},
		{"no account", `{"api_token":"x"}`, "account_id", true},
		{"bad account", `{"account_id":"nope","api_token":"x"}`, "", true},
		{"not json", `[`, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseConfig(json.RawMessage(tt.cfg))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			var mf *provider.MissingFieldError
			if tt.wantField != "" && (!errors.As(err, &mf) || mf.Field != tt.wantField) {
				t.Fatalf("err = %v, want missing %s", err, tt.wantField)
			}
		})
	}
}

func TestValidateConfig(t *testing.T) {
	ctx := context.Background()
	f, p := newFakeCF(t)
	if err := p.ValidateConfig(ctx, cfg()); err != nil {
		t.Fatalf("valid config: %v", err)
	}

	f.denyAll = true
	err := p.ValidateConfig(ctx, cfg())
	var pe *tunnel.PermissionError
	if !errors.As(err, &pe) || pe.Need != permTunnel {
		t.Fatalf("no permission: err = %v, want PermissionError for %s", err, permTunnel)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatal("error text contains the API token")
	}

	f.denyAll = false
	f.zones = nil
	err = p.ValidateConfig(ctx, cfg())
	if !errors.As(err, &pe) || pe.Need != permZoneRead {
		t.Fatalf("no zones: err = %v, want PermissionError for %s", err, permZoneRead)
	}
}

func TestEnsureTunnelCreatesAndReuses(t *testing.T) {
	ctx := context.Background()
	f, p := newFakeCF(t)
	tun, err := p.EnsureTunnel(ctx, cfg(), tunnel.Spec{Name: "nurproxy-edge1"})
	if err != nil {
		t.Fatal(err)
	}
	if tun.ID == "" || tun.Target != tun.ID+".cfargotunnel.com" || tun.ConnectorToken != testConnectorTok {
		t.Fatalf("tunnel = %+v", tun)
	}
	// Same name again: taken over, not created twice.
	again, err := p.EnsureTunnel(ctx, cfg(), tunnel.Spec{Name: "nurproxy-edge1"})
	if err != nil || again.ID != tun.ID {
		t.Fatalf("second ensure = %+v, %v; want %s", again, err, tun.ID)
	}
	// By ID.
	byID, err := p.EnsureTunnel(ctx, cfg(), tunnel.Spec{Name: "renamed", ExistingID: tun.ID})
	if err != nil || byID.ID != tun.ID {
		t.Fatalf("ensure by id = %+v, %v", byID, err)
	}
	if len(f.tunnels) != 1 {
		t.Fatalf("tunnels created = %d, want 1", len(f.tunnels))
	}
	// A deleted ExistingID falls back to the name, and creates anew.
	f.tunnels[tun.ID].deleted = true
	fresh, err := p.EnsureTunnel(ctx, cfg(), tunnel.Spec{Name: "nurproxy-edge1", ExistingID: tun.ID})
	if err != nil || fresh.ID == tun.ID {
		t.Fatalf("ensure after delete = %+v, %v; want a new tunnel", fresh, err)
	}
	if _, err := p.EnsureTunnel(ctx, cfg(), tunnel.Spec{}); err == nil {
		t.Fatal("empty name accepted")
	}
}

func TestEnsureTunnelWithoutEditPermission(t *testing.T) {
	f, p := newFakeCF(t)
	f.denyWrite = true
	_, err := p.EnsureTunnel(context.Background(), cfg(), tunnel.Spec{Name: "x"})
	var pe *tunnel.PermissionError
	if !errors.As(err, &pe) || pe.Op != "create tunnels" || pe.Need != permTunnel {
		t.Fatalf("err = %v, want PermissionError on create", err)
	}
}

func TestSetRoutes(t *testing.T) {
	ctx := context.Background()
	f, p := newFakeCF(t)
	tun, err := p.EnsureTunnel(ctx, cfg(), tunnel.Spec{Name: "e"})
	if err != nil {
		t.Fatal(err)
	}
	routes := []tunnel.Route{
		{Hostname: "b.example.com", Service: "https://localhost:443", OriginServerName: "b.example.com"},
		{Hostname: "A.example.com", Service: "http://localhost:80"},
	}
	if err := p.SetRoutes(ctx, cfg(), tun.ID, routes); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Config struct {
			Ingress []map[string]any `json:"ingress"`
		} `json:"config"`
	}
	if err := json.Unmarshal(f.tunnels[tun.ID].config, &got); err != nil {
		t.Fatal(err)
	}
	ing := got.Config.Ingress
	if len(ing) != 3 {
		t.Fatalf("ingress = %v", ing)
	}
	if ing[0]["hostname"] != "a.example.com" || ing[0]["service"] != "http://localhost:80" || ing[0]["originRequest"] != nil {
		t.Fatalf("first rule = %v", ing[0])
	}
	if ing[1]["hostname"] != "b.example.com" || ing[1]["originRequest"].(map[string]any)["originServerName"] != "b.example.com" {
		t.Fatalf("second rule = %v", ing[1])
	}
	if _, has := ing[2]["hostname"]; has || ing[2]["service"] != "http_status:404" {
		t.Fatalf("catch-all = %v", ing[2])
	}

	// An empty set leaves only the catch-all.
	if err := p.SetRoutes(ctx, cfg(), tun.ID, nil); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(f.tunnels[tun.ID].config, &got)
	if len(got.Config.Ingress) != 1 {
		t.Fatalf("empty routes: ingress = %v", got.Config.Ingress)
	}

	bad := [][]tunnel.Route{
		{{Hostname: "x.example.com", Service: "ftp://localhost"}},
		{{Hostname: "nodot", Service: "http://localhost"}},
		{{Hostname: "x.example.com", Service: "http://localhost"}, {Hostname: "X.example.com", Service: "http://localhost"}},
		{{Hostname: "x.example.com", Service: "https://localhost", OriginServerName: "*.example.com"}},
	}
	for _, r := range bad {
		if err := p.SetRoutes(ctx, cfg(), tun.ID, r); err == nil {
			t.Fatalf("routes %v accepted", r)
		}
	}
}

func TestCheckHostname(t *testing.T) {
	ctx := context.Background()
	_, p := newFakeCF(t)
	tests := []struct {
		name     string
		zone     tunnel.ZoneRef
		wantCode string
	}{
		{"own zone by id", tunnel.ZoneRef{Name: "example.com", ExternalID: "zone-own", ProviderType: "cloudflare"}, ""},
		{"own zone by name", tunnel.ZoneRef{Name: "example.com", ProviderType: "cloudflare"}, ""},
		{"other account by id", tunnel.ZoneRef{Name: "other.org", ExternalID: "zone-other", ProviderType: "cloudflare"}, tunnel.CodeZoneNotInAccount},
		{"other account by name", tunnel.ZoneRef{Name: "other.org", ProviderType: "cloudflare"}, tunnel.CodeZoneNotInAccount},
		{"unknown zone id", tunnel.ZoneRef{Name: "gone.net", ExternalID: "zone-gone", ProviderType: "cloudflare"}, tunnel.CodeZoneNotInAccount},
		{"zone at hetzner", tunnel.ZoneRef{Name: "example.net", ProviderType: "hetzner"}, tunnel.CodeZoneProviderUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.CheckHostname(ctx, cfg(), "tid", "app."+tt.zone.Name, tt.zone)
			if tt.wantCode == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			var ze *tunnel.ZoneError
			if !errors.As(err, &ze) || ze.Code != tt.wantCode {
				t.Fatalf("err = %v, want code %s", err, tt.wantCode)
			}
		})
	}
}

func TestStatus(t *testing.T) {
	ctx := context.Background()
	f, p := newFakeCF(t)
	tun, _ := p.EnsureTunnel(ctx, cfg(), tunnel.Spec{Name: "e"})
	f.tunnels[tun.ID].status = "healthy"
	f.tunnels[tun.ID].conns = 4
	st, err := p.Status(ctx, cfg(), tun.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != tunnel.StateHealthy || st.Connections != 4 {
		t.Fatalf("status = %+v, want healthy with 4 connections (pending reconnect not counted)", st)
	}
	f.tunnels[tun.ID].status = "weird"
	st, _ = p.Status(ctx, cfg(), tun.ID)
	if st.State != tunnel.StateUnknown || st.Detail == "" {
		t.Fatalf("unknown status = %+v", st)
	}
	if _, err := p.Status(ctx, cfg(), "missing"); !errors.Is(err, tunnel.ErrTunnelNotFound) {
		t.Fatalf("missing tunnel: err = %v", err)
	}
}

func TestDeleteTunnel(t *testing.T) {
	ctx := context.Background()
	f, p := newFakeCF(t)
	tun, _ := p.EnsureTunnel(ctx, cfg(), tunnel.Spec{Name: "e"})
	f.connsUp = true
	if err := p.DeleteTunnel(ctx, cfg(), tun.ID); err != nil {
		t.Fatalf("delete with live connections: %v", err)
	}
	if !f.tunnels[tun.ID].deleted {
		t.Fatal("tunnel not deleted")
	}
	// Already gone counts as deleted.
	if err := p.DeleteTunnel(ctx, cfg(), tun.ID); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	if err := p.DeleteTunnel(ctx, cfg(), "never-existed"); err != nil {
		t.Fatalf("delete unknown: %v", err)
	}
	f.denyWrite = true
	var pe *tunnel.PermissionError
	f.tunnels["x"] = &fakeTunnel{id: "x", name: "x", status: "down"}
	if err := p.DeleteTunnel(ctx, cfg(), "x"); !errors.As(err, &pe) {
		t.Fatalf("delete without permission: err = %v", err)
	}
}

func TestRegistered(t *testing.T) {
	p, err := tunnel.Get("cloudflare")
	if err != nil {
		t.Fatal(err)
	}
	if p.Info().Name != "Cloudflare Tunnel" {
		t.Fatalf("registered = %+v", p.Info())
	}
}
