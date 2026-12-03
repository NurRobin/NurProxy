package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/provider"
)

func TestRouteValidate(t *testing.T) {
	tests := []struct {
		name    string
		r       Route
		wantErr bool
	}{
		{"https", Route{Hostname: "app.example.com", Service: "https://localhost:443", OriginServerName: "app.example.com"}, false},
		{"http no port", Route{Hostname: "app.example.com", Service: "http://localhost"}, false},
		{"wildcard host", Route{Hostname: "*.example.com", Service: "http://localhost:80"}, false},
		{"single label", Route{Hostname: "localhost", Service: "http://localhost"}, true},
		{"bad label", Route{Hostname: "a_b.example.com", Service: "http://localhost"}, true},
		{"tcp service", Route{Hostname: "a.example.com", Service: "tcp://localhost:22"}, true},
		{"no host", Route{Hostname: "a.example.com", Service: "http://"}, true},
		{"bad port", Route{Hostname: "a.example.com", Service: "http://localhost:99999"}, true},
		{"wildcard sni", Route{Hostname: "a.example.com", Service: "https://localhost", OriginServerName: "*.example.com"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.r.Validate(); (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateRoutesDuplicate(t *testing.T) {
	err := ValidateRoutes([]Route{
		{Hostname: "a.example.com", Service: "http://localhost"},
		{Hostname: "A.EXAMPLE.COM", Service: "http://localhost"},
	})
	if err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckZoneProvider(t *testing.T) {
	cf := Info{Name: "CF", ZoneProviders: []string{"cloudflare"}}
	if err := CheckZoneProvider(cf, "a.example.com", ZoneRef{Name: "example.com", ProviderType: "cloudflare"}); err != nil {
		t.Fatal(err)
	}
	err := CheckZoneProvider(cf, "a.example.com", ZoneRef{Name: "example.com", ProviderType: "desec"})
	var ze *ZoneError
	if !errors.As(err, &ze) || ze.Code != CodeZoneProviderUnsupported {
		t.Fatalf("err = %v", err)
	}
	// No list: any DNS provider (a plain-CNAME tunnel type).
	if err := CheckZoneProvider(Info{DNS: DNSCNAME}, "a.example.com", ZoneRef{ProviderType: "rfc2136"}); err != nil {
		t.Fatal(err)
	}
}

func TestErrorTexts(t *testing.T) {
	pe := &PermissionError{Provider: "x", Op: "create tunnels", Need: "Tunnel Edit", Detail: "403"}
	if !strings.Contains(pe.Error(), "Tunnel Edit") || !strings.Contains(pe.Error(), "403") {
		t.Fatal(pe.Error())
	}
	ze := &ZoneError{Code: CodeZoneNotInAccount, Hostname: "a.b.c", Zone: "b.c"}
	if !strings.Contains(ze.Error(), "account") {
		t.Fatal(ze.Error())
	}
}

func TestFormInfoKeepsSecrets(t *testing.T) {
	info := Info{ID: "t", ConfigFields: []provider.ConfigField{
		{Key: "account_id", Required: true},
		{Key: "api_token", Secret: true, Required: true},
	}}
	stored := json.RawMessage(`{"account_id":"a","api_token":"secret"}`)
	merged, err := provider.KeepSecrets(info.FormInfo(), stored, json.RawMessage(`{"account_id":"b","api_token":""}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(merged), `"api_token":"secret"`) || !strings.Contains(string(merged), `"account_id":"b"`) {
		t.Fatalf("merged = %s", merged)
	}
	pub := provider.PublicConfig(info.FormInfo(), stored)
	if _, has := pub["api_token"]; has || pub["account_id"] != "a" {
		t.Fatalf("public = %v", pub)
	}
}

type stub struct{ id string }

func (s stub) Info() Info                    { return Info{ID: s.id} }
func (s stub) ConfigSchema() json.RawMessage { return nil }
func (s stub) ValidateConfig(context.Context, json.RawMessage) error {
	return nil
}
func (s stub) EnsureTunnel(context.Context, json.RawMessage, Spec) (Tunnel, error) {
	return Tunnel{}, nil
}
func (s stub) SetRoutes(context.Context, json.RawMessage, string, []Route) error { return nil }
func (s stub) CheckHostname(context.Context, json.RawMessage, string, string, ZoneRef) error {
	return nil
}
func (s stub) Status(context.Context, json.RawMessage, string) (Status, error) {
	return Status{}, nil
}
func (s stub) DeleteTunnel(context.Context, json.RawMessage, string) error { return nil }

func TestRegistry(t *testing.T) {
	Register(stub{"zz-test-b"})
	Register(stub{"zz-test-a"})
	if _, err := Get("zz-test-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := Get("zz-missing"); err == nil {
		t.Fatal("unknown type found")
	}
	list := List()
	ia, ib := -1, -1
	for i, info := range list {
		switch info.ID {
		case "zz-test-a":
			ia = i
		case "zz-test-b":
			ib = i
		}
	}
	if ia < 0 || ib < 0 || ia > ib {
		t.Fatalf("list not sorted by ID: %v", list)
	}
}
