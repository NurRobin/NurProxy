package caddygen

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestGenerateServerClientIP(t *testing.T) {
	plain := proxymodel.Route{Host: "a.example.com"}
	cf := proxymodel.Route{Host: "b.example.com", ClientIP: &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceCloudflare}}
	cf2 := proxymodel.Route{Host: "c.example.com", ClientIP: &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceCloudflare}}
	tunnel := proxymodel.Route{Host: "d.example.com", ClientIP: &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceTunnel}}
	raw := proxymodel.Route{Host: "e.example.com", ClientIP: &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceTunnel}, Raw: proxymodel.RawConfig{Backend: "caddy", Content: "{}"}}

	if got := GenerateServerClientIP(nil); !got.IsZero() {
		t.Fatalf("no routes: %+v", got)
	}
	if got := GenerateServerClientIP([]proxymodel.Route{plain}); !got.IsZero() {
		t.Fatalf("routes without ClientIP set server keys: %+v", got)
	}
	// The content of a raw route may match on client_ip, so it counts too.
	if got := GenerateServerClientIP([]proxymodel.Route{plain, raw}); got.IsZero() || strings.Join(got.TrustedProxies.Ranges, ",") != "127.0.0.1/32,::1/128" {
		t.Fatalf("raw route with ClientIP lost its trusted proxies: %+v", got.TrustedProxies)
	}
	got := GenerateServerClientIP([]proxymodel.Route{plain, cf, cf2})
	if got.TrustedProxies == nil || got.TrustedProxies.Source != "static" || len(got.TrustedProxies.Ranges) != len(proxymodel.CloudflareNetworks()) {
		t.Fatalf("cloudflare: %+v", got.TrustedProxies)
	}
	if strings.Join(got.ClientIPHeaders, ",") != "CF-Connecting-IP" {
		t.Fatalf("headers = %v", got.ClientIPHeaders)
	}
	got = GenerateServerClientIP([]proxymodel.Route{tunnel, cf})
	ranges := strings.Join(got.TrustedProxies.Ranges, ",")
	if !strings.Contains(ranges, "127.0.0.1/32") || !strings.Contains(ranges, "173.245.48.0/20") {
		t.Fatalf("mixed ranges = %s", ranges)
	}
	again := GenerateServerClientIP([]proxymodel.Route{cf, tunnel})
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatalf("route order changes the server config:\n%s\n%s", a, b)
	}
	zero, _ := json.Marshal(ServerClientIP{})
	if string(zero) != "{}" {
		t.Fatalf("zero value encodes as %s", zero)
	}
}

func TestGenerateRouteClientIP(t *testing.T) {
	r := goldenFullRoute()
	without, err := GenerateRoute(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"remote_ip"`, `{http.request.remote.host}`} {
		if !strings.Contains(string(without), s) {
			t.Fatalf("route without ClientIP lacks %s", s)
		}
	}
	if strings.Contains(string(without), "client_ip") {
		t.Fatal("route without ClientIP uses client_ip")
	}
	r.ClientIP = &proxymodel.ClientIP{Source: proxymodel.ClientIPSourceCloudflare}
	with, err := GenerateRoute(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"remote_ip"`, `{http.request.remote.host}`} {
		if strings.Contains(string(with), s) {
			t.Fatalf("route with ClientIP still uses %s", s)
		}
	}
}

func TestConfigFromDomainClientIP(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name    string
		proxied *bool
		raw     string // backend of a raw config
		want    bool
	}{
		{"proxied", &on, "", true},
		{"dns only", &off, "", false},
		{"not set", nil, "", false},
		{"proxied raw nginx", &on, "nginx", false},
		{"proxied raw caddy", &on, "caddy", true},
		{"dns only raw caddy", &off, "caddy", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := models.Domain{Subdomain: "app", Port: 80, Proxied: tt.proxied}
			if tt.raw != "" {
				d.ProxyConfig.RawConfig = models.RawConfig{Backend: tt.raw, Content: "{}"}
			}
			r := ConfigFromDomain(d, "app.example.com", "10.0.0.4", nil)
			if got := r.ClientIP.Active(); got != tt.want {
				t.Fatalf("ClientIP = %+v, want active %v", r.ClientIP, tt.want)
			}
			if tt.want && r.ClientIP.Source != proxymodel.ClientIPSourceCloudflare {
				t.Fatalf("source = %q", r.ClientIP.Source)
			}
		})
	}
}
