package proxymodel

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestClientIPValidate(t *testing.T) {
	tests := []struct {
		name string
		c    *ClientIP
		ok   bool
	}{
		{"nil", nil, true},
		{"cloudflare", &ClientIP{Source: ClientIPSourceCloudflare}, true},
		{"tunnel", &ClientIP{Source: ClientIPSourceTunnel}, true},
		{"empty", &ClientIP{}, false},
		{"unknown", &ClientIP{Source: "anything"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.c.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Validate() = %v, want ok %v", err, tt.ok)
			}
			r := Route{Host: "app.example.com", Upstream: Upstream{Addr: "10.0.0.4", Port: 80}, ClientIP: tt.c}
			if err := r.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Route.Validate() = %v, want ok %v", err, tt.ok)
			}
			if active := tt.c.Active(); active != (tt.ok && tt.c != nil) {
				t.Fatalf("Active() = %v", active)
			}
		})
	}
}

func TestClientIPTrust(t *testing.T) {
	cf := &ClientIP{Source: ClientIPSourceCloudflare}
	if cf.Header() != "CF-Connecting-IP" {
		t.Fatalf("Header() = %q", cf.Header())
	}
	nets := cf.TrustedProxies()
	if len(nets) != 22 {
		t.Fatalf("cloudflare networks = %d, want 22", len(nets))
	}
	for _, n := range nets {
		p, err := netip.ParsePrefix(n)
		if err != nil || p.Masked() != p {
			t.Errorf("cloudflare network %q is not a masked prefix: %v", n, err)
		}
		if p.Addr().IsLoopback() || p.Addr().IsPrivate() {
			t.Errorf("cloudflare network %q is not public", n)
		}
	}
	nets[0] = "0.0.0.0/0"
	if cf.TrustedProxies()[0] == "0.0.0.0/0" {
		t.Fatal("TrustedProxies returned the shared slice")
	}

	tunnel := &ClientIP{Source: ClientIPSourceTunnel}
	if got := strings.Join(tunnel.TrustedProxies(), ","); got != "127.0.0.1/32,::1/128" {
		t.Fatalf("tunnel trusted proxies = %s", got)
	}
	var none *ClientIP
	if none.Header() != "" || none.TrustedProxies() != nil {
		t.Fatal("nil ClientIP trusts something")
	}
	if (&ClientIP{Source: "x"}).TrustedProxies() != nil {
		t.Fatal("unknown source trusts something")
	}
}

// A route without ClientIP must encode as before, so the helper intent digest
// of existing routes stays the same and an older helper never sees the field.
func TestRouteClientIPOmittedWhenNil(t *testing.T) {
	raw, err := json.Marshal(Route{Host: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "ClientIP") {
		t.Fatalf("nil ClientIP encoded: %s", raw)
	}
	raw, err = json.Marshal(Route{Host: "app.example.com", ClientIP: &ClientIP{Source: ClientIPSourceTunnel}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"ClientIP":{"Source":"tunnel"}`) {
		t.Fatalf("ClientIP not encoded: %s", raw)
	}
}
