package reconciler

import (
	"strings"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestBuildDesired_manualCaddyRouteKeepsServerSettings: Caddy keeps
// certificates and trusted proxies on the server, so an edited route still
// pushes the domain's TLS policy and client address source. Without them the
// host loses its certificate, and an IP list in the route matches the
// Cloudflare edge instead of the visitor.
func TestBuildDesired_manualCaddyRouteKeepsServerSettings(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)
	proxied := true
	dom.Proxied = &proxied
	if err := d.UpdateDomain(dom); err != nil {
		t.Fatal(err)
	}
	const content = `{"@id":"domain-app-example-com","match":[{"host":["app.example.com"]}],"handle":[]}`
	if err := d.CreateConfigArtifact(&models.ConfigArtifact{
		ID: artifactIDForDomain(dom.ID), AgentID: agent.ID, Backend: "caddy", DomainID: &dom.ID,
		Target: models.Target{Kind: "caddy-route", Path: "caddy:route:domain-app-example-com"},
		Source: models.ArtifactSourceManual, Content: content, Enabled: true,
	}, "test", ""); err != nil {
		t.Fatal(err)
	}
	r := New(d, newMockAgentClient(), time.Minute)
	intent := func() proxymodel.Route {
		t.Helper()
		desired, _, err := r.buildDesiredRoutes(agent)
		if err != nil {
			t.Fatal(err)
		}
		return desired["app.example.com"].intent
	}

	agent.ProxyCapabilities = &models.ProxyCapabilities{ClientIPHeader: true}
	got := intent()
	if got.Raw.Content != content {
		t.Fatalf("raw content = %q, want it unchanged", got.Raw.Content)
	}
	if got.TLS.Policy != proxymodel.TLSPolicyCentral {
		t.Errorf("TLS policy = %q, want central", got.TLS.Policy)
	}
	if got.ClientIP == nil || got.ClientIP.Source != proxymodel.ClientIPSourceCloudflare {
		t.Errorf("client address source = %+v, want cloudflare", got.ClientIP)
	}

	agent.DNSMode = models.DNSModeTunnel
	if got := intent(); got.ClientIP == nil || got.ClientIP.Source != proxymodel.ClientIPSourceTunnel {
		t.Errorf("client address source on a tunnel edge = %+v, want tunnel", got.ClientIP)
	}

	agent.ProxyCapabilities = nil
	if got := intent(); got.ClientIP != nil {
		t.Errorf("agent without the capability got a client address source: %+v", got.ClientIP)
	}
}

// TestBuildDesired_fallbackKeepsRouteID: an older agent replaces and deletes
// a route pushed over its local API by the ID it derives from the host.
func TestBuildDesired_fallbackKeepsRouteID(t *testing.T) {
	d := testDB(t)
	_, _, agent, _, dom := setupScenario(t, d)
	dom.Subdomain = "my-app"
	if err := d.UpdateDomain(dom); err != nil {
		t.Fatal(err)
	}
	desired, _, err := New(d, newMockAgentClient(), time.Minute).buildDesiredRoutes(agent)
	if err != nil {
		t.Fatal(err)
	}
	if route := string(desired["my-app.example.com"].route); !strings.Contains(route, `"@id":"domain-my-app-example-com"`) {
		t.Errorf("fallback route has a new ID: %s", route)
	}
}
