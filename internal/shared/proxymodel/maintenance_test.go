package proxymodel

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMaintenanceValidate(t *testing.T) {
	digest := ErrorPageDigest("<p>maintenance</p>")
	end := RetryAfterValue(time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC))
	many := make([]string, MaxMaintenanceAllow+1)
	for i := range many {
		many[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	for _, tc := range []struct {
		name string
		m    *Maintenance
		ok   bool
	}{
		{"nil", nil, true},
		{"page only", &Maintenance{PageDigest: digest}, true},
		{"with end and allow", &Maintenance{PageDigest: digest, RetryAfter: end, Allow: []string{"10.0.0.0/8", "2001:db8::1"}}, true},
		{"allow at the limit", &Maintenance{PageDigest: digest, Allow: many[:MaxMaintenanceAllow]}, true},
		{"no page", &Maintenance{}, false},
		{"uppercase digest", &Maintenance{PageDigest: strings.ToUpper(digest)}, false},
		{"retry-after in seconds", &Maintenance{PageDigest: digest, RetryAfter: "3600"}, false},
		{"retry-after not GMT", &Maintenance{PageDigest: digest, RetryAfter: "Thu, 24 Dec 2026 18:00:00 CET"}, false},
		{"retry-after with a line break", &Maintenance{PageDigest: digest, RetryAfter: end + "\r\nX-Evil: 1"}, false},
		{"bad allow entry", &Maintenance{PageDigest: digest, Allow: []string{"10.0.0.0/33"}}, false},
		{"allow over the limit", &Maintenance{PageDigest: digest, Allow: many}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.m.Validate(); (err == nil) != tc.ok {
				t.Fatalf("Validate() = %v, want ok %v", err, tc.ok)
			}
		})
	}
	if end != "Thu, 24 Dec 2026 18:00:00 GMT" {
		t.Fatalf("RetryAfterValue = %q", end)
	}
}

func maintenanceRoute(m *Maintenance) Route {
	return Route{Host: "app.example.test", Upstream: Upstream{Addr: "10.0.0.4", Port: 8080}, Maintenance: m}
}

// The maintenance page travels in IntentSet.ErrorPages; a route naming a
// page the set does not carry is refused like a missing error page.
func TestIntentSetMaintenancePage(t *testing.T) {
	page := ErrorPage{Digest: ErrorPageDigest("<p>maintenance</p>"), HTML: "<p>maintenance</p>"}
	route := maintenanceRoute(&Maintenance{PageDigest: page.Digest, Allow: []string{"192.0.2.1"}})
	if err := route.Validate(); err != nil {
		t.Fatalf("route in maintenance rejected: %v", err)
	}
	set := IntentSet{Intents: []RouteIntent{{ArtifactID: "dom-1", Backend: "caddy", Route: route}}, ErrorPages: []ErrorPage{page}}
	if err := set.Validate(); err != nil {
		t.Fatalf("set with its maintenance page rejected: %v", err)
	}
	set.ErrorPages = nil
	if err := set.Validate(); err == nil || !strings.Contains(err.Error(), "maintenance page") {
		t.Fatalf("set without the maintenance page: %v", err)
	}
	bad := maintenanceRoute(&Maintenance{PageDigest: page.Digest, Allow: []string{"not-an-ip"}})
	if err := bad.Validate(); err == nil {
		t.Fatal("route with a bad allow entry accepted")
	}
	reserved := maintenanceRoute(&Maintenance{PageDigest: page.Digest})
	reserved.PathRoutes = []PathRoute{{Path: ErrorPageURI, Upstream: Upstream{Addr: "10.0.0.5", Port: 80}}}
	if err := reserved.Validate(); err == nil {
		t.Fatal("path route on the page URI accepted for a route in maintenance")
	}
}

// TestRouteWithoutMaintenanceKeepsItsBytes guards the compatibility rule: a
// route without maintenance encodes exactly as before the field existed.
func TestRouteWithoutMaintenanceKeepsItsBytes(t *testing.T) {
	raw, err := json.Marshal(maintenanceRoute(nil))
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	if _, ok := keys["Maintenance"]; ok || strings.Contains(strings.ToLower(string(raw)), "maintenance") {
		t.Fatalf("route without maintenance names it: %s", raw)
	}
	with, err := json.Marshal(maintenanceRoute(&Maintenance{PageDigest: ErrorPageDigest("x")}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(with), `"Maintenance":{"PageDigest":"`) || strings.Contains(string(with), "RetryAfter") || strings.Contains(string(with), "Allow\":") {
		t.Fatalf("route in maintenance without end time or allow list = %s", with)
	}
}
