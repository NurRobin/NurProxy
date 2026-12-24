package caddygen

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestBodyLimit(t *testing.T) {
	for in, want := range map[string]int64{
		"":                     0,
		"0":                    0,
		"unlimited":            0,
		" Unlimited ":          0,
		"1000":                 1000,
		"512b":                 512,
		"10m":                  10 << 20,
		"10MB":                 10 << 20,
		" 10 mb ":              10 << 20,
		"16k":                  16 << 10,
		"1G":                   1 << 30,
		"99999999999999999999": math.MaxInt64,
		"9999999999g":          math.MaxInt64,
	} {
		if got, err := bodyLimit(in); err != nil || got != want {
			t.Errorf("bodyLimit(%q) = %d, %v, want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"ten", "10x", "1.5m", "-1", "m"} {
		if got, err := bodyLimit(in); err == nil {
			t.Errorf("bodyLimit(%q) = %d, want an error", in, got)
		}
	}
}

// TestGenerateRoute_errorPageKeepsOtherErrors: Caddy ends an error no error
// route handles as an empty 200, so the last route must answer every error
// with its own status.
func TestGenerateRoute_errorPageKeepsOtherErrors(t *testing.T) {
	r := goldenFullRoute()
	r.ErrorPage = &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>down</p>")}
	routes, err := errorPageRoutes(r, "/var/lib/x/errorpage-app.example.com.html")
	if err != nil {
		t.Fatal(err)
	}
	if len(routes.Routes) != 2 {
		t.Fatalf("error routes = %d, want the page and the rest", len(routes.Routes))
	}
	page, rest := routes.Routes[0], routes.Routes[1]
	if !page.Terminal || page.Match == nil {
		t.Errorf("page route must match its statuses and end there: %+v", page)
	}
	want := []interface{}{StaticResponse{Handler: "static_response", StatusCode: "{http.error.status_code}"}}
	if rest.Match != nil || !reflect.DeepEqual(rest.Handle, want) {
		t.Errorf("last error route = %+v, want %+v without a matcher", rest, want)
	}
	// Conditional and Range headers would shorten the page to nothing.
	raw, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range partialRequestHeaders {
		if !strings.Contains(string(raw), `"`+h+`"`) {
			t.Errorf("page route keeps request header %s", h)
		}
	}
}

// TestReverseProxy_host: Caddy 2.11 and newer replace the Host sent to an
// HTTPS upstream unless the route sets it.
func TestReverseProxy_host(t *testing.T) {
	visitor := []string{"{http.request.hostport}"}
	tests := []struct {
		name    string
		scheme  proxymodel.Scheme
		headers map[string]string
		want    map[string][]string
	}{
		{"http upstream", proxymodel.SchemeHTTP, nil, map[string][]string{}},
		{"https upstream", proxymodel.SchemeHTTPS, nil, map[string][]string{"Host": visitor}},
		{"operator's host wins", proxymodel.SchemeHTTPS, map[string]string{"Host": "own.example.net"}, map[string][]string{"Host": {"own.example.net"}}},
		{"whatever its case", proxymodel.SchemeHTTPS, map[string]string{"host": "own.example.net"}, map[string][]string{"host": {"own.example.net"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := proxymodel.Route{Host: "app.example.com", RequestHeaders: tt.headers}
			rp := reverseProxy(r, proxymodel.Upstream{Addr: "10.0.0.4", Port: 8443}, tt.scheme, false)
			got := map[string][]string{}
			for k, v := range rp.Headers.Request.Set {
				if strings.EqualFold(k, "Host") {
					got[k] = v
				}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Host = %v, want %v", got, tt.want)
			}
		})
	}
	r := proxymodel.Route{Host: "app.example.com", RequestHeaders: map[string]string{"x-real-ip": "192.0.2.1"}}
	set := reverseProxy(r, proxymodel.Upstream{Addr: "10.0.0.4", Port: 80}, proxymodel.SchemeHTTP, false).Headers.Request.Set
	if _, both := set["X-Real-IP"]; both {
		t.Errorf("default X-Real-IP next to the operator's x-real-ip: %v", set)
	}
}

// TestRouteID: Caddy refuses a second route with the same @id. A host no
// other host can collide with keeps the ID it always had.
func TestRouteID(t *testing.T) {
	seen := map[string]string{}
	for host, plain := range map[string]string{
		"example.com":     "domain-example-com",
		"a.b.example.com": "domain-a-b-example-com",
		"*.example.com":   "",
		"a-b.example.com": "",
		"a_b.example.com": "",
	} {
		id := routeID(host, false)
		if plain != "" && id != plain {
			t.Errorf("routeID(%s) = %s, want the unchanged %s", host, id, plain)
		}
		if other, dup := seen[id]; dup {
			t.Errorf("%s and %s share @id %s", host, other, id)
		}
		seen[id] = host
		if got, want := routeID(host, true), "domain-"+slugify(host); got != want {
			t.Errorf("legacy routeID(%s) = %s, want %s", host, got, want)
		}
	}
}

// TestGenerateRoute_rawLegacyRouteID: a raw route with the @id its host had
// before colliding hosts got their own must not take the @id of another host.
func TestGenerateRoute_rawLegacyRouteID(t *testing.T) {
	const legacy = `{ "handle": [{"@id": "domain-example-com", "body": "<a>"}],  "@id" : "domain-example-com", "terminal": true }`
	current := strings.Replace(legacy, `"@id" : "domain-example-com"`, `"@id" : "`+routeID("*.example.com", false)+`"`, 1)
	for _, tt := range []struct {
		name, host, content, want string
		opts                      RouteOptions
	}{
		{name: "legacy ID", host: "*.example.com", content: legacy, want: current},
		{name: "current ID", host: "*.example.com", content: current, want: current},
		{name: "older agent", host: "*.example.com", content: legacy, want: legacy, opts: RouteOptions{LegacyRouteID: true}},
		{name: "host that keeps its ID", host: "example.com", content: legacy, want: legacy},
		{name: "own ID", host: "*.example.com", content: `{"@id":"mine"}`, want: `{"@id":"mine"}`},
		{name: "no ID", host: "*.example.com", content: `{"terminal":true}`, want: `{"terminal":true}`},
		{name: "ID is no string", host: "*.example.com", content: `{"@id":1}`, want: `{"@id":1}`},
		{name: "no object", host: "*.example.com", content: `[]`, want: `[]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			route := proxymodel.Route{Host: tt.host, Raw: proxymodel.RawConfig{Backend: "caddy", Content: tt.content}}
			got, err := GenerateRouteWith(route, tt.opts)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("route = %s\nwant    %s", got, tt.want)
			}
		})
	}
}

func TestGenerateRoute_rateLimitZones(t *testing.T) {
	zone := func(host string, perSecond float64) (name, window string, events float64) {
		t.Helper()
		raw, err := GenerateRoute(proxymodel.Route{
			Host:      host,
			Upstream:  proxymodel.Upstream{Addr: "10.0.0.1", Port: 80},
			RateLimit: proxymodel.RateLimit{RequestsPerSecond: perSecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		var h struct {
			Zones map[string]struct {
				Window string  `json:"window"`
				Events float64 `json:"max_events"`
			} `json:"rate_limits"`
		}
		if err := json.Unmarshal([]byte(mainRouteHandlers(t, raw)[0]), &h); err != nil {
			t.Fatal(err)
		}
		if len(h.Zones) != 1 {
			t.Fatalf("zones = %+v, want one", h.Zones)
		}
		for name, z := range h.Zones {
			return name, z.Window, z.Events
		}
		return
	}
	a, _, _ := zone("a.example.com", 100)
	b, _, _ := zone("b.example.com", 1)
	if a == b {
		t.Errorf("two hosts share the counters of zone %q", a)
	}
	for _, tt := range []struct {
		perSecond, events float64
		window            string
	}{
		{25, 25, "1s"}, {1, 1, "1s"}, {0.5, 1, "2s"}, {0.01, 1, "1m40s"}, {1e-300, 1, "24h0m0s"},
	} {
		if _, window, events := zone("a.example.com", tt.perSecond); events != tt.events || window != tt.window {
			t.Errorf("%v/s = %v per %s, want %v per %s", tt.perSecond, events, window, tt.events, tt.window)
		}
	}
}

func TestManualRoute(t *testing.T) {
	on := true
	d := models.Domain{Subdomain: "app", Proxied: &on, ProxyConfig: models.ProxyConfig{TLSPolicy: "self-acme"}}
	caddy := ManualRoute(d, "app.example.com", "caddy", "{}")
	if caddy.TLS.Policy != proxymodel.TLSPolicySelfACME || caddy.ClientIP == nil || caddy.ClientIP.Source != proxymodel.ClientIPSourceCloudflare {
		t.Errorf("raw Caddy route lost its server settings: %+v", caddy)
	}
	want := proxymodel.Route{Host: "app.example.com", Raw: proxymodel.RawConfig{Backend: "nginx", Content: "server {}"}}
	if got := ManualRoute(d, "app.example.com", "nginx", "server {}"); !reflect.DeepEqual(got, want) {
		t.Errorf("raw nginx route = %+v, want %+v", got, want)
	}
}
