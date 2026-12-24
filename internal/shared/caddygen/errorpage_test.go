package caddygen

import (
	"bytes"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// hostileErrorPagePaths would carry placeholders or a path traversal into
// file_server, or point outside a plain .html file.
var hostileErrorPagePaths = []string{
	"relative/errorpage.html",
	"/etc/x/../errorpage.html",
	"/etc/x/errorpage.html; include /etc/passwd",
	"/etc/x/errorpage.html }",
	"/etc/x/{env.HOME}.html",
	"/etc/x/{file./etc/hostname}.html",
	"/etc/x/$host.html",
	"/etc/x/${HOME}.html",
	"/etc/x/error page.html",
	"/etc/x/\"q\".html",
	"/etc/x/x#.html",
	"/etc/x/x\n.html",
	"/etc/x/errorpage.conf",
}

// TestGenerateRoute_errorPageOnlyWhenSet pins that the error page path alone
// changes nothing, and that a route with an ErrorPage but no path renders as
// before.
func TestGenerateRoute_errorPageOnlyWhenSet(t *testing.T) {
	for name, r := range map[string]proxymodel.Route{"full": goldenFullRoute(), "plain": {
		Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080},
	}} {
		t.Run(name, func(t *testing.T) {
			want, err := GenerateRoute(r)
			if err != nil {
				t.Fatal(err)
			}
			got, err := GenerateRouteWith(r, RouteOptions{ErrorPagePath: "/var/lib/x/errorpage-app.example.com.html"})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("path without ErrorPage changed the route:\n%s", got)
			}
			r.ErrorPage = &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>down</p>")}
			got, err = GenerateRoute(r)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("ErrorPage without a path changed the route:\n%s", got)
			}
		})
	}
}

func TestGenerateRoute_errorPageRefusesHostileInput(t *testing.T) {
	base := func() proxymodel.Route {
		return proxymodel.Route{
			Host:      "app.example.com",
			Upstream:  proxymodel.Upstream{Addr: "10.0.0.4", Port: 8080},
			ErrorPage: &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>down</p>")},
		}
	}
	for _, p := range hostileErrorPagePaths {
		if raw, err := GenerateRouteWith(base(), RouteOptions{ErrorPagePath: p}); err == nil {
			t.Errorf("path %q rendered:\n%s", p, raw)
		}
	}
	for _, digest := range []string{"", "x", "{env.HOME}", strings.Repeat("A", 64)} {
		r := base()
		r.ErrorPage = &proxymodel.ErrorPageRef{Digest: digest}
		if _, err := GenerateRouteWith(r, RouteOptions{ErrorPagePath: "/var/lib/x/errorpage-app.example.com.html"}); err == nil {
			t.Errorf("digest %q rendered", digest)
		}
	}
}

// TestGenerateRoute_errorPageNeverInlinesHTML pins that the page is served
// from its file: a static_response body would expand {env.*} and {file.*}
// placeholders in the HTML. The only static_response answers other errors and
// has no body.
func TestGenerateRoute_errorPageNeverInlinesHTML(t *testing.T) {
	r := goldenFullRoute()
	r.ErrorPage = &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>{env.HOME}</p>")}
	raw, err := GenerateRouteWith(r, RouteOptions{ErrorPagePath: "/var/lib/x/errorpage-app.example.com.html"})
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(raw), `"errors":`)
	if i < 0 {
		t.Fatalf("route has no error routes:\n%s", raw)
	}
	for _, s := range []string{"<p>", `"body"`, `"templates"`, "env.HOME"} {
		if strings.Contains(string(raw)[i:], s) {
			t.Errorf("error routes contain %s:\n%s", s, raw[i:])
		}
	}
}
