package nginxgen

import (
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// hostileErrorPagePaths would carry config syntax into the rendered config
// or point outside a plain .html file.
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

// TestRender_errorPageOnlyWhenSet pins that the error page path alone changes
// nothing: without Route.ErrorPage every golden case renders byte for byte as
// before.
func TestRender_errorPageOnlyWhenSet(t *testing.T) {
	for _, tc := range goldenCases() {
		if tc.input.Route.ErrorPage != nil {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			want, err := Render(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			in := tc.input
			in.ErrorPagePath = "/etc/x/errorpage-app.example.com.html"
			got, err := Render(in)
			if err != nil {
				t.Fatal(err)
			}
			if got.Server != want.Server || len(got.Warnings) != len(want.Warnings) {
				t.Fatalf("path without ErrorPage changed the render:\n%s", got.Server)
			}
		})
	}
}

func TestRender_errorPageWithoutPathWarns(t *testing.T) {
	plain, err := Render(Input{Route: baseRoute()})
	if err != nil {
		t.Fatal(err)
	}
	r := baseRoute()
	r.ErrorPage = &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>down</p>")}
	res, err := Render(Input{Route: r})
	if err != nil {
		t.Fatal(err)
	}
	if res.Server != plain.Server {
		t.Fatalf("error page without a path rendered something:\n%s", res.Server)
	}
	if len(res.Warnings) != 1 || res.Warnings[0].Option != "error_page" {
		t.Fatalf("warnings = %v, want one error_page warning", res.Warnings)
	}
}

func TestRender_errorPageRefusesHostileInput(t *testing.T) {
	page := &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("<p>down</p>")}
	for _, p := range hostileErrorPagePaths {
		r := baseRoute()
		r.ErrorPage = page
		if res, err := Render(Input{Route: r, ErrorPagePath: p}); err == nil {
			t.Errorf("path %q rendered:\n%s", p, res.Server)
		}
	}
	for _, digest := range []string{"", "x", `"; } location / {`, strings.Repeat("A", 64)} {
		r := baseRoute()
		r.ErrorPage = &proxymodel.ErrorPageRef{Digest: digest}
		if _, err := Render(Input{Route: r, ErrorPagePath: "/etc/x/errorpage-app.example.com.html"}); err == nil {
			t.Errorf("digest %q rendered", digest)
		}
	}
	r := baseRoute()
	r.ErrorPage = page
	r.PathRoutes = []proxymodel.PathRoute{{Match: proxymodel.PathMatchExact, Path: proxymodel.ErrorPageURI, Upstream: proxymodel.Upstream{Addr: "10.0.0.5", Port: 80}}}
	if _, err := Render(Input{Route: r, ErrorPagePath: "/etc/x/errorpage-app.example.com.html"}); err == nil {
		t.Errorf("path route on %s rendered next to the error page", proxymodel.ErrorPageURI)
	}
}
