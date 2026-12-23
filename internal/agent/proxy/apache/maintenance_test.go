package apache

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestMaintenanceCapability: the Apache backend renders maintenance (REQ-775)
// and reports it, so the orchestrator sends Route.Maintenance to it.
func TestMaintenanceCapability(t *testing.T) {
	b, _ := newDebianBackend(t, &fakeRunner{})
	if !b.Capabilities().Maintenance {
		t.Fatal("apache backend does not report the maintenance capability")
	}
}

// TestRenderWritesMaintenancePage: a route in maintenance serves the pushed
// maintenance page from the shared page directory in place of its error page,
// with Retry-After, and answers every request outside the allow list with 503.
func TestRenderWritesMaintenancePage(t *testing.T) {
	b, layout := newDebianBackend(t, &fakeRunner{})
	html := `<p>maintenance $host ${X} "; }</p>`
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	errorHTML := "<p>down</p>"
	errorPage := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(errorHTML), HTML: errorHTML}
	b.SetErrorPages([]proxymodel.ErrorPage{page, errorPage}, []string{"app.example.com"})
	route := proxymodel.Route{
		Host:        "app.example.com",
		Upstream:    proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080},
		TLS:         proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff},
		ErrorPage:   &proxymodel.ErrorPageRef{Digest: errorPage.Digest},
		Maintenance: &proxymodel.Maintenance{PageDigest: page.Digest, RetryAfter: "Thu, 24 Dec 2026 06:00:00 GMT", Allow: []string{"203.0.113.7"}},
	}
	art, err := b.Render(context.Background(), route)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(layout.Available, proxy.ExistingErrorPageDirName)
	pagePath := filepath.Join(dir, proxymodel.ErrorPageFileName(page.Digest))
	for _, want := range []string{"Alias " + proxymodel.ErrorPageURI + " " + pagePath + "\n", `Header always set Retry-After "Thu, 24 Dec 2026 06:00:00 GMT"`, "RewriteRule ^ - [R=503]", `RewriteCond expr "! -R '203.0.113.7'"`} {
		if !strings.Contains(art.Content, want) {
			t.Fatalf("vhost lacks %q (warnings %v):\n%s", want, art.Warnings, art.Content)
		}
	}
	if len(art.Warnings) != 0 || strings.Contains(art.Content, "${X}") {
		t.Fatalf("warnings %v or page inlined:\n%s", art.Warnings, art.Content)
	}
	if got, err := os.ReadFile(pagePath); err != nil || string(got) != html {
		t.Fatalf("maintenance page file = %q, %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, proxymodel.ErrorPageFileName(errorPage.Digest))); !os.IsNotExist(err) {
		t.Fatalf("error page written although the route serves the maintenance page: %v", err)
	}
}

// TestRenderWithUnknownMaintenancePageStill503: without the page file the
// route warns and still never proxies a request outside the allow list.
func TestRenderWithUnknownMaintenancePageStill503(t *testing.T) {
	b, _ := newDebianBackend(t, &fakeRunner{})
	route := proxymodel.Route{
		Host:        "app.example.com",
		Upstream:    proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080},
		TLS:         proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff},
		Maintenance: &proxymodel.Maintenance{PageDigest: proxymodel.ErrorPageDigest("x")},
	}
	art, err := b.Render(context.Background(), route)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(art.Content, "RewriteRule ^ - [R=503]") || strings.Contains(art.Content, "ErrorDocument") {
		t.Fatalf("vhost without the page does not answer 503 alone:\n%s", art.Content)
	}
	if len(art.Warnings) != 1 || !strings.HasPrefix(art.Warnings[0], "maintenance:") {
		t.Fatalf("warnings = %v, want one maintenance warning", art.Warnings)
	}
}
