package nginx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestRenderWritesSharedErrorPage: every route showing the page uses one
// file per page digest, in a subdirectory of sites-available. Agents before
// the error page feature read every regular file there as a vhost (and
// skip directories), so the page must never sit beside the vhosts.
func TestRenderWritesSharedErrorPage(t *testing.T) {
	b, layout := newBackend(t, &fakeRunner{})
	html := `<p>down $host ${X} "; }</p>`
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	b.SetErrorPages([]proxymodel.ErrorPage{page}, []string{"app.example.com", "two.example.com"})
	pagePath := filepath.Join(layout.Available, proxy.ExistingErrorPageDirName, proxymodel.ErrorPageFileName(page.Digest))
	var first proxy.Artifact
	for i, host := range []string{"app.example.com", "two.example.com"} {
		route := proxymodel.Route{Host: host, Upstream: proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080}, TLS: proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff}, ErrorPage: &proxymodel.ErrorPageRef{Digest: page.Digest}}
		art, err := b.Render(context.Background(), route)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(art.Content, "alias "+pagePath+";") || strings.Contains(art.Content, "${X}") || len(art.Warnings) != 0 {
			t.Fatalf("vhost does not serve the page file (warnings %v):\n%s", art.Warnings, art.Content)
		}
		if err := b.Apply(context.Background(), []proxy.Artifact{art}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = art
		}
	}
	if got, err := os.ReadFile(pagePath); err != nil || string(got) != html {
		t.Fatalf("page file = %q, %v", got, err)
	}
	entries, err := os.ReadDir(layout.Available)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Type().IsRegular() && !IsManagedFile(e.Name()) {
			t.Fatalf("%s beside the vhosts would be read as a vhost by an older agent", e.Name())
		}
	}
	arts, err := b.ReadManaged(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range arts {
		if !IsManagedFile(filepath.Base(a.Target.Path)) {
			t.Fatalf("error page read back as a vhost: %s", a.Target.Path)
		}
	}
	// Removing one route keeps the page the other route still shows.
	if err := b.Remove(context.Background(), first.Target); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(pagePath); err != nil {
		t.Fatalf("shared page removed with one route: %v", err)
	}
	// Two pushes without the page remove it.
	b.SetErrorPages(nil, nil)
	b.SetErrorPages(nil, nil)
	if _, err := os.Lstat(pagePath); !os.IsNotExist(err) {
		t.Fatalf("page left after the pushes dropped it: %v", err)
	}
}

func TestRenderWithUnknownErrorPageWarns(t *testing.T) {
	b, _ := newBackend(t, &fakeRunner{})
	route := proxymodel.Route{Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080}, TLS: proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff}, ErrorPage: &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("x")}}
	art, err := b.Render(context.Background(), route)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(art.Content, "error_page") || len(art.Warnings) == 0 {
		t.Fatalf("missing page rendered or went unreported (warnings %v):\n%s", art.Warnings, art.Content)
	}
}
