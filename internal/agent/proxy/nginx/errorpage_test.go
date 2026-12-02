package nginx

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestRenderWritesErrorPageBesideVhost(t *testing.T) {
	b, layout := newBackend(t, &fakeRunner{})
	html := `<p>down $host ${X} "; }</p>`
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	b.SetErrorPages([]proxymodel.ErrorPage{page}, []string{"app.example.com"})
	route := proxymodel.Route{Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080}, TLS: proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff}, ErrorPage: &proxymodel.ErrorPageRef{Digest: page.Digest}}
	art, err := b.Render(context.Background(), route)
	if err != nil {
		t.Fatal(err)
	}
	pagePath := strings.TrimSuffix(layout.AvailablePath(route.Host), confSuffix) + errorPageSuffix
	if !strings.Contains(art.Content, "alias "+pagePath+";") || strings.Contains(art.Content, "${X}") || len(art.Warnings) != 0 {
		t.Fatalf("vhost does not serve the page file (warnings %v):\n%s", art.Warnings, art.Content)
	}
	if got, err := os.ReadFile(pagePath); err != nil || string(got) != html {
		t.Fatalf("page file = %q, %v", got, err)
	}
	// The sidecar is not a vhost.
	arts, err := b.ReadManaged(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range arts {
		if strings.HasSuffix(a.Target.Path, errorPageSuffix) {
			t.Fatalf("error page read back as a vhost: %s", a.Target.Path)
		}
	}
	if err := b.Remove(context.Background(), art.Target); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(pagePath); !os.IsNotExist(err) {
		t.Fatalf("page left after Remove: %v", err)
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
