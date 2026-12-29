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

// TestRenderWritesSharedErrorPageInConfD: on the RHEL layout httpd includes
// conf.d/*.conf, and agents before the error page feature read every regular
// file there as a vhost. The shared page lives in a subdirectory, which
// neither the include nor an older agent picks up.
func TestRenderWritesSharedErrorPageInConfD(t *testing.T) {
	b, layout := newRHELBackend(t, &fakeRunner{})
	html := `<p>down ${HOME} %{REQUEST_URI}</p>`
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	b.SetErrorPages([]proxymodel.ErrorPage{page}, []string{"app.example.com"})
	route := proxymodel.Route{Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080}, TLS: proxymodel.TLSConfig{Policy: proxymodel.TLSPolicyOff}, ErrorPage: &proxymodel.ErrorPageRef{Digest: page.Digest}}
	art, err := b.Render(context.Background(), route)
	if err != nil {
		t.Fatal(err)
	}
	pagePath := filepath.Join(layout.Available, proxy.ExistingErrorPageDirName, proxymodel.ErrorPageFileName(page.Digest))
	if !strings.Contains(art.Content, "Alias "+proxymodel.ErrorPageURI+" "+pagePath+"\n") || strings.Contains(art.Content, "${HOME}") || len(art.Warnings) != 0 {
		t.Fatalf("vhost does not serve the page file (warnings %v):\n%s", art.Warnings, art.Content)
	}
	if got, err := os.ReadFile(pagePath); err != nil || string(got) != html {
		t.Fatalf("page file = %q, %v", got, err)
	}
	entries, err := os.ReadDir(layout.Available)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Type().IsRegular() || strings.HasSuffix(e.Name(), confSuffix) {
			t.Fatalf("%s in conf.d would be loaded or read as a vhost", e.Name())
		}
	}
}
