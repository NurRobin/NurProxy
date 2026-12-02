package caddy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentcaddy "github.com/NurRobin/NurProxy/internal/agent/caddy"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// TestRenderServesErrorPageFromFile: the built-in Caddy serves the page with
// file_server from the data dir; placeholders in the HTML never reach the
// route JSON, where Caddy would expand them.
func TestRenderServesErrorPageFromFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), proxy.BuiltinErrorPageDirName)
	b := New(agentcaddy.NewMockClient()).WithErrorPageDir(dir)
	if !b.Capabilities().ErrorPage {
		t.Fatal("backend with an error page dir does not announce the capability")
	}
	if New(agentcaddy.NewMockClient()).Capabilities().ErrorPage {
		t.Fatal("backend without an error page dir announces the capability")
	}
	html := `<p>{env.HOME} {file./etc/hostname}</p>`
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	b.SetErrorPages([]proxymodel.ErrorPage{page}, []string{"app.example.com"})
	route := proxymodel.Route{Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080}, ErrorPage: &proxymodel.ErrorPageRef{Digest: page.Digest}}
	art, err := b.Render(context.Background(), route)
	if err != nil {
		t.Fatal(err)
	}
	pagePath := filepath.Join(dir, proxymodel.ErrorPageFileName(page.Digest))
	if !strings.Contains(art.Content, "file_server") || !strings.Contains(art.Content, dir) || strings.Contains(art.Content, "{env.HOME}") || len(art.Warnings) != 0 {
		t.Fatalf("route does not serve the page file (warnings %v): %s", art.Warnings, art.Content)
	}
	if got, err := os.ReadFile(pagePath); err != nil || string(got) != html {
		t.Fatalf("page file = %q, %v", got, err)
	}

	// The page goes once two pushes no longer carry it.
	b.SetErrorPages(nil, []string{"other.example.com"})
	b.SetErrorPages(nil, []string{"other.example.com"})
	if _, err := os.Lstat(pagePath); !os.IsNotExist(err) {
		t.Fatalf("page no push carries left: %v", err)
	}
}

// TestRenderIgnoresHelperPageDir: after a switch from a helper-managed nginx
// or Apache, the root helper's errorpages/ (root-owned, read-only for the
// agent) sits in the data dir. The built-in Caddy writes its own directory
// and serves the page regardless.
func TestRenderIgnoresHelperPageDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores the read-only mode that stands in for root ownership")
	}
	dataDir := t.TempDir()
	helperDir := filepath.Join(dataDir, "errorpages")
	if err := os.Mkdir(helperDir, 0o555); err != nil {
		t.Fatal(err)
	}
	b := New(agentcaddy.NewMockClient()).WithErrorPageDir(filepath.Join(dataDir, proxy.BuiltinErrorPageDirName))
	html := "<p>down</p>"
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	b.SetErrorPages([]proxymodel.ErrorPage{page}, []string{"app.example.com"})
	art, err := b.Render(context.Background(), proxymodel.Route{Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080}, ErrorPage: &proxymodel.ErrorPageRef{Digest: page.Digest}})
	if err != nil || len(art.Warnings) != 0 || !strings.Contains(art.Content, "file_server") {
		t.Fatalf("render = %v, warnings %v", err, art.Warnings)
	}
	if entries, _ := os.ReadDir(helperDir); len(entries) != 0 {
		t.Fatalf("Caddy wrote into the helper's directory: %v", entries)
	}
}
