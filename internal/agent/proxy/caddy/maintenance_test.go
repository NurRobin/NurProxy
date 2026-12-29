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

// TestMaintenanceCapability: the backend announces maintenance exactly when
// it can store pages, since the maintenance page travels as one.
func TestMaintenanceCapability(t *testing.T) {
	withDir := New(agentcaddy.NewMockClient()).WithErrorPageDir(filepath.Join(t.TempDir(), proxy.BuiltinErrorPageDirName))
	if c := withDir.Capabilities(); !c.Maintenance || !c.ErrorPage || !c.ToModel().Maintenance {
		t.Fatalf("backend with a page dir: maintenance %v, error page %v", c.Maintenance, c.ErrorPage)
	}
	if New(agentcaddy.NewMockClient()).Capabilities().Maintenance {
		t.Fatal("backend without a page dir announces maintenance")
	}
}

// TestRenderMaintenanceServesPageFile: the maintenance page is written like
// an error page, one file per digest, and the route serves that file with
// 503 before the upstream.
func TestRenderMaintenanceServesPageFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), proxy.BuiltinErrorPageDirName)
	b := New(agentcaddy.NewMockClient()).WithErrorPageDir(dir)
	html := `<p>maintenance {env.HOME}</p>`
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	b.SetErrorPages([]proxymodel.ErrorPage{page}, []string{"app.example.com"})
	route := proxymodel.Route{
		Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080},
		Maintenance: &proxymodel.Maintenance{PageDigest: page.Digest, RetryAfter: "Thu, 24 Dec 2026 17:00:00 GMT", Allow: []string{"127.0.0.1"}},
	}
	art, err := b.Render(context.Background(), route)
	if err != nil {
		t.Fatal(err)
	}
	if len(art.Warnings) != 0 {
		t.Fatalf("warnings: %v", art.Warnings)
	}
	pagePath := filepath.Join(dir, proxymodel.ErrorPageFileName(page.Digest))
	if got, err := os.ReadFile(pagePath); err != nil || string(got) != html {
		t.Fatalf("page file = %q, %v", got, err)
	}
	for _, s := range []string{`"file_server"`, `"status_code":"503"`, `"root":"` + dir + `"`, "/" + proxymodel.ErrorPageFileName(page.Digest), "Retry-After", "127.0.0.1"} {
		if !strings.Contains(art.Content, s) {
			t.Errorf("route misses %s: %s", s, art.Content)
		}
	}
	if strings.Contains(art.Content, "{env.HOME}") {
		t.Errorf("route inlines the page: %s", art.Content)
	}
	if i, j := strings.Index(art.Content, `"status_code":"503"`), strings.Index(art.Content, "reverse_proxy"); i < 0 || j < 0 || i > j {
		t.Errorf("maintenance does not come before the upstream: %s", art.Content)
	}
}

// TestRenderMaintenanceWithoutPageStill503: a page the push did not carry is
// a warning, and the route still answers 503 instead of proxying.
func TestRenderMaintenanceWithoutPageStill503(t *testing.T) {
	b := New(agentcaddy.NewMockClient()).WithErrorPageDir(filepath.Join(t.TempDir(), proxy.BuiltinErrorPageDirName))
	route := proxymodel.Route{
		Host: "app.example.com", Upstream: proxymodel.Upstream{Addr: "10.0.0.2", Port: 8080},
		Maintenance: &proxymodel.Maintenance{PageDigest: proxymodel.ErrorPageDigest("<p>gone</p>")},
	}
	art, err := b.Render(context.Background(), route)
	if err != nil {
		t.Fatal(err)
	}
	if len(art.Warnings) != 1 || !strings.HasPrefix(art.Warnings[0], "maintenance: ") {
		t.Fatalf("warnings = %v", art.Warnings)
	}
	if !strings.Contains(art.Content, `"static_response"`) || !strings.Contains(art.Content, `"status_code":"503"`) || strings.Contains(art.Content, "file_server") {
		t.Fatalf("route without page does not answer 503: %s", art.Content)
	}
}
