//go:build linux

package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/nginxgen"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

const maintenanceTestHTML = `<p>maintenance {env.HOME} $host ${X} "; }</p>`

// withMaintenance puts the intent's first route in maintenance with its own
// page, next to the custom error page withErrorPage gives it.
func withMaintenance(intent helperprotocol.ApplyIntent) helperprotocol.ApplyIntent {
	intent = withErrorPage(intent, errorPageTestHTML)
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(maintenanceTestHTML), HTML: maintenanceTestHTML}
	routes := append([]proxymodel.RouteIntent(nil), intent.Routes...)
	routes[0].Route.Maintenance = &proxymodel.Maintenance{PageDigest: page.Digest, RetryAfter: "Thu, 24 Dec 2026 06:00:00 GMT", Allow: []string{"203.0.113.7"}}
	intent.Routes = routes
	intent.ErrorPages = append(append([]proxymodel.ErrorPage(nil), intent.ErrorPages...), page)
	return intent
}

// TestManagedApplyWritesMaintenancePage: the helper renders a route in
// maintenance, lets it through the rendered policy with the maintenance page
// it writes, and serves that page in the error page's place.
func TestManagedApplyWritesMaintenancePage(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	runManagedApply(t, action, withMaintenance(intent))

	pageDir := action.layout.ErrorPageDir()
	maintenanceFile := filepath.Join(pageDir, proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest(maintenanceTestHTML)))
	if content, err := os.ReadFile(maintenanceFile); err != nil || string(content) != maintenanceTestHTML {
		t.Fatalf("maintenance page content = %q, %v", content, err)
	}
	errorFile := filepath.Join(pageDir, proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest(errorPageTestHTML)))
	if _, err := os.Lstat(errorFile); !os.IsNotExist(err) {
		t.Fatalf("error page written although the vhost serves the maintenance page: %v", err)
	}
	vhost, err := os.ReadFile(filepath.Join(action.layout.AvailableDir, managedFileName("nginx", "app.example.com")))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"geo $" + nginxgen.MaintenanceVariable("app.example.com") + " {", "203.0.113.7/32 0;", "alias " + maintenanceFile + ";", "return 503;", "Retry-After"} {
		if !strings.Contains(string(vhost), want) {
			t.Fatalf("vhost lacks %q:\n%s", want, vhost)
		}
	}
	for _, leak := range []string{"{env.HOME}", "${X}", "<p>"} {
		if strings.Contains(string(vhost), leak) {
			t.Fatalf("page content %q reached the vhost:\n%s", leak, vhost)
		}
	}
}

func TestManagedApplyMaintenanceNeedsThePushedPage(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	missing := withMaintenance(intent)
	missing.ErrorPages = missing.ErrorPages[:1]
	if _, err := action.compile(missing); err == nil {
		t.Fatal("route referring to a maintenance page the intent lacks compiled")
	}
}
