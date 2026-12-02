//go:build linux

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// errorPageTestHTML carries what nginx, Apache or Caddy would expand if the
// page ever reached a config: it must arrive byte for byte in the page file
// and never in the vhost.
const errorPageTestHTML = `<p>down {env.HOME} {file./etc/hostname} $host ${X} "; }</p>`

func withErrorPage(intent helperprotocol.ApplyIntent, html string) helperprotocol.ApplyIntent {
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	routes := append([]proxymodel.RouteIntent(nil), intent.Routes...)
	routes[0].Route.ErrorPage = &proxymodel.ErrorPageRef{Digest: page.Digest}
	intent.Routes = routes
	intent.ErrorPages = []proxymodel.ErrorPage{page}
	return intent
}

func TestManagedApplyWritesErrorPageAndRemovesIt(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	pageIntent := withErrorPage(intent, errorPageTestHTML)
	pageDir := action.layout.ErrorPageDir()
	pageFile := filepath.Join(pageDir, "errorpage-app.example.com.html")
	orphan := filepath.Join(pageDir, "errorpage-gone.example.com.html")
	if err := os.Mkdir(pageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphan, []byte("<p>old</p>"), 0o644); err != nil {
		t.Fatal(err)
	}
	pageIntent.PruneCertificates = true
	runManagedApply(t, action, pageIntent)

	if mode, uid, _ := statOwnership(t, pageDir); !mode.IsDir() || mode.Perm() != 0o755 || uid != action.ownerUID {
		t.Fatalf("error page dir = %v uid=%d, want dir 0755 uid=%d", mode, uid, action.ownerUID)
	}
	if mode, uid, _ := statOwnership(t, pageFile); !mode.IsRegular() || mode.Perm() != 0o644 || uid != action.ownerUID {
		t.Fatalf("error page = %v uid=%d, want 0644 uid=%d", mode, uid, action.ownerUID)
	}
	if content, err := os.ReadFile(pageFile); err != nil || string(content) != errorPageTestHTML {
		t.Fatalf("error page content = %q, %v", content, err)
	}
	if _, err := os.Lstat(orphan); !os.IsNotExist(err) {
		t.Fatalf("page of an unrouted host was not pruned: %v", err)
	}
	vhost, err := os.ReadFile(filepath.Join(action.layout.AvailableDir, managedFileName("nginx", "app.example.com")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(vhost), "alias "+pageFile+";") || !strings.Contains(string(vhost), "error_page 502 503 504 "+proxymodel.ErrorPageURI+";") {
		t.Fatalf("vhost does not serve the helper-written page:\n%s", vhost)
	}
	for _, leak := range []string{"{env.HOME}", "{file.", "${X}", "<p>"} {
		if strings.Contains(string(vhost), leak) {
			t.Fatalf("page content %q reached the vhost:\n%s", leak, vhost)
		}
	}

	off := intent
	off.OperationID = "apply-operation-2"
	if err := os.Mkdir(filepath.Join(action.layout.StagingDir, off.OperationID), 0o700); err != nil {
		t.Fatal(err)
	}
	runManagedApply(t, action, off)
	if _, err := os.Lstat(pageFile); !os.IsNotExist(err) {
		t.Fatalf("error page left after the route dropped it: %v", err)
	}
	vhost, _ = os.ReadFile(filepath.Join(action.layout.AvailableDir, managedFileName("nginx", "app.example.com")))
	if strings.Contains(string(vhost), "error_page") {
		t.Fatalf("vhost still serves an error page:\n%s", vhost)
	}
}

// TestManagedApplyRefusesAgentReplacedErrorPageDirectory: the unprivileged
// agent must not be able to point root's write at another directory.
func TestManagedApplyRefusesAgentReplacedErrorPageDirectory(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, action.layout.ErrorPageDir()); err != nil {
		t.Fatal(err)
	}
	if err := tryManagedApply(action, withErrorPage(intent, "<p>x</p>")); err == nil {
		t.Fatal("apply wrote through a symlinked error page directory")
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatalf("root wrote through the symlink: %v", entries)
	}
}

func TestManagedApplyRefusesGroupWritableErrorPageDirectory(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	if err := os.Mkdir(action.layout.ErrorPageDir(), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(action.layout.ErrorPageDir(), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := tryManagedApply(action, withErrorPage(intent, "<p>x</p>")); err != nil {
		return
	}
	// An apply that goes through repairs the directory to 0755 first.
	if mode, _, _ := statOwnership(t, action.layout.ErrorPageDir()); mode.Perm() != 0o755 {
		t.Fatalf("error page directory left at %v", mode.Perm())
	}
}

// tryManagedApply runs Plan, Prepare and Execute and returns the first error.
func tryManagedApply(action *managedApplyAction, intent helperprotocol.ApplyIntent) error {
	ctx := context.Background()
	material, err := action.Plan(ctx, intent)
	if err != nil {
		return err
	}
	plan := helperprotocol.ManagedApplyPlan{OperationID: intent.OperationID, CustomPolicyVersion: material.CustomPolicyVersion,
		ExecutionPlanHash: material.ExecutionPlanHash, ResourceFingerprint: material.ResourceFingerprint, RollbackCoverage: material.RollbackCoverage}
	prepared, err := action.Prepare(ctx, intent.OperationID, plan, intent)
	if err != nil {
		return err
	}
	_, err = action.Execute(ctx, intent.OperationID, plan, intent, prepared)
	return err
}

func TestManagedApplyErrorPageNeedsThePushedPage(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	missing := withErrorPage(intent, "<p>x</p>")
	missing.ErrorPages = nil
	if _, err := action.compile(missing); err == nil {
		t.Fatal("route referring to a page the intent lacks compiled")
	}
}

func TestManagedErrorPageTargetsArePinned(t *testing.T) {
	action, _, _ := newManagedApplyTest(t)
	dir := action.layout.ErrorPageDir()
	good := compiledFile(filepath.Join(dir, "errorpage-app.example.com.html"), []byte("<p>x</p>"), 0o644, "errorpage")
	cases := map[string]managedCompiledFile{
		"other directory": compiledFile(filepath.Join(action.layout.AuthDir(), "errorpage-app.example.com.html"), []byte("<p>x</p>"), 0o644, "errorpage"),
		"vhost directory": compiledFile(filepath.Join(action.layout.AvailableDir, "errorpage-app.example.com.html"), []byte("<p>x</p>"), 0o644, "errorpage"),
		"other name":      compiledFile(filepath.Join(dir, "index.html"), []byte("<p>x</p>"), 0o644, "errorpage"),
		"dot name":        compiledFile(filepath.Join(dir, "errorpage-..html"), []byte("<p>x</p>"), 0o644, "errorpage"),
		"private mode":    compiledFile(filepath.Join(dir, "errorpage-app.example.com.html"), []byte("<p>x</p>"), 0o600, "errorpage"),
		"group set": func() managedCompiledFile {
			f := good
			f.GID = 1
			return f
		}(),
	}
	if err := validateManagedCompilationTargets(managedCompilation{Files: []managedCompiledFile{good}, Links: []managedCompiledLink{}}, action.layout); err != nil {
		t.Fatalf("pinned error page refused: %v", err)
	}
	for name, file := range cases {
		t.Run(name, func(t *testing.T) {
			if err := validateManagedCompilationTargets(managedCompilation{Files: []managedCompiledFile{file}, Links: []managedCompiledLink{}}, action.layout); err == nil {
				t.Fatalf("error page target admitted: %s", file.Path)
			}
		})
	}
}

// TestManagedRawRouteNeverGetsErrorPage: a raw nginx config cannot carry the
// error page directives, even when the policy knows the helper's page path.
func TestManagedRawRouteNeverGetsErrorPage(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	pageFile := filepath.Join(action.layout.ErrorPageDir(), "errorpage-app.example.com.html")
	raw := "server {\n    listen 80;\n    server_name app.example.com;\n    error_page 502 503 504 " + proxymodel.ErrorPageURI + ";\n    location = " + proxymodel.ErrorPageURI + " {\n        internal;\n        alias " + pageFile + ";\n    }\n    location / {\n        proxy_pass http://10.0.0.2:8080;\n    }\n}\n"
	routes := append([]proxymodel.RouteIntent(nil), intent.Routes...)
	routes[0].Route = proxymodel.Route{Host: "app.example.com", Raw: proxymodel.RawConfig{Backend: "nginx", Content: raw},
		RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{}, IPAllowlist: []string{}, IPBlocklist: []string{}}
	intent.Routes = routes
	if _, err := action.compile(intent); err == nil {
		t.Fatal("raw config with the error page directives compiled")
	}
}
