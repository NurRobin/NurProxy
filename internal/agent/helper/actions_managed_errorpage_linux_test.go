//go:build linux

package helper

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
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
	pageFile := filepath.Join(pageDir, proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest(errorPageTestHTML)))
	orphan := filepath.Join(pageDir, proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest("<p>old</p>")))
	foreign := filepath.Join(pageDir, "index.html")
	if err := os.Mkdir(pageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{orphan, foreign} {
		if err := os.WriteFile(path, []byte("<p>old</p>"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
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
		t.Fatalf("page no route serves was not pruned: %v", err)
	}
	if _, err := os.Lstat(foreign); err != nil {
		t.Fatalf("file that is no page file was pruned: %v", err)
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
	name := proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest("<p>x</p>"))
	good := compiledFile(filepath.Join(dir, name), []byte("<p>x</p>"), 0o644, "errorpage")
	cases := map[string]managedCompiledFile{
		"other directory": compiledFile(filepath.Join(action.layout.AuthDir(), name), []byte("<p>x</p>"), 0o644, "errorpage"),
		"vhost directory": compiledFile(filepath.Join(action.layout.AvailableDir, name), []byte("<p>x</p>"), 0o644, "errorpage"),
		"other name":      compiledFile(filepath.Join(dir, "index.html"), []byte("<p>x</p>"), 0o644, "errorpage"),
		"host name":       compiledFile(filepath.Join(dir, "errorpage-app.example.com.html"), []byte("<p>x</p>"), 0o644, "errorpage"),
		"dot name":        compiledFile(filepath.Join(dir, "errorpage-..html"), []byte("<p>x</p>"), 0o644, "errorpage"),
		"upper digest":    compiledFile(filepath.Join(dir, strings.ToUpper(name)), []byte("<p>x</p>"), 0o644, "errorpage"),
		"other content":   compiledFile(filepath.Join(dir, name), []byte("<p>y</p>"), 0o644, "errorpage"),
		"private mode":    compiledFile(filepath.Join(dir, name), []byte("<p>x</p>"), 0o600, "errorpage"),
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
	pageFile := filepath.Join(action.layout.ErrorPageDir(), proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest("<p>x</p>")))
	raw := "server {\n    listen 80;\n    server_name app.example.com;\n    error_page 502 503 504 " + proxymodel.ErrorPageURI + ";\n    location = " + proxymodel.ErrorPageURI + " {\n        internal;\n        alias " + pageFile + ";\n    }\n    location / {\n        proxy_pass http://10.0.0.2:8080;\n    }\n}\n"
	routes := append([]proxymodel.RouteIntent(nil), intent.Routes...)
	routes[0].Route = proxymodel.Route{Host: "app.example.com", Raw: proxymodel.RawConfig{Backend: "nginx", Content: raw},
		RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{}, IPAllowlist: []string{}, IPBlocklist: []string{}}
	intent.Routes = routes
	if err := planOrWithheld(t, action, intent); err == nil {
		t.Fatal("raw config with the error page directives compiled")
	}
}

// TestManagedApplyErrorPageScalesWithRoutes: every route shows the same page
// from one shared file, so the rollback snapshot carries the page at most
// once. With one file per host, 200 hosts with a 64 KiB page put about 17 MiB
// into the snapshot and every apply after the first failed the journal's
// frame bound, switching the page off included.
func TestManagedApplyErrorPageScalesWithRoutes(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	html := "<!doctype html><p>" + strings.Repeat("x", proxymodel.MaxErrorPageBytes-32) + "</p>"
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	if err := page.Validate(); err != nil {
		t.Fatal(err)
	}
	const hosts = 200
	withHosts := func(operationID string, ref *proxymodel.ErrorPageRef) helperprotocol.ApplyIntent {
		next := intent
		next.OperationID = operationID
		if err := os.MkdirAll(filepath.Join(action.layout.StagingDir, operationID), 0o700); err != nil {
			t.Fatal(err)
		}
		set := proxymodel.IntentSet{}
		next.Resources = nil
		for i := range hosts {
			route := intent.Routes[0]
			route.ArtifactID = fmt.Sprintf("domain-%d", i)
			route.Route.Host = fmt.Sprintf("app%d.example.com", i)
			route.Route.ErrorPage = ref
			set.Intents = append(set.Intents, route)
			next.Resources = append(next.Resources, route.ArtifactID)
		}
		next.Routes = helperprotocol.NormalizeManagedIntentSet(set).Intents
		next.ErrorPages = nil
		if ref != nil {
			next.ErrorPages = []proxymodel.ErrorPage{page}
		}
		return next
	}
	ref := &proxymodel.ErrorPageRef{Digest: page.Digest}
	pageFile := filepath.Join(action.layout.ErrorPageDir(), proxymodel.ErrorPageFileName(page.Digest))
	for i, step := range []helperprotocol.ApplyIntent{
		withHosts("apply-page-1", ref),
		withHosts("apply-page-2", ref),
		withHosts("apply-page-off", nil),
	} {
		_, prepared := runManagedApply(t, action, step)
		payload, err := action.journal.LoadSnapshot(step.OperationID, prepared.SnapshotDigest)
		if err != nil {
			t.Fatalf("apply %d: snapshot: %v", i+1, err)
		}
		// The vhosts dominate; the page is in at most once (when it is removed).
		if limit := hosts*4<<10 + 2*proxymodel.MaxErrorPageBytes; len(payload) > limit {
			t.Fatalf("apply %d: snapshot is %d bytes, want at most %d", i+1, len(payload), limit)
		}
	}
	if _, err := os.Lstat(pageFile); !os.IsNotExist(err) {
		t.Fatalf("page left after every route dropped it: %v", err)
	}
}

// TestManagedErrorPageDirIsNotTheBuiltinCaddyDir: on a default install the
// helper's certificate dir is <data-dir>/certs, so its errorpages/ and the
// built-in Caddy's page directory share a parent. They must differ, or a
// switch between Caddy and a helper-managed proxy leaves one writer facing a
// directory the other one owns.
func TestManagedErrorPageDirIsNotTheBuiltinCaddyDir(t *testing.T) {
	layout := ManagedApplyTargetConfig{CertificateDir: "/var/lib/nurproxy-agent/certs"}
	if layout.ErrorPageDir() == filepath.Join("/var/lib/nurproxy-agent", proxy.BuiltinErrorPageDirName) {
		t.Fatalf("helper and built-in Caddy share %s", layout.ErrorPageDir())
	}
}

// TestManagedApplyIgnoresBuiltinCaddyPageDir: after a switch from the
// built-in Caddy, its agent-owned page directory (here even a symlink, which
// the helper refuses for its own directory) sits beside the helper's. The
// apply neither refuses nor touches it.
func TestManagedApplyIgnoresBuiltinCaddyPageDir(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	agentDir := t.TempDir()
	stale := filepath.Join(agentDir, proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest("<p>caddy</p>")))
	if err := os.WriteFile(stale, []byte("<p>caddy</p>"), 0o644); err != nil {
		t.Fatal(err)
	}
	caddyDir := filepath.Join(filepath.Dir(action.layout.CertificateDir), proxy.BuiltinErrorPageDirName)
	if err := os.Symlink(agentDir, caddyDir); err != nil {
		t.Fatal(err)
	}
	runManagedApply(t, action, withErrorPage(intent, errorPageTestHTML))
	if _, err := os.Lstat(filepath.Join(action.layout.ErrorPageDir(), proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest(errorPageTestHTML)))); err != nil {
		t.Fatalf("helper page not written: %v", err)
	}
	if entries, _ := os.ReadDir(agentDir); len(entries) != 1 {
		t.Fatalf("helper touched the built-in Caddy's page directory: %v", entries)
	}
}

// TestManagedApplyDistinctErrorPagesStayBounded: pages per domain (AC-768.2)
// put many distinct pages into one apply. The orchestrator bounds a push to
// proxymodel.MaxErrorPagesBytes of pages; at that bound the rollback snapshot
// holds the replaced pages once and stays far below the journal frame, even
// when every page changes or all of them go at once (KN-5278).
func TestManagedApplyDistinctErrorPagesStayBounded(t *testing.T) {
	action, intent, _ := newManagedApplyTest(t)
	const hosts = 200
	pagesPerSet := proxymodel.MaxErrorPagesBytes / proxymodel.MaxErrorPageBytes
	pageSet := func(tag string) []proxymodel.ErrorPage {
		var out []proxymodel.ErrorPage
		for i := range pagesPerSet {
			head := fmt.Sprintf("<!doctype html><p>%s-%02d</p>", tag, i)
			html := head + strings.Repeat("x", proxymodel.MaxErrorPageBytes-len(head))
			out = append(out, proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html})
		}
		return out
	}
	withPages := func(operationID string, pages []proxymodel.ErrorPage) helperprotocol.ApplyIntent {
		next := intent
		next.OperationID = operationID
		if err := os.MkdirAll(filepath.Join(action.layout.StagingDir, operationID), 0o700); err != nil {
			t.Fatal(err)
		}
		set := proxymodel.IntentSet{ErrorPages: pages}
		next.Resources = nil
		for i := range hosts {
			route := intent.Routes[0]
			route.ArtifactID = fmt.Sprintf("domain-%d", i)
			route.Route.Host = fmt.Sprintf("app%d.example.com", i)
			route.Route.ErrorPage = nil
			if len(pages) > 0 {
				route.Route.ErrorPage = &proxymodel.ErrorPageRef{Digest: pages[i%len(pages)].Digest}
			}
			set.Intents = append(set.Intents, route)
			next.Resources = append(next.Resources, route.ArtifactID)
		}
		if err := set.Validate(); err != nil {
			t.Fatalf("%s: intent set: %v", operationID, err)
		}
		next.Routes = helperprotocol.NormalizeManagedIntentSet(set).Intents
		next.ErrorPages = pages
		return next
	}
	first, second := pageSet("a"), pageSet("b")
	for i, step := range []helperprotocol.ApplyIntent{
		withPages("apply-pages-a", first),
		withPages("apply-pages-b", second),
		withPages("apply-pages-off", nil),
	} {
		_, prepared := runManagedApply(t, action, step)
		payload, err := action.journal.LoadSnapshot(step.OperationID, prepared.SnapshotDigest)
		if err != nil {
			t.Fatalf("apply %d: snapshot: %v", i+1, err)
		}
		// The vhosts plus the replaced page set once, base64-encoded.
		if limit := hosts*4<<10 + 2*proxymodel.MaxErrorPagesBytes; len(payload) > limit {
			t.Fatalf("apply %d: snapshot is %d bytes, want at most %d", i+1, len(payload), limit)
		}
		if len(payload) >= helperprotocol.MaxFrameBytes/2 {
			t.Fatalf("apply %d: snapshot is %d bytes, too close to the %d byte frame", i+1, len(payload), helperprotocol.MaxFrameBytes)
		}
	}
	entries, err := os.ReadDir(action.layout.ErrorPageDir())
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		if _, ok := proxymodel.ErrorPageFileDigest(e.Name()); ok {
			t.Fatalf("page %s left after every route dropped its page", e.Name())
		}
	}
}
