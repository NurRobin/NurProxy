package proxy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestErrorPageFilesSync(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pages")
	html := `<p>{env.HOME} $host ${X} "; }</p>`
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	var f ErrorPageFiles
	if err := f.Set(dir, []proxymodel.ErrorPage{page, {Digest: proxymodel.ErrorPageDigest("x"), HTML: "tampered"}}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, proxymodel.ErrorPageFileName(page.Digest))

	// A symlink planted at the target is replaced, not written through.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path); err != nil {
		t.Fatal(err)
	}
	got, err := f.Sync(dir, &proxymodel.ErrorPageRef{Digest: page.Digest})
	if err != nil || got != path {
		t.Fatalf("Sync = %q, %v", got, err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
		t.Fatalf("page file = %v, %v", info, err)
	}
	if b, _ := os.ReadFile(path); string(b) != html {
		t.Fatalf("page content = %q", b)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("symlink target was written: %q", b)
	}

	if _, err := f.Sync(dir, &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("x")}); err == nil {
		t.Fatal("page whose HTML does not match its digest was written")
	}
	if _, err := f.Sync(filepath.Join(t.TempDir(), "bad dir"), &proxymodel.ErrorPageRef{Digest: page.Digest}); err == nil {
		t.Fatal("path with a space accepted")
	}
	if got, err := f.Sync(dir, nil); err != nil || got != "" {
		t.Fatalf("Sync(nil) = %q, %v", got, err)
	}
	// Routes without a page leave the shared file to the prune in Set.
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("shared page removed by a route without a page: %v", err)
	}
}

// TestErrorPageFilesSetPrunes: a page file stays while this push or the one
// before carries it (live configs may still point at it) and goes after.
func TestErrorPageFilesSetPrunes(t *testing.T) {
	dir := t.TempDir()
	pageA := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest("<p>a</p>"), HTML: "<p>a</p>"}
	pageB := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest("<p>b</p>"), HTML: "<p>b</p>"}
	stale := proxymodel.ErrorPageFileName(proxymodel.ErrorPageDigest("<p>stale</p>"))
	for _, name := range []string{stale, "other.html", "errorpage-app.example.com.html"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	present := func(name string) bool {
		_, err := os.Lstat(filepath.Join(dir, name))
		return err == nil
	}
	var f ErrorPageFiles
	if err := f.Set(dir, []proxymodel.ErrorPage{pageA}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Sync(dir, &proxymodel.ErrorPageRef{Digest: pageA.Digest}); err != nil {
		t.Fatal(err)
	}
	if present(stale) || !present("other.html") || !present("errorpage-app.example.com.html") {
		t.Fatal("first push pruned the wrong files")
	}
	if err := f.Set(dir, []proxymodel.ErrorPage{pageB}); err != nil {
		t.Fatal(err)
	}
	if !present(proxymodel.ErrorPageFileName(pageA.Digest)) {
		t.Fatal("previous push's page removed while its configs may still be live")
	}
	// Once the push is live, only its own pages stay.
	if _, err := f.Sync(dir, &proxymodel.ErrorPageRef{Digest: pageB.Digest}); err != nil {
		t.Fatal(err)
	}
	if err := f.Prune(dir); err != nil {
		t.Fatal(err)
	}
	if present(proxymodel.ErrorPageFileName(pageA.Digest)) || !present(proxymodel.ErrorPageFileName(pageB.Digest)) || !present("other.html") {
		t.Fatal("Prune after a live push kept the old page or removed the current one")
	}
	if err := f.Set(dir, []proxymodel.ErrorPage{pageA}); err != nil {
		t.Fatal(err)
	}
	if err := f.Set(dir, nil); err != nil {
		t.Fatal(err)
	}
	if present(proxymodel.ErrorPageFileName(pageA.Digest)) {
		t.Fatal("page two pushes old left on disk")
	}
	if err := f.Set(filepath.Join(dir, "missing"), nil); err != nil {
		t.Fatalf("missing dir: %v", err)
	}
}
