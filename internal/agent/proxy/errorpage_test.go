package proxy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

func TestErrorPageFilesSync(t *testing.T) {
	dir := t.TempDir()
	html := `<p>{env.HOME} $host ${X} "; }</p>`
	page := proxymodel.ErrorPage{Digest: proxymodel.ErrorPageDigest(html), HTML: html}
	var f ErrorPageFiles
	f.Set([]proxymodel.ErrorPage{page, {Digest: proxymodel.ErrorPageDigest("x"), HTML: "tampered"}})
	path := filepath.Join(dir, "pages", "errorpage-app.example.com.html")

	// A symlink planted at the target is replaced, not written through.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path); err != nil {
		t.Fatal(err)
	}
	got, err := f.Sync(path, &proxymodel.ErrorPageRef{Digest: page.Digest})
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

	if _, err := f.Sync(path, &proxymodel.ErrorPageRef{Digest: proxymodel.ErrorPageDigest("x")}); err == nil {
		t.Fatal("page whose HTML does not match its digest was written")
	}
	if _, err := f.Sync(filepath.Join(dir, "bad name.html"), &proxymodel.ErrorPageRef{Digest: page.Digest}); err == nil {
		t.Fatal("path with a space accepted")
	}
	if got, err := f.Sync(path, nil); err != nil || got != "" {
		t.Fatalf("Sync(nil) = %q, %v", got, err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("page left after the route dropped it: %v", err)
	}
}

func TestPruneErrorPageDir(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"errorpage-a.test.html", "errorpage-b.test.html", "other.html"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := PruneErrorPageDir(dir, "errorpage-", ".html", map[string]bool{"a.test": true}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"errorpage-a.test.html": true, "errorpage-b.test.html": false, "other.html": true} {
		if _, err := os.Lstat(filepath.Join(dir, name)); (err == nil) != want {
			t.Errorf("%s present = %v, want %v", name, err == nil, want)
		}
	}
	if err := PruneErrorPageDir(filepath.Join(dir, "missing"), "errorpage-", ".html", nil); err != nil {
		t.Fatalf("missing dir: %v", err)
	}
}
