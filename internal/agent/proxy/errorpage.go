package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// Directory names for the custom error page files. Each writer has its own
// directory so a backend switch never leaves one writer facing a directory
// the other one owns: the built-in Caddy (agent user) writes under the data
// dir, the root helper writes errorpages/ beside auth/ (see
// helper.ManagedApplyTargetConfig.ErrorPageDir), and an existing nginx or
// Apache without the helper writes a subdirectory of its config dir.
const (
	// BuiltinErrorPageDirName is the built-in Caddy's page directory under
	// the agent data dir. It differs from the helper's "errorpages", which
	// lives in the same parent on a default install.
	BuiltinErrorPageDirName = "errorpages-caddy"
	// ExistingErrorPageDirName is the page directory inside nginx's or
	// Apache's sites-available (or conf.d). Agents before the error page
	// feature skip directories there, and no include pattern matches it.
	ExistingErrorPageDirName = "nurproxy-errorpages"
)

// ErrorPageReceiver is implemented by backends that serve custom error pages
// (Capabilities.ErrorPage). The stream client hands it the pages of a full
// push and the hosts the push routes before rendering, so Render can write
// the page a route refers to and the backend can drop pages no push needs.
type ErrorPageReceiver interface {
	SetErrorPages(pages []proxymodel.ErrorPage, hosts []string)
}

// ServerClientIPConfigurer is implemented by backends that keep the trusted
// proxies of Route.ClientIP on the server rather than in each route (the
// built-in Caddy). The stream hands it every route of a full push.
type ServerClientIPConfigurer interface {
	EnsureServerClientIP(ctx context.Context, routes []proxymodel.Route) error
}

// ErrorPagePruner is implemented by backends that keep page files. The
// stream client calls it once a push has been applied cleanly, when no live
// config can still name a page the push does not carry.
type ErrorPagePruner interface {
	PruneErrorPages() error
}

// ErrorPageFiles keeps the error pages of the latest push and writes the one
// a route refers to into a file the proxy serves. The HTML is file content
// only; renderers reference the file by its path and never inline the page.
//
// There is one file per page digest (proxymodel.ErrorPageFileName), shared by
// every route that shows the page.
type ErrorPageFiles struct {
	mu    sync.Mutex
	pages map[string]string
}

// Set replaces the known pages with those of a push and removes the page
// files in dir that neither this push nor the one before it carries. The
// previous push's pages stay on disk because configs still live from it may
// point at them until this push is applied (or if it is rolled back).
func (f *ErrorPageFiles) Set(dir string, pages []proxymodel.ErrorPage) error {
	m := make(map[string]string, len(pages))
	for _, p := range pages {
		if p.Validate() == nil {
			m[p.Digest] = p.HTML
		}
	}
	f.mu.Lock()
	keep := make(map[string]bool, len(m)+len(f.pages))
	for digest := range f.pages {
		keep[digest] = true
	}
	for digest := range m {
		keep[digest] = true
	}
	f.pages = m
	f.mu.Unlock()
	if dir == "" {
		return nil
	}
	return pruneErrorPageDir(dir, keep)
}

// Prune removes the page files in dir that the latest push does not carry.
// Call it only after that push is live.
func (f *ErrorPageFiles) Prune(dir string) error {
	if dir == "" {
		return nil
	}
	f.mu.Lock()
	keep := make(map[string]bool, len(f.pages))
	for digest := range f.pages {
		keep[digest] = true
	}
	f.mu.Unlock()
	return pruneErrorPageDir(dir, keep)
}

// Sync makes dir hold the page ref names and returns its path, or returns ""
// for a nil ref. An unknown page is an error: the route then renders
// without it.
func (f *ErrorPageFiles) Sync(dir string, ref *proxymodel.ErrorPageRef) (string, error) {
	if ref == nil {
		return "", nil
	}
	f.mu.Lock()
	html, ok := f.pages[ref.Digest]
	f.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("error page %s was not pushed with the route", ref.Digest)
	}
	path := filepath.Join(dir, proxymodel.ErrorPageFileName(ref.Digest))
	if err := proxymodel.ValidateErrorPagePath(path); err != nil {
		return "", err
	}
	if err := WriteErrorPageFile(path, []byte(html)); err != nil {
		return "", err
	}
	return path, nil
}

// pruneErrorPageDir removes the page files in dir whose digest keep does not
// list. Other files are left alone.
func pruneErrorPageDir(dir string, keep map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading error page directory %q: %w", dir, err)
	}
	var errs []error
	for _, e := range entries {
		digest, ok := proxymodel.ErrorPageFileDigest(e.Name())
		if !ok || keep[digest] {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// WriteErrorPageFile writes content to path as a 0644 regular file. It skips
// an identical regular file, and otherwise writes a temporary file beside
// path and renames it into place, so a reader never sees a partial page and a
// symlink at path is replaced rather than followed.
func WriteErrorPageFile(path string, content []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating error page directory %q: %w", dir, err)
	}
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o644 {
		if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, content) {
			return nil
		}
	}
	tmp, err := os.CreateTemp(dir, ".errorpage-*.tmp")
	if err != nil {
		return fmt.Errorf("writing error page %q: %w", path, err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing error page %q: %w", path, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing error page %q: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing error page %q: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("writing error page %q: %w", path, err)
	}
	return nil
}
