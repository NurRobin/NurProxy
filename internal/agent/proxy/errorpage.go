package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
)

// ErrorPageReceiver is implemented by backends that serve custom error pages
// (Capabilities.ErrorPage). The stream client hands it the pages of a full
// push and the hosts the push routes before rendering, so Render can write
// the page a route refers to and the backend can drop the pages of hosts it
// no longer serves.
type ErrorPageReceiver interface {
	SetErrorPages(pages []proxymodel.ErrorPage, hosts []string)
}

// ErrorPageFiles keeps the error pages of the latest push and writes the one
// a route refers to into a file the proxy serves. The HTML is file content
// only; renderers reference the file by its path and never inline the page.
type ErrorPageFiles struct {
	mu    sync.Mutex
	pages map[string]string
}

// Set replaces the known pages with those of a push.
func (f *ErrorPageFiles) Set(pages []proxymodel.ErrorPage) {
	m := make(map[string]string, len(pages))
	for _, p := range pages {
		if p.Validate() == nil {
			m[p.Digest] = p.HTML
		}
	}
	f.mu.Lock()
	f.pages = m
	f.mu.Unlock()
}

// Sync makes path hold the page ref names and returns path, or, for a nil
// ref, removes a page left at path and returns "". An unknown page is an
// error: the route then renders without it.
func (f *ErrorPageFiles) Sync(path string, ref *proxymodel.ErrorPageRef) (string, error) {
	if ref == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("removing error page %q: %w", path, err)
		}
		return "", nil
	}
	if err := proxymodel.ValidateErrorPagePath(path); err != nil {
		return "", err
	}
	f.mu.Lock()
	html, ok := f.pages[ref.Digest]
	f.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("error page %s was not pushed with the route", ref.Digest)
	}
	if err := WriteErrorPageFile(path, []byte(html)); err != nil {
		return "", err
	}
	return path, nil
}

// PruneErrorPageDir removes the page files in dir that name "<prefix><host>
// <suffix>" for a host keep does not list. Other files are left alone.
func PruneErrorPageDir(dir, prefix, suffix string, keep map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading error page directory %q: %w", dir, err)
	}
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if len(name) <= len(prefix)+len(suffix) || name[:len(prefix)] != prefix || name[len(name)-len(suffix):] != suffix {
			continue
		}
		if keep[name[len(prefix):len(name)-len(suffix)]] {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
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
