package logtail

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

const (
	// DefaultMaxBytes is the size at which an agent-owned log file is rotated.
	DefaultMaxBytes int64 = 5 << 20
	// DefaultBackups is how many rotated generations (file.1 … file.N) are kept.
	DefaultBackups = 3

	// AgentLogName and ProxyLogName are the file names of the logs the built-in
	// agent writes for itself and for its bundled Caddy. The dashboard recognizes
	// them by these names among the agent's reported log paths, so keep them stable.
	AgentLogName = "nurproxy-agent.log"
	ProxyLogName = "caddy.log"
)

// OwnLogPaths returns the absolute paths of the agent log and the bundled
// Caddy log under dataDir. Both are added to the tail allowlist and to the
// reported log paths, so the dashboard can tail them without SSH.
func OwnLogPaths(dataDir string) (agentLog, proxyLog string, err error) {
	if dataDir == "" {
		return "", "", fmt.Errorf("no data dir")
	}
	abs, err := filepath.Abs(filepath.Join(dataDir, "logs"))
	if err != nil {
		return "", "", err
	}
	return filepath.Join(abs, AgentLogName), filepath.Join(abs, ProxyLogName), nil
}

// RotatingFile is an io.Writer that appends to a file and rotates it by size:
// path → path.1 → … → path.<backups>, oldest dropped. It is safe for concurrent
// use. Writes never fail the caller's logging because of rotation trouble: a
// failed rotation keeps appending to the current file.
type RotatingFile struct {
	path     string
	maxBytes int64
	backups  int

	mu     sync.Mutex
	f      *os.File
	size   int64
	closed bool
}

// OpenRotating opens (or creates) path for appending, creating its directory.
// maxBytes <= 0 and backups <= 0 fall back to the defaults.
func OpenRotating(path string, maxBytes int64, backups int) (*RotatingFile, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if backups <= 0 {
		backups = DefaultBackups
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("creating log dir: %w", err)
	}
	r := &RotatingFile{path: path, maxBytes: maxBytes, backups: backups}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *RotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("opening log %q: %w", r.path, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat log %q: %w", r.path, err)
	}
	r.f = f
	r.size = st.Size()
	return nil
}

// Write appends p, rotating first when p would push the file past maxBytes.
// A single write larger than maxBytes still lands whole in a fresh file.
func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, os.ErrClosed
	}
	if r.f == nil {
		// A previous rotation could not reopen the file; try again.
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	if r.size > 0 && r.size+int64(len(p)) > r.maxBytes {
		r.rotate()
		if r.f == nil {
			return 0, fmt.Errorf("reopening log %q after rotation failed", r.path)
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// rotate shifts the generations and reopens a fresh file. On any error it keeps
// (or reopens) the current file so logging continues.
func (r *RotatingFile) rotate() {
	_ = r.f.Close()
	r.f = nil
	for i := r.backups - 1; i >= 1; i-- {
		_ = os.Rename(r.path+"."+strconv.Itoa(i), r.path+"."+strconv.Itoa(i+1))
	}
	_ = os.Rename(r.path, r.path+".1")
	if err := r.open(); err != nil {
		// Last resort: nothing to write to until the next Write retries.
		r.f = nil
		r.size = 0
	}
}

// Close closes the underlying file.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
