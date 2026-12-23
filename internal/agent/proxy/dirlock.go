package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

// errDirLockUnavailable means this host offers no lock directory (or the
// platform has no flock): the switch goes ahead with a warning instead of
// being refused, as on an install.sh host without the tmpfiles.d entry.
var errDirLockUnavailable = errors.New("config dir lock unavailable")

// errConfigDirLocked means another agent holds the lock for the same dir.
var errConfigDirLocked = errors.New("config dir is managed by another agent")

// dirLock is a held exclusive lock on one config dir. It lives as long as the
// backend that manages that dir; closing the file releases the flock.
type dirLock struct {
	f *os.File
	// key is the lock file name: sha256 of the resolved dir plus ".lock".
	key string
	// dir is the resolved config dir, for messages.
	dir string
}

func (l *dirLock) release() {
	if l != nil && l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}

// dirLockKey resolves dir to an absolute path with every existing symlink
// followed, so a symlink to a dir and the dir itself map to the same lock, and
// returns that path with its lock file name.
func dirLockKey(dir string) (resolved, key string) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = filepath.Clean(dir)
	}
	resolved = resolveExisting(abs)
	sum := sha256.Sum256([]byte(resolved))
	return resolved, hex.EncodeToString(sum[:]) + ".lock"
}

// resolveExisting follows symlinks in the longest existing prefix of p and
// appends the rest, so a dir that does not exist yet still resolves through a
// symlinked parent.
func resolveExisting(p string) string {
	rest := ""
	for {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filepath.Join(p, rest)
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}
