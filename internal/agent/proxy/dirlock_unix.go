//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package proxy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// acquireDirLock takes a non-blocking exclusive flock on the lock file for
// configDir inside lockDir. The lock is never taken on the config dir itself:
// that dir is world-readable, so any local user could hold it (KN-5862).
//
// A new lock file is made group-readable (0640, regardless of the unit's
// UMask) so an agent running as another user of group nurproxy can open and
// try it; the setgid lock dir gives it that group. An existing file is opened
// without O_CREAT, which fs.protected_regular would refuse for a file owned by
// another user in a sticky, group-writable dir.
func acquireDirLock(lockDir, configDir string) (*dirLock, error) {
	resolved, key := dirLockKey(configDir)
	st, err := os.Stat(lockDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s does not exist", errDirLockUnavailable, lockDir)
		}
		return nil, fmt.Errorf("lock dir %s: %w", lockDir, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("lock dir %s is not a directory", lockDir)
	}

	path := filepath.Join(lockDir, key)
	const flags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	f, err := os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0o640)
	created := err == nil
	if errors.Is(err, fs.ErrExist) {
		f, err = os.OpenFile(path, flags, 0)
	}
	if err != nil {
		return nil, fmt.Errorf("open lock file %s for %s: %w", path, resolved, err)
	}
	if created {
		if err := f.Chmod(0o640); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("chmod lock file %s: %w", path, err)
		}
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("lock file %s is not a regular file", path)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s (lock %s)", errConfigDirLocked, resolved, path)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return &dirLock{f: f, key: key, dir: resolved}, nil
}
