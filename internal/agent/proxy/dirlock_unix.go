//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package proxy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// lockOpenRetries and lockOpenRetryDelay bound how long an existing lock file
// that refuses to open is retried before it counts as taken. A new file is
// created 0600 under the units' UMask=0077 and only made 0640 by its creator's
// fchmod right after, so a second agent can hit EACCES in that window.
const (
	lockOpenRetries    = 10
	lockOpenRetryDelay = 5 * time.Millisecond
)

// acquireDirLock takes a non-blocking exclusive flock on the lock file for
// configDir inside lockDir. The lock is never taken on the config dir itself:
// that dir is world-readable, so any local user could hold it (KN-5862).
//
// A new lock file is made group-readable (0640, regardless of the unit's
// UMask) so an agent running as another user of group nurproxy-locks can open
// and try it; the setgid lock dir gives it that group. An existing file is
// opened without O_CREAT, which fs.protected_regular would refuse for a file
// owned by another user in a sticky, group-writable dir.
//
// Only a lock dir this agent may not use (it does not exist, Stat is denied,
// or creating a file in it fails with EACCES/EPERM/EROFS: no group
// nurproxy-locks, or a unit sandbox that keeps it read-only) counts as no lock
// dir at all; the switch then goes ahead with a warning. An existing lock file
// that is held, or that still refuses to open after a short retry, is
// errConfigDirLocked and names the file's owner.
func acquireDirLock(lockDir, configDir string) (*dirLock, error) {
	resolved, key := dirLockKey(configDir)
	st, err := os.Stat(lockDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s does not exist", errDirLockUnavailable, lockDir)
		}
		if lockDirDenied(err) {
			return nil, lockDirDeniedError(lockDir, err)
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
	if err != nil && !errors.Is(err, fs.ErrExist) {
		if lockDirDenied(err) {
			return nil, lockDirDeniedError(lockDir, err)
		}
		return nil, fmt.Errorf("create lock file %s for %s: %w", path, resolved, err)
	}
	if !created {
		f, err = openExistingLock(path, flags)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return nil, fmt.Errorf("%w: %s (lock %s, owned by %s, cannot be opened by this agent)",
					errConfigDirLocked, resolved, path, pathOwner(path))
			}
			return nil, fmt.Errorf("open lock file %s for %s: %w", path, resolved, err)
		}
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
	owner := fileOwner(fi)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%w: %s (lock %s, owned by %s, is held)", errConfigDirLocked, resolved, path, owner)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	l := &dirLock{f: f, key: key, dir: resolved}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		l.foreignOwner = owner
	}
	return l, nil
}

// openExistingLock opens an existing lock file, retrying a permission error a
// few times: its creator may not have run fchmod(0640) yet.
func openExistingLock(path string, flags int) (*os.File, error) {
	var err error
	for i := 0; i < lockOpenRetries; i++ {
		var f *os.File
		f, err = os.OpenFile(path, flags, 0)
		if err == nil || !errors.Is(err, fs.ErrPermission) {
			return f, err
		}
		time.Sleep(lockOpenRetryDelay)
	}
	return nil, err
}

// pathOwner names the owner of path without following a symlink.
func pathOwner(path string) string {
	fi, err := os.Lstat(path)
	if err != nil {
		return "an unknown user"
	}
	return fileOwner(fi)
}

// fileOwner names the user that owns fi: "user NAME (uid N)", or "uid N" when
// the uid has no name.
func fileOwner(fi fs.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "an unknown user"
	}
	uid := strconv.FormatUint(uint64(st.Uid), 10)
	if u, err := user.LookupId(uid); err == nil && u.Username != "" {
		return fmt.Sprintf("user %s (uid %s)", u.Username, uid)
	}
	return "uid " + uid
}

// lockDirDenied reports whether err means this agent may not create lock
// files in the lock dir: EACCES or EPERM (the agent lacks the group
// nurproxy-locks) or EROFS (the unit's ProtectSystem=strict keeps the dir
// read-only because it has no ReadWritePaths for it).
func lockDirDenied(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EROFS)
}

func lockDirDeniedError(lockDir string, err error) error {
	return fmt.Errorf("%w: cannot use %s (%v); the agent's unit needs SupplementaryGroups=nurproxy-locks and ReadWritePaths=-%s",
		errDirLockUnavailable, lockDir, unwrapPathError(err), lockDir)
}

// unwrapPathError drops the path from a *fs.PathError, which the message
// already names.
func unwrapPathError(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
