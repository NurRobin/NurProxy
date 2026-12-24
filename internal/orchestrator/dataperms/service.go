//go:build unix

package dataperms

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// parentDirMode is the mode of parent directories OpenServiceDir creates, so
// an unprivileged service user can reach its data directory below them.
const parentDirMode = 0o755

// maxServiceDirLinks bounds how many symlinks OpenServiceDir follows.
const maxServiceDirLinks = 40

// rootUID is replaced in tests, which cannot create files owned by root.
var rootUID uint32

// mkdirat is replaced in tests, to have somebody else create the directory first.
var mkdirat = unix.Mkdirat

// ServiceDirInfo is what OpenServiceDir learned on the way to a directory.
type ServiceDirInfo struct {
	// Created is true when this call created the directory itself.
	Created bool
	// RootOnlyPath is true when nobody but root can rename or replace any
	// directory on the way to it. It says nothing about the directory itself.
	RootOnlyPath bool
	// OthersWrite is true when the directory's mode lets its group or everybody
	// write in it. A sticky bit does not change that.
	OthersWrite bool
	// UID and GID own the directory.
	UID, GID int
}

// OpenServiceDir opens the data directory of a service that may run as an
// unprivileged user, on behalf of root. A symlink on the way is followed only
// when nobody but root can have put it there: the service user may own a
// directory on the path, and a link it planted would make root write wherever
// it points. With create, missing directories are created with mode 0755.
func OpenServiceDir(path string, create bool) (*Dir, ServiceDirInfo, error) {
	info := ServiceDirInfo{RootOnlyPath: true}
	if path == "" {
		return nil, info, fmt.Errorf("data directory is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, info, err
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, info, fmt.Errorf("opening /: %w", err)
	}
	fail := func(err error) (*Dir, ServiceDirInfo, error) {
		_ = unix.Close(fd)
		return nil, info, err
	}
	pending := pathComponents(abs)
	for links := 0; len(pending) > 0; {
		part := pending[0]
		pending = pending[1:]
		rootOnly, err := onlyRootChanges(fd)
		if err != nil {
			return fail(err)
		}
		info.RootOnlyPath = info.RootOnlyPath && rootOnly

		next, err := unix.Openat(fd, part, flags, 0)
		if err == unix.ENOENT && create {
			mkErr := mkdirat(fd, part, parentDirMode)
			if mkErr != nil && mkErr != unix.EEXIST {
				return fail(fmt.Errorf("creating %q for %s: %w", part, abs, mkErr))
			}
			if next, err = unix.Openat(fd, part, flags, 0); err != nil {
				return fail(fmt.Errorf("opening new %q for %s: %w", part, abs, err))
			}
			// With EEXIST somebody else made it in the meantime: not ours to change.
			if mkErr == nil {
				// The caller's umask must not lock the service user out.
				if err := unix.Fchmod(next, parentDirMode); err != nil {
					_ = unix.Close(next)
					return fail(err)
				}
				info.Created = len(pending) == 0
			}
		} else if err != nil {
			var st unix.Stat_t
			if unix.Fstatat(fd, part, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Mode&unix.S_IFMT != unix.S_IFLNK {
				return fail(&os.PathError{Op: "open", Path: abs, Err: err})
			}
			if !rootOnly || st.Uid != rootUID {
				return fail(fmt.Errorf("refusing %s: %q on its path is a symlink that somebody other than root may have created", abs, part))
			}
			if links++; links > maxServiceDirLinks {
				return fail(&os.PathError{Op: "open", Path: abs, Err: unix.ELOOP})
			}
			target, err := readLinkAt(fd, part)
			if err != nil {
				return fail(err)
			}
			pending = append(pathComponents(target), pending...)
			if !filepath.IsAbs(target) {
				continue
			}
			if next, err = unix.Open("/", flags, 0); err != nil {
				return fail(err)
			}
		}
		_ = unix.Close(fd)
		fd = next
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fail(err)
	}
	info.UID, info.GID = int(st.Uid), int(st.Gid)
	info.OthersWrite = st.Mode&0o022 != 0
	return &Dir{fd: fd, path: abs}, info, nil
}

// pathComponents splits path without resolving "..", which has to be looked
// up in the directory a link led to.
func pathComponents(path string) []string {
	var parts []string
	for _, part := range strings.Split(path, "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	return parts
}

// onlyRootChanges reports whether only root can rename or replace an entry
// root made in the directory fd. The sticky bit gives that in /tmp too.
func onlyRootChanges(fd int) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, err
	}
	return st.Uid == rootUID && (st.Mode&0o022 == 0 || st.Mode&unix.S_ISVTX != 0), nil
}

func readLinkAt(fd int, name string) (string, error) {
	buf := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(fd, name, buf)
	if err != nil {
		return "", err
	}
	if n == 0 || n == len(buf) {
		return "", unix.ENAMETOOLONG
	}
	return string(buf[:n]), nil
}

// Stat describes the directory itself.
func (d *Dir) Stat() (os.FileInfo, error) {
	fd, err := unix.FcntlInt(uintptr(d.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), d.path)
	defer f.Close()
	return f.Stat()
}

// SetOwner gives the directory itself, not its entries, to uid and gid.
func (d *Dir) SetOwner(uid, gid int) error { return unix.Fchown(d.fd, uid, gid) }

// SetMode changes the mode of the directory itself.
func (d *Dir) SetMode(mode os.FileMode) error { return unix.Fchmod(d.fd, uint32(mode.Perm())) }

// OwnerOf returns the owner of the entry name, not following a symlink.
func (d *Dir) OwnerOf(name string) (uid, gid int, err error) {
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, 0, err
	}
	return int(st.Uid), int(st.Gid), nil
}

// ReplaceFile writes data to a new file and renames it to name. Whatever was
// at name, a symlink included, is replaced and never written to. The owner is
// set on the new file's descriptor; uid or gid -1 keeps that one.
func (d *Dir) ReplaceFile(name string, data []byte, mode os.FileMode, uid, gid int) (err error) {
	tmp, tmpName, err := d.CreateTemp("write")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = d.Remove(tmpName)
		}
	}()
	_, werr := tmp.Write(data)
	if werr == nil && (uid >= 0 || gid >= 0) {
		werr = tmp.Chown(uid, gid)
	}
	if werr == nil {
		werr = tmp.Chmod(mode)
	}
	if werr == nil {
		werr = tmp.Sync()
	}
	if err := errors.Join(werr, tmp.Close()); err != nil {
		return err
	}
	return d.Rename(tmpName, name)
}
