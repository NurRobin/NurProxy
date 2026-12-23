package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
)

// errDirLockUnavailable means this host offers no lock directory (or the
// platform has no flock): the switch goes ahead with a warning instead of
// being refused, as on an install.sh host without the tmpfiles.d entry.
var errDirLockUnavailable = errors.New("config dir lock unavailable")

// errConfigDirLocked means another agent holds the lock for the same dir, or
// its lock file exists but this agent may not open it.
var errConfigDirLocked = errors.New("config dir is managed by another agent")

// errConfigDirNotEntitled means the dir belongs to another agent instance by
// its layout (see configDirOwner), so this agent is refused whatever the lock
// says.
var errConfigDirNotEntitled = errors.New("config dir belongs to another agent instance")

// etcRoot is where the default and the per-instance proxy layouts live. Tests
// point it at a temp dir.
var etcRoot = "/etc"

// configDirOwner returns the agent instance that dir (a resolved lock target)
// belongs to by its layout, so the lock cannot be used to keep the rightful
// agent off its own dir:
//
//   - anything inside /etc/nginx/nurproxy-NAME, /etc/apache2/nurproxy-NAME or
//     /etc/httpd/nurproxy-NAME (the trees instance.For puts NAME's include
//     dirs in) belongs to instance NAME;
//   - the default layouts /etc/nginx/sites-available, /etc/nginx/conf.d,
//     /etc/apache2/sites-available and /etc/httpd/conf.d belong to the
//     default instance.
//
// ok is false for any other dir: there the lock alone decides.
func configDirOwner(dir string) (name string, ok bool) {
	dir = filepath.Clean(dir)
	for _, d := range []string{"nginx/sites-available", "nginx/conf.d", "apache2/sites-available", "httpd/conf.d"} {
		if dir == filepath.Join(etcRoot, d) {
			return instance.Default, true
		}
	}
	rel, err := filepath.Rel(etcRoot, dir)
	if err != nil {
		return "", false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) < 2 || !strings.HasPrefix(parts[1], "nurproxy-") {
		return "", false
	}
	name = strings.TrimPrefix(parts[1], "nurproxy-")
	if instance.IsDefault(name) || instance.Validate(name) != nil {
		return "", false
	}
	p := instance.For(name)
	for _, tree := range []string{filepath.Dir(p.NginxIncludeDir), p.ApacheIncludeDir, filepath.Dir(p.ApacheIncludeDirRHEL)} {
		root := filepath.Join(etcRoot, strings.TrimPrefix(tree, "/etc"))
		if dir == root || strings.HasPrefix(dir, root+string(filepath.Separator)) {
			return name, true
		}
	}
	return "", false
}

// instanceUser is the OS user the packages run instance name as.
func instanceUser(name string) string {
	if instance.IsDefault(name) {
		return "nurproxy"
	}
	return "nurproxy-" + name
}

// describeInstance names an instance for messages.
func describeInstance(name string) string {
	if instance.IsDefault(name) {
		return fmt.Sprintf("the default agent instance (user %s)", instanceUser(name))
	}
	return fmt.Sprintf("agent instance %q (user %s)", name, instanceUser(name))
}

// dirLock is a held exclusive lock on one config dir. It lives as long as the
// backend that manages that dir; closing the file releases the flock.
type dirLock struct {
	f *os.File
	// key is the lock file name: sha256 of the resolved dir plus ".lock".
	key string
	// dir is the resolved config dir, for messages.
	dir string
	// ownerUID is the uid that owns the lock file (-1 when unknown), owner
	// names it for messages: a uid other than this agent's means another user
	// created the file first.
	ownerUID int
	owner    string
}

// currentUID is this agent's effective uid. Tests replace it to see a lock
// file of their own as one created by another user.
var currentUID = os.Geteuid

// lookupUID resolves a user name to its uid. Tests replace it.
var lookupUID = func(name string) (int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return -1, err
	}
	return strconv.Atoi(u.Uid)
}

// foreignLockOwner reports whether l's file was created by a user that is
// neither this agent nor instance name's own user (nurproxy or
// nurproxy-NAME), on a dir that belongs to name.
func foreignLockOwner(l *dirLock, name string) bool {
	if l == nil || l.ownerUID < 0 || l.ownerUID == currentUID() {
		return false
	}
	uid, err := lookupUID(instanceUser(name))
	return err != nil || uid != l.ownerUID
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
