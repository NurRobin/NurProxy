package install

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/NurRobin/NurProxy/internal/orchestrator/dataperms"
)

// Manager installs and removes a Service using a host's native service system.
type Manager interface {
	// Install lays out files and registers + starts the service.
	Install(s Service, out io.Writer) error
	// Uninstall stops and removes the service; purge also deletes its data.
	Uninstall(s Service, purge bool, out io.Writer) error
	// Name identifies the mechanism (systemd, launchd, openrc, rc.d, none).
	Name() string
}

// Detect picks the service manager for the current host. Linux prefers systemd,
// falling back to OpenRC (Alpine) and finally a no-op that only lays out files.
func Detect() Manager {
	switch runtime.GOOS {
	case "darwin":
		return launchdManager{}
	case "freebsd":
		return rcdManager{}
	default: // linux and other unixes
		if _, err := exec.LookPath("systemctl"); err == nil {
			return systemdManager{}
		}
		if hasOpenRC() {
			return openrcManager{}
		}
		return noopManager{}
	}
}

// Install installs s using the manager detected for this host.
func Install(s Service, out io.Writer) error {
	UseSystemPath()
	m := Detect()
	if err := checkEnvExposure(m.Name(), s); err != nil {
		return err
	}
	return m.Install(s, out)
}

// checkEnvExposure refuses a proxy URL with a user name or password in s.Env
// for managers that would write it somewhere every local user can read: the
// OpenRC script and rc.d script (0755, and rc.d also puts the environment on
// daemon(8)'s command line, visible in ps) and the launchd plist (0644). Only
// systemd keeps Env in a 0640 EnvironmentFile; the no-op manager writes no Env.
func checkEnvExposure(manager string, s Service) error {
	switch manager {
	case "systemd", "none":
		return nil
	}
	for _, k := range sortedKeys(s.Env) {
		if !strings.EqualFold(k, "HTTPS_PROXY") && !strings.EqualFold(k, "HTTP_PROXY") && !strings.EqualFold(k, "ALL_PROXY") {
			continue
		}
		if u, err := url.Parse(s.Env[k]); err == nil && u.User != nil {
			return fmt.Errorf("--proxy with a user name or password is only supported with systemd: "+
				"%s would write it into a file every local user can read; use a proxy without credentials "+
				"or set %s yourself in a root-only place", manager, k)
		}
	}
	return nil
}

// Uninstall removes s using the manager detected for this host.
func Uninstall(s Service, purge bool, out io.Writer) error {
	UseSystemPath()
	return Detect().Uninstall(s, purge, out)
}

// UseSystemPath appends the system administration directories to this process's
// PATH. Root from a plain `su` on Debian keeps the user's PATH, which lacks
// them, and with them useradd and other tools an install runs.
func UseSystemPath() {
	dirs := filepath.SplitList(os.Getenv("PATH"))
	for _, dir := range []string{"/usr/local/sbin", "/usr/sbin", "/sbin"} {
		if !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	_ = os.Setenv("PATH", strings.Join(dirs, string(os.PathListSeparator)))
}

// hasOpenRC reports whether the host uses OpenRC (Alpine and friends).
func hasOpenRC() bool {
	if _, err := exec.LookPath("rc-update"); err == nil {
		return true
	}
	if fi, err := os.Stat("/sbin/openrc-run"); err == nil && !fi.IsDir() {
		return true
	}
	return false
}

// requireRoot returns an error if not running as the POSIX superuser.
func requireRoot() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("install must run as root (try: sudo %s install ...)", filepath.Base(os.Args[0]))
	}
	return nil
}

// ensureDataDir creates the data directory and writes the config file
// (e.g. agent.yaml) — the OS-neutral filesystem prep shared by every manager.
// Both are handed to Service.User: the installer runs as root, so without the
// chown a non-root service user cannot write its data dir (or read its config)
// and the service dies at first boot.
//
// The service user owns the data dir, so it may hold links that user planted.
// Everything here goes through directory descriptors and never follows them
// (see dataperms.OpenServiceDir).
func ensureDataDir(s Service, out io.Writer) error {
	if s.CreateUser {
		if err := ensureSystemUser(s.User, s.DataDir, out); err != nil {
			return err
		}
	}
	if s.DataDir != "" {
		mode := os.FileMode(0o750)
		if s.PrivateData {
			mode = 0o700
		}
		if s.PrivateData {
			dir, err := dataperms.OpenDir(s.DataDir, true)
			if err != nil {
				return fmt.Errorf("restricting data dir %s: %w", s.DataDir, err)
			}
			uid, gid, change, idErr := serviceUserIDs(s)
			if idErr != nil {
				_ = dir.Close()
				return idErr
			}
			if change {
				_, err = dir.HardenOwned(uid, gid)
			} else {
				_, err = dir.Harden()
			}
			_ = dir.Close()
			if err != nil {
				return fmt.Errorf("restricting data dir %s: %w", s.DataDir, err)
			}
		} else if err := ensureServiceDataDir(s, mode); err != nil {
			return err
		}
		fprintf(out, "• data dir %s\n", s.DataDir)
	}
	if s.ConfigFile != "" {
		if err := writeServiceConfig(s); err != nil {
			return err
		}
		fprintf(out, "• config %s\n", s.ConfigFile)
	}
	return nil
}

// ensureServiceDataDir creates or takes over a data dir that belongs to
// Service.User, below s.RootDir when that is set.
func ensureServiceDataDir(s Service, mode os.FileMode) (err error) {
	uid, gid, change, err := serviceUserIDs(s)
	if err != nil {
		return err
	}
	parentSafe := true
	if s.RootDir != "" {
		var restore func() error
		if parentSafe, restore, err = ensureRootDir(s.RootDir); err != nil {
			return err
		}
		// Otherwise the next run would find a directory of root and trust
		// what this one refused.
		defer func() {
			if err != nil {
				err = errors.Join(err, restore())
			}
		}()
	}
	dir, info, err := dataperms.OpenServiceDir(s.DataDir, true)
	if err != nil {
		return fmt.Errorf("creating data dir %s: %w", s.DataDir, err)
	}
	defer dir.Close()
	if info.Created {
		if err := dir.SetMode(mode); err != nil {
			return fmt.Errorf("setting the mode of data dir %s: %w", s.DataDir, err)
		}
	}
	if !change {
		return nil
	}
	// Another user could have moved one of root's directories here.
	if !info.Created && info.UID == 0 && (!info.RootOnlyPath || !parentSafe) {
		// The advice must not end in a chown that user can redirect: take the
		// parent back first, and never follow a link.
		return fmt.Errorf("refusing to hand %[1]s to %[2]s: it belongs to root, but lies in a directory another user can change. "+
			"First give that directory back to root and take write access from group and others (chown -h root, chmod go-w), "+
			"then look at what is in %[1]s. If it is the agent's own, run chown -h %[2]s %[1]s and try again", s.DataDir, s.User)
	}
	if err := dir.SetOwner(uid, gid); err != nil {
		return fmt.Errorf("chowning %s to %s: %w", s.DataDir, s.User, err)
	}
	return nil
}

// ensureRootDir makes path a directory of root that everybody can pass
// through. safe is false when another user could write in it until now and may
// have prepared what is in it; restore then puts its owner and mode back.
func ensureRootDir(path string) (safe bool, restore func() error, err error) {
	dir, info, err := dataperms.OpenServiceDir(path, true)
	if err != nil {
		return false, nil, fmt.Errorf("creating %s: %w", path, err)
	}
	defer dir.Close()
	before, err := dir.Stat()
	if err != nil {
		return false, nil, err
	}
	if os.Geteuid() == 0 {
		if err := dir.SetOwner(0, 0); err != nil {
			return false, nil, fmt.Errorf("chowning %s to root: %w", path, err)
		}
	}
	if err := dir.SetMode(0o755); err != nil {
		return false, nil, fmt.Errorf("setting the mode of %s: %w", path, err)
	}
	if info.UID == 0 && !info.OthersWrite {
		return true, func() error { return nil }, nil
	}
	return false, func() error {
		dir, _, err := dataperms.OpenServiceDir(path, false)
		if err != nil {
			return err
		}
		defer dir.Close()
		return errors.Join(dir.SetMode(before.Mode()), dir.SetOwner(info.UID, info.GID))
	}, nil
}

// writeServiceConfig writes s.ConfigFile for the service user (mode 0640).
// Its directory is only handed over when this call created it, so a shared
// pre-existing directory keeps its ownership.
func writeServiceConfig(s Service) error {
	uid, gid, change, err := serviceUserIDs(s)
	if err != nil {
		return err
	}
	if !change {
		uid, gid = -1, -1
	}
	confDir := filepath.Dir(s.ConfigFile)
	dir, info, err := dataperms.OpenServiceDir(confDir, true)
	if err != nil {
		return fmt.Errorf("creating config dir: %w", err)
	}
	defer dir.Close()
	if info.Created {
		if err := dir.SetMode(0o750); err != nil {
			return fmt.Errorf("setting the mode of %s: %w", confDir, err)
		}
		if change {
			if err := dir.SetOwner(uid, gid); err != nil {
				return fmt.Errorf("chowning %s to %s: %w", confDir, s.User, err)
			}
		}
	}
	if err := dir.ReplaceFile(filepath.Base(s.ConfigFile), []byte(s.ConfigData), 0o640, uid, gid); err != nil {
		return fmt.Errorf("writing config file %s: %w", s.ConfigFile, err)
	}
	return nil
}

func serviceUserIDs(s Service) (uid, gid int, change bool, err error) {
	if s.User == "" || s.User == "root" {
		return 0, 0, false, nil
	}
	u, err := user.Lookup(s.User)
	if err != nil {
		return 0, 0, false, fmt.Errorf("looking up service user %q (create the user first, or pass --user root): %w", s.User, err)
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, false, fmt.Errorf("parsing uid %q of service user %s: %w", u.Uid, s.User, err)
	}
	gid, err = strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, false, fmt.Errorf("parsing gid %q of service user %s: %w", u.Gid, s.User, err)
	}
	return uid, gid, true, nil
}

// removeData deletes the env file, config file, and (with purge) the data dir,
// then prints the closing line. Shared by every manager's Uninstall.
func removeData(s Service, purge bool, out io.Writer) error {
	if purge {
		paths := []string{s.EnvFile, s.ConfigFile}
		if s.DataEntries == nil {
			paths = append(paths, s.DataDir)
		}
		for _, p := range paths {
			if p == "" {
				continue
			}
			if err := os.RemoveAll(p); err != nil && !os.IsNotExist(err) {
				fprintf(out, "! could not remove %s: %v\n", p, err)
				continue
			}
			fprintf(out, "• removed %s\n", p)
		}
		if s.DataEntries != nil {
			if err := removeDataEntries(s.DataDir, s.DataEntries, out); err != nil {
				fprintf(out, "! could not remove the data in %s: %v\n", s.DataDir, err)
			}
		}
	} else if s.DataDir != "" {
		fprintf(out, "• kept data dir %s (use --purge to remove)\n", s.DataDir)
	}
	fprintf(out, "✓ %s uninstalled.\n", s.Name)
	return nil
}

// removeDataEntries removes only the named entries of dataDir, and dataDir
// itself when nothing else is in it. What stays is reported.
func removeDataEntries(dataDir string, names []string, out io.Writer) error {
	root, err := openServiceRoot(dataDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	for _, name := range names {
		if _, err := root.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		p := filepath.Join(dataDir, name)
		if err := root.RemoveAll(name); err != nil {
			fprintf(out, "! could not remove %s: %v\n", p, err)
			continue
		}
		fprintf(out, "• removed %s\n", p)
	}
	left, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	if len(left) == 0 {
		if err := os.Remove(dataDir); err != nil {
			return err
		}
		fprintf(out, "• removed %s\n", dataDir)
		return nil
	}
	kept := make([]string, len(left))
	for i, e := range left {
		kept[i] = e.Name()
	}
	fprintf(out, "• kept %s, which holds more than this service's own data: %s\n", dataDir, strings.Join(kept, ", "))
	return nil
}

// openServiceRoot opens dataDir as an os.Root under the link rules of
// dataperms.OpenServiceDir.
func openServiceRoot(dataDir string) (*os.Root, error) {
	dir, _, err := dataperms.OpenServiceDir(dataDir, false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	held, err := dir.Stat()
	if err == nil {
		var opened os.FileInfo
		if opened, err = root.Stat("."); err == nil && !os.SameFile(held, opened) {
			err = fmt.Errorf("%s was replaced while it was being opened", dataDir)
		}
	}
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

// noopManager lays out files but cannot register a service; it tells the user
// how to start the daemon by hand.
type noopManager struct{}

func (noopManager) Name() string { return "none" }

func (noopManager) Install(s Service, out io.Writer) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if err := ensureDataDir(s, out); err != nil {
		return err
	}
	cmd := strings.Join(append([]string{s.BinaryPath}, s.Args...), " ")
	fprintf(out, "! no supported service manager found — laid out files only.\n")
	fprintf(out, "  Start it manually (and wire it into your init system): %s\n", cmd)
	return nil
}

func (noopManager) Uninstall(s Service, purge bool, out io.Writer) error {
	return removeData(s, purge, out)
}
