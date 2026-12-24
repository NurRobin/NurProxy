package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/orchestrator/dataperms"
)

// containerDataDir is the data directory in the image's CMD, which a command run
// with docker exec does not see. The image must not name it in NP_DATA_DIR: that
// would also move an agent started with arguments of its own.
const containerDataDir = "/data"

// applyDirs is where apply looks for the default agent's data directory.
type applyDirs struct {
	// env is NP_DATA_DIR.
	env string
	// dirs are searched in order for one with an agent identity.
	dirs []string
	// instances are the named instances on the host, for the error message.
	instances []string
}

// hostApplyDirs reads applyDirs from this host: first the image's directory in
// a container and the one in the installed systemd unit, then the one packages
// and setup use, then the one `nurproxy-agent install` uses.
func hostApplyDirs(container bool) applyDirs {
	paths := instance.For("")
	d := applyDirs{env: os.Getenv("NP_DATA_DIR"), instances: namedInstances(filepath.Join(paths.Root, "instances"), instanceEnvDir)}
	if container {
		d.dirs = append(d.dirs, containerDataDir)
	}
	if unit := installedUnitPath(); unit != "" {
		if dir := unitDataDir(unit); dir != "" {
			d.dirs = append(d.dirs, dir)
		}
	}
	d.dirs = append(d.dirs, paths.DataDir, paths.Root)
	return d
}

// unitDataDir returns the --data-dir of the unit file's ExecStart, or "".
func unitDataDir(unitPath string) string {
	data, err := os.ReadFile(unitPath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		command, ok := strings.CutPrefix(strings.TrimSpace(line), "ExecStart=")
		if !ok {
			continue
		}
		fields := strings.Fields(command)
		for i, field := range fields {
			name, value, inline := strings.Cut(strings.TrimLeft(field, "-"), "=")
			if !strings.HasPrefix(field, "-") || name != "data-dir" {
				continue
			}
			if !inline && i+1 < len(fields) {
				value = fields[i+1]
			}
			return value
		}
	}
	return ""
}

// applyDataDir picks the data directory apply works on: --data-dir, the named
// instance's, NP_DATA_DIR, else the first of d.dirs that has an agent-id.
func applyDataDir(flagDir, name string, d applyDirs) (string, error) {
	if flagDir != "" && name != "" {
		return "", errors.New("--instance and --data-dir exclude each other")
	}
	if flagDir != "" {
		return flagDir, nil
	}
	if !instance.IsDefault(name) {
		if err := instance.Validate(name); err != nil {
			return "", err
		}
		dir := instance.For(name).DataDir
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("the instance %s has no data in %s; pass its data directory with --data-dir instead of --instance", name, dir)
		}
		return dir, nil
	}
	if d.env != "" {
		return d.env, nil
	}
	for _, dir := range d.dirs {
		_, err := os.Lstat(filepath.Join(dir, "agent-id"))
		if err == nil {
			return dir, nil
		}
		if errors.Is(err, fs.ErrPermission) {
			return "", fmt.Errorf("no access to the agent's data directory %s; run this command as root (sudo nurproxy-agent apply <CODE>)", dir)
		}
	}
	if len(d.instances) > 0 {
		return "", fmt.Errorf("no default agent has run on this host, only the named instances %s; pass one with --instance", strings.Join(d.instances, ", "))
	}
	return "", fmt.Errorf("no agent data found in %s; pass the agent's data directory with --data-dir", strings.Join(d.dirs, " or "))
}

// enterDataDirOwner makes a process started as root continue as the owner of
// the agent's data directory. That user controls what is in there, links
// included, so root must neither read nor write in it; and files written from
// now on are the agent's own. It does nothing when the caller is not root.
func enterDataDirOwner(dataDir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	dir, info, err := dataperms.OpenServiceDir(dataDir, false)
	if err != nil {
		return err
	}
	idOwner, _, err := dir.OwnerOf("agent-id")
	_ = dir.Close()
	if err != nil {
		idOwner = -1
	}
	drop, err := applyLeavesRoot(info, idOwner, inContainer())
	if err != nil {
		return fmt.Errorf("refusing to work in %s as root: %w", dataDir, err)
	}
	if !drop {
		return nil
	}
	gid := info.GID
	if u, err := user.LookupId(strconv.Itoa(info.UID)); err == nil {
		if n, err := strconv.Atoi(u.Gid); err == nil {
			gid = n
		}
	}
	if err := dropHelperBootstrapPrivileges(uint32(info.UID), uint32(gid)); err != nil {
		return fmt.Errorf("switching to the owner of %s: %w", dataDir, err)
	}
	return nil
}

// applyLeavesRoot decides whether root has to become the data directory's owner.
// It may stay root when only root controls the directory and what is in it. In
// an application container the agent itself is root, while the directory can be
// a bind mount that belongs to some user of the host; agentIDOwner tells the
// two apart.
func applyLeavesRoot(info dataperms.ServiceDirInfo, agentIDOwner int, container bool) (drop bool, err error) {
	switch {
	case info.UID != 0:
		return !container || agentIDOwner != 0, nil
	case container:
		return false, nil
	case info.OthersWrite:
		return false, errors.New("the directory belongs to root, but other users can write in it; take that away with chmod go-w")
	case info.RootOnlyPath:
		return false, nil
	default:
		return false, errors.New("the directory belongs to root, but another user can replace it")
	}
}

// inContainer reports whether this is a Docker or Podman container. Only root
// can create these markers.
func inContainer() bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Lstat(marker); err == nil {
			return true
		}
	}
	return false
}
