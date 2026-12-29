package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/shared/install"
)

// defaultAgentAPIPort is the local API port of the default instance; a named
// instance must never take it.
const defaultAgentAPIPort = 8780

// instanceAPIPortFirst and instanceAPIPortLast bound the ports setup picks
// from when --api-port is not given.
const (
	instanceAPIPortFirst = 8781
	instanceAPIPortLast  = 8879
)

// instanceLocksGroup is the one supplementary group every instance user gets:
// it owns only the shared config-dir lock directory (root:nurproxy-locks
// 1770), which the default agent and every instance use together.
const instanceLocksGroup = install.AgentLockGroup

// defaultAgentGroup is the default agent's group. It opens the default
// agent's agent.env, its helper-staging directory and its root helper's
// socket, so an instance user must never be a member of it.
const defaultAgentGroup = "nurproxy"

// instanceIncludeMarker marks the line setup adds in front of the include
// directive it writes into the proxy's main configuration.
const instanceIncludeMarker = "# nurproxy-agent instance "

// agentTemplateUnitPaths are where the package puts nurproxy-agent@.service,
// in systemd's precedence order.
var agentTemplateUnitPaths = []string{
	"/etc/systemd/system/nurproxy-agent@.service",
	"/usr/lib/systemd/system/nurproxy-agent@.service",
	"/lib/systemd/system/nurproxy-agent@.service",
}

// setupAccounts looks up the system accounts setup --instance creates.
type setupAccounts interface {
	// Group returns the gid of group name; ok is false when it is missing.
	Group(name string) (gid int, ok bool, err error)
	// User returns uid and primary gid of user name; ok is false when it is
	// missing.
	User(name string) (uid, gid int, ok bool, err error)
	// InGroup reports whether user name is a member of group (primary or
	// supplementary).
	InGroup(name, group string) (bool, error)
}

// setupOwners reads and sets file ownership. Tests replace it, because they
// cannot chown to root or to the instance user.
type setupOwners interface {
	Owner(path string) (uid, gid int, err error)
	Chown(path string, uid, gid int) error
}

// instanceSetup is `nurproxy-agent setup --instance NAME`: it lays down
// everything a named instance needs on this host and starts it. Every host
// path is below Root ("/" outside tests), every external command goes
// through Run, so the steps run unprivileged against a temp dir in tests.
// A second run with the same answers changes nothing.
type instanceSetup struct {
	Root         string
	Name         string
	Orchestrator string
	FQDN         string
	// ProxyType is nginx or apache; empty detects it from the host.
	ProxyType string
	// APIPort is the agent's local API port; 0 keeps the one the instance
	// already has or picks a free one.
	APIPort  int
	ProxyEnv map[string]string

	Out      io.Writer
	Run      func(name string, args ...string) error
	Accounts setupAccounts
	Owners   setupOwners
	// RootUID and RootGID own the root-owned paths (0 outside tests).
	RootUID, RootGID int
	// PortFree reports whether a TCP port is free on this host.
	PortFree func(port int) bool
	// Active reports whether a systemd unit is running.
	Active func(unit string) bool
	// Nologin is the login shell of the instance user.
	Nologin string
}

// proxyLayout is where the instance's vhosts go for one proxy and how setup
// wires them into the proxy's main configuration.
type proxyLayout struct {
	kind string
	// mainConfig is the proxy's main configuration file.
	mainConfig string
	// includeDirs are the directories setup creates, parents first; the last
	// one is the instance's include (and NP_PROXY_CONFIG_DIR) directory.
	includeDirs []string
	// directive is the include line setup adds when the main config lacks
	// one for the include directory.
	directive string
	// test is the config test command run after the main config changed.
	test []string
}

func (l proxyLayout) includeDir() string { return l.includeDirs[len(l.includeDirs)-1] }

// backup is the host path of the copy setup makes of mainConfig before it adds
// the include of instance name.
func (l proxyLayout) backup(name string) string { return l.mainConfig + ".nurproxy-" + name + ".bak" }

// path maps an absolute host path below s.Root.
func (s *instanceSetup) path(p string) string { return filepath.Join(s.Root, p) }

func (s *instanceSetup) printf(format string, a ...any) { _, _ = fmt.Fprintf(s.Out, format, a...) }

// apply runs every step in order. Checks that can refuse the setup run before
// anything on the host changes.
func (s *instanceSetup) apply() error {
	if err := instance.Validate(s.Name); err != nil {
		return err
	}
	if instance.IsDefault(s.Name) {
		return fmt.Errorf("setup --instance needs a name other than %q (run setup without --instance for the default agent)", instance.Default)
	}
	agentUser := "nurproxy-" + s.Name
	if err := checkInstanceUser(agentUser); err != nil {
		return err
	}
	paths := instance.For(s.Name)
	if firstExisting(s.rooted(agentTemplateUnitPaths)) == "" {
		return fmt.Errorf("the template unit nurproxy-agent@.service is not installed (looked in %s); "+
			"install or upgrade the nurproxy-agent package to a release that ships it", strings.Join(agentTemplateUnitPaths, ", "))
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	// A restart an earlier run left pending is caught up before the checks
	// on the operator's input, so a run those checks refuse still takes the
	// dropped group away from the running agent.
	if err := s.restartPending(paths.AgentUnit); err != nil {
		return err
	}
	layout, err := s.layout(paths)
	if err != nil {
		return err
	}
	port, err := s.apiPort(paths)
	if err != nil {
		return err
	}

	uid, gid, err := s.ensureAccounts(agentUser, paths.DataDir)
	// A running agent keeps the groups it started with, so a group change
	// takes effect only through a restart. It runs here, before any later
	// step can fail, and also when ensureAccounts failed after changing a
	// group; a restart that fails stays pending for the next run.
	if rerr := s.restartPending(paths.AgentUnit); rerr != nil {
		return errors.Join(err, rerr)
	}
	if err != nil {
		return err
	}
	if err := s.ensureDirs(paths, layout, uid, gid); err != nil {
		return err
	}
	includeChanged, err := s.ensureInclude(layout)
	if err != nil {
		return err
	}
	env := instanceEnv(s.Orchestrator, s.FQDN, s.Name, port, layout, s.ProxyEnv)
	envChanged, err := s.ensureEnvFile(paths.EnvFile, install.RenderEnv(env), gid)
	if err != nil {
		return err
	}
	if err := s.Run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	// enable --now leaves a running agent alone, so a changed agent.env or
	// include only takes effect through a restart; try-restart does nothing
	// when the unit is not running yet.
	if includeChanged || envChanged {
		if err := s.Run("systemctl", "try-restart", paths.AgentUnit); err != nil {
			return err
		}
	}
	if err := s.Run("systemctl", "enable", "--now", paths.AgentUnit); err != nil {
		return err
	}
	s.printf("✓ %s enabled and started. Logs: journalctl -u %s -f\n", paths.AgentUnit, paths.AgentUnit)
	return nil
}

// checkInstanceUser refuses an instance user that would be one of the shared
// groups: nurproxy-NAME is the instance's user and group, so it must be
// neither the default agent's group nor the lock group.
func checkInstanceUser(agentUser string) error {
	if agentUser == instanceLocksGroup || agentUser == defaultAgentGroup {
		return fmt.Errorf("the instance user %s would be the shared group %s; pick another instance name", agentUser, agentUser)
	}
	return nil
}

// restartMarkerDir holds the pending-restart markers. It is below /run on
// purpose: a reboot restarts every agent with fresh groups and clears them.
const restartMarkerDir = "/run"

// restartMarker is the root-owned file that says the instance's agent still
// has to restart because its groups changed.
func (s *instanceSetup) restartMarker() string {
	return s.path(filepath.Join(restartMarkerDir, "nurproxy-agent-setup.restart-"+s.Name))
}

// markRestart records that the instance's agent has to restart. It is set
// before a group change, so a run that stops between the change and the
// restart leaves the restart to the next run.
func (s *instanceSetup) markRestart() error {
	f, err := os.OpenFile(s.restartMarker(), os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("record the pending restart: %w", err)
	}
	return f.Close()
}

// restartPending restarts a running agent whose restart is still pending and
// then clears the marker. A failed restart keeps it for the next run.
func (s *instanceSetup) restartPending(unit string) error {
	if _, err := os.Lstat(s.restartMarker()); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	active := s.Active(unit)
	if err := s.Run("systemctl", "try-restart", unit); err != nil {
		return fmt.Errorf("restarting %s after its groups changed: %w (the next setup run retries it)", unit, err)
	}
	if err := os.Remove(s.restartMarker()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if active {
		s.printf("• restarted %s so its group change takes effect\n", unit)
	}
	return nil
}

// setupLockPath serializes setup --instance runs on a host: the API port
// choice and the edit of the proxy's main config are read-modify-write steps
// that two concurrent runs would otherwise race on.
const setupLockPath = "/run/nurproxy-agent-setup.lock"

// lock takes the host-wide setup lock, waiting for another run to finish,
// and returns its release.
func (s *instanceSetup) lock() (func(), error) {
	p := s.path(setupLockPath)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open setup lock: %w", err)
	}
	fd := int(f.Fd())
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		s.printf("• waiting for another setup run to finish (%s)\n", setupLockPath)
		err = syscall.Flock(fd, syscall.LOCK_EX)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", setupLockPath, err)
		}
	} else if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock %s: %w", setupLockPath, err)
	}
	return func() { _ = f.Close() }, nil
}

// rooted maps host paths below s.Root.
func (s *instanceSetup) rooted(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = s.path(p)
	}
	return out
}

// layout picks the proxy the instance manages: the --proxy-type, or the one
// proxy whose main configuration exists on this host.
func (s *instanceSetup) layout(paths instance.Paths) (proxyLayout, error) {
	nginx := proxyLayout{
		kind:        "nginx",
		mainConfig:  "/etc/nginx/nginx.conf",
		includeDirs: []string{filepath.Dir(paths.NginxIncludeDir), paths.NginxIncludeDir},
		directive:   "include " + paths.NginxIncludeDir + "/*.conf;",
		test:        []string{"nginx", "-t"},
	}
	apacheDebian := proxyLayout{
		kind:        "apache",
		mainConfig:  "/etc/apache2/apache2.conf",
		includeDirs: []string{paths.ApacheInclude("/etc/apache2")},
		directive:   "IncludeOptional " + paths.ApacheInclude("/etc/apache2") + "/*.conf",
		test:        []string{"apache2ctl", "configtest"},
	}
	rhelDir := paths.ApacheInclude("/etc/httpd")
	apacheRHEL := proxyLayout{
		kind:        "apache",
		mainConfig:  "/etc/httpd/conf/httpd.conf",
		includeDirs: []string{filepath.Dir(rhelDir), rhelDir},
		directive:   "IncludeOptional " + rhelDir + "/*.conf",
		test:        []string{"apachectl", "configtest"},
	}
	var found []proxyLayout
	for _, l := range []proxyLayout{nginx, apacheDebian, apacheRHEL} {
		if s.ProxyType != "" && l.kind != s.ProxyType {
			continue
		}
		if fileExists(s.path(l.mainConfig)) {
			found = append(found, l)
		}
	}
	switch {
	case s.ProxyType != "" && s.ProxyType != "nginx" && s.ProxyType != "apache":
		return proxyLayout{}, fmt.Errorf("--proxy-type %q is not supported (use nginx or apache)", s.ProxyType)
	case len(found) == 1:
		return found[0], nil
	case len(found) == 0 && s.ProxyType != "":
		return proxyLayout{}, fmt.Errorf("no %s configuration found on this host (looked for /etc/nginx/nginx.conf, /etc/apache2/apache2.conf, /etc/httpd/conf/httpd.conf)", s.ProxyType)
	case len(found) == 0:
		return proxyLayout{}, fmt.Errorf("no nginx or Apache configuration found on this host; a named instance manages an existing proxy")
	case s.ProxyType == "":
		return proxyLayout{}, fmt.Errorf("both nginx and Apache are configured on this host; pick one with --proxy-type nginx|apache")
	default:
		return proxyLayout{}, fmt.Errorf("found more than one %s configuration; set it up by hand", s.ProxyType)
	}
}

// apiPort returns the instance's local API port: --api-port, else the port
// its agent.env already has, else the first free one from the instance range.
// A port the default agent or another instance uses is refused.
func (s *instanceSetup) apiPort(paths instance.Paths) (int, error) {
	taken := s.takenAPIPorts()
	current, _ := strconv.Atoi(envFileValue(s.path(paths.EnvFile), "NP_API_PORT"))
	if s.APIPort != 0 {
		if s.APIPort < 1 || s.APIPort > 65535 {
			return 0, fmt.Errorf("--api-port %d is not a port", s.APIPort)
		}
		if owner, ok := taken[s.APIPort]; ok {
			return 0, fmt.Errorf("--api-port %d is already used by %s", s.APIPort, owner)
		}
		if s.APIPort != current && !s.PortFree(s.APIPort) {
			return 0, fmt.Errorf("--api-port %d is in use on this host", s.APIPort)
		}
		return s.APIPort, nil
	}
	if current != 0 {
		if owner, ok := taken[current]; ok {
			return 0, fmt.Errorf("%s sets NP_API_PORT=%d, which %s uses too; pick another with --api-port", paths.EnvFile, current, owner)
		}
		return current, nil
	}
	for port := instanceAPIPortFirst; port <= instanceAPIPortLast; port++ {
		if _, ok := taken[port]; !ok && s.PortFree(port) {
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free API port between %d and %d; pass one with --api-port", instanceAPIPortFirst, instanceAPIPortLast)
}

// takenAPIPorts maps the API ports of the default agent and every other
// instance on this host to who uses them.
func (s *instanceSetup) takenAPIPorts() map[int]string {
	taken := map[int]string{defaultAgentAPIPort: "the default agent"}
	if p, err := strconv.Atoi(envFileValue(s.path(instance.For("").EnvFile), "NP_API_PORT")); err == nil {
		taken[p] = "the default agent"
	}
	entries, _ := os.ReadDir(s.path("/etc/nurproxy-agent/instances"))
	for _, e := range entries {
		if e.Name() == s.Name || instance.Validate(e.Name()) != nil || instance.IsDefault(e.Name()) {
			continue
		}
		if p, err := strconv.Atoi(envFileValue(s.path(instance.For(e.Name()).EnvFile), "NP_API_PORT")); err == nil {
			taken[p] = "instance " + e.Name()
		}
	}
	return taken
}

// ensureAccounts creates the groups nurproxy-locks and nurproxy-NAME and the
// system user nurproxy-NAME (supplementary group nurproxy-locks) when they are
// missing, takes an existing instance user out of the default agent's group
// nurproxy, and returns the user's uid and its group's gid. Before it changes
// an existing user's groups it marks the agent for a restart.
func (s *instanceSetup) ensureAccounts(agentUser, home string) (uid, gid int, err error) {
	for _, group := range []string{instanceLocksGroup, agentUser} {
		_, ok, err := s.Accounts.Group(group)
		if err != nil {
			return 0, 0, err
		}
		if !ok {
			if err := s.Run("groupadd", "--system", group); err != nil {
				return 0, 0, err
			}
		}
	}
	gid, ok, err := s.Accounts.Group(agentUser)
	if err != nil || !ok {
		return 0, 0, fmt.Errorf("group %s is missing after groupadd: %v", agentUser, err)
	}
	if _, primary, ok, err := s.Accounts.User(agentUser); err != nil {
		return 0, 0, err
	} else if !ok {
		if err := s.Run("useradd", "--system", "--gid", agentUser, "--groups", instanceLocksGroup,
			"--home-dir", home, "--no-create-home", "--shell", s.Nologin, agentUser); err != nil {
			return 0, 0, err
		}
	} else if err := s.checkPrimaryGroup(agentUser, primary); err != nil {
		// Refused before any of the user's groups change.
		return 0, 0, err
	} else if member, err := s.Accounts.InGroup(agentUser, instanceLocksGroup); err != nil {
		return 0, 0, err
	} else if !member {
		if err := s.markRestart(); err != nil {
			return 0, 0, err
		}
		if err := s.Run("usermod", "--append", "--groups", instanceLocksGroup, agentUser); err != nil {
			return 0, 0, err
		}
	}
	uid, primary, ok, err := s.Accounts.User(agentUser)
	if err != nil || !ok {
		return 0, 0, fmt.Errorf("user %s is missing after useradd: %v", agentUser, err)
	}
	if uid == s.RootUID {
		return 0, 0, fmt.Errorf("user %s is root; refusing to run an instance as root", agentUser)
	}
	if err := s.leaveDefaultGroup(agentUser, primary); err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

// leaveDefaultGroup makes sure the instance user is not in the default
// agent's group: a supplementary membership is removed, a primary one refuses
// the setup, because changing a user's primary group is not setup's call.
func (s *instanceSetup) leaveDefaultGroup(agentUser string, primary int) error {
	if err := s.checkPrimaryGroup(agentUser, primary); err != nil {
		return err
	}
	if _, ok, err := s.Accounts.Group(defaultAgentGroup); err != nil || !ok {
		return err
	}
	member, err := s.Accounts.InGroup(agentUser, defaultAgentGroup)
	if err != nil || !member {
		return err
	}
	if err := s.markRestart(); err != nil {
		return err
	}
	if err := s.Run("gpasswd", "--delete", agentUser, defaultAgentGroup); err != nil {
		return err
	}
	if member, err := s.Accounts.InGroup(agentUser, defaultAgentGroup); err != nil {
		return err
	} else if member {
		return fmt.Errorf("user %s is still in group %s after gpasswd; remove it by hand", agentUser, defaultAgentGroup)
	}
	s.printf("• removed %s from group %s\n", agentUser, defaultAgentGroup)
	return nil
}

// checkPrimaryGroup refuses an instance user whose primary group is the
// default agent's group.
func (s *instanceSetup) checkPrimaryGroup(agentUser string, primary int) error {
	defaultGID, ok, err := s.Accounts.Group(defaultAgentGroup)
	if err != nil || !ok {
		return err
	}
	if primary == defaultGID {
		return fmt.Errorf("user %s has %s as its primary group, which opens the default agent's files; "+
			"change it to %s (usermod --gid %s %s) and run setup again", agentUser, defaultAgentGroup, agentUser, agentUser, agentUser)
	}
	return nil
}

// setupDir is one directory setup --instance owns.
type setupDir struct {
	path     string
	mode     os.FileMode
	uid, gid int
	// agent is the access the instance's agent needs; an existing directory
	// that is narrower than mode must still grant it.
	agent agentAccess
}

// agentAccess is what the instance's agent has to be able to do in a
// directory.
type agentAccess int

const (
	// agentNone: the agent never enters the directory itself.
	agentNone agentAccess = iota
	// agentTraverse: the agent passes through it to reach its state.
	agentTraverse
	// agentOwnerRWX: the agent owns it and reads and writes in it.
	agentOwnerRWX
	// agentGroupRWX: the agent's group reads and writes in it.
	agentGroupRWX
)

// instanceDirs are the directories of the instance, parents first. Every
// directory above state/ stays root-owned and closed to group writes, so
// neither the agent nor another instance can swap the root helper's
// directories (KN-6118) or root-helper.json's ancestors.
func (s *instanceSetup) instanceDirs(paths instance.Paths, layout proxyLayout, uid, gid int) []setupDir {
	root := func(p string, mode os.FileMode, agent agentAccess) setupDir {
		return setupDir{p, mode, s.RootUID, s.RootGID, agent}
	}
	dirs := []setupDir{
		root("/etc/nurproxy-agent", 0o755, agentNone),
		root(filepath.Dir(filepath.Dir(paths.EnvFile)), 0o755, agentNone),
		root(filepath.Dir(paths.EnvFile), 0o755, agentNone),
		root(instance.For("").Root, 0o755, agentTraverse),
		root(filepath.Dir(paths.Root), 0o755, agentTraverse),
		root(paths.Root, 0o755, agentTraverse),
		{paths.DataDir, 0o700, uid, gid, agentOwnerRWX},
		{paths.HelperStagingDir, 0o770, s.RootUID, gid, agentGroupRWX},
		root(paths.HelperStoreDir, 0o700, agentNone),
		root(paths.CertDir, 0o700, agentNone),
	}
	for _, d := range layout.includeDirs {
		dirs = append(dirs, root(d, 0o755, agentNone))
	}
	return dirs
}

// ensureDirs creates each missing directory with its owner and mode. An
// existing one must be a real directory with that owner and no wider mode,
// and still let the agent in where it has to go; setup does not take over a
// directory someone else prepared differently.
func (s *instanceSetup) ensureDirs(paths instance.Paths, layout proxyLayout, uid, gid int) error {
	for _, d := range s.instanceDirs(paths, layout, uid, gid) {
		p := s.path(d.path)
		info, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			if err := os.Mkdir(p, d.mode); err != nil {
				return err
			}
			if err := s.Owners.Chown(p, d.uid, d.gid); err != nil {
				return err
			}
			if err := os.Chmod(p, d.mode); err != nil {
				return err
			}
			s.printf("• created %s\n", d.path)
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s exists but is not a directory", d.path)
		}
		ouid, ogid, err := s.Owners.Owner(p)
		if err != nil {
			return err
		}
		mode := info.Mode().Perm()
		if ouid != d.uid || mode&^d.mode != 0 || (d.mode&0o020 != 0 && ogid != d.gid) {
			return fmt.Errorf("%s exists with owner %d:%d mode %o; setup expects %d:%d mode %o or narrower",
				d.path, ouid, ogid, mode, d.uid, d.gid, d.mode)
		}
		if !agentCanUse(d.agent, mode, ogid, gid) {
			return fmt.Errorf("%s exists with owner %d:%d mode %o, which locks out the instance's agent (user %d, group %d); "+
				"setup expects %d:%d mode %o", d.path, ouid, ogid, mode, uid, gid, d.uid, d.gid, d.mode)
		}
	}
	return nil
}

// agentCanUse reports whether a directory with mode and group ogid (its
// owner already checked) grants the agent, whose group is gid, the access it
// needs.
func agentCanUse(access agentAccess, mode os.FileMode, ogid, gid int) bool {
	switch access {
	case agentTraverse:
		return mode&0o001 != 0 || (ogid == gid && mode&0o010 != 0)
	case agentOwnerRWX:
		return mode&0o700 == 0o700
	case agentGroupRWX:
		return ogid == gid && mode&0o070 == 0o070
	}
	return true
}

// ensureInclude adds the include directive for the instance's directory to
// the proxy's main configuration when none is there yet: after a backup, as a
// marked line, followed by the proxy's config test. A failed test restores
// the original file. It reports whether the main configuration now has
// a new include.
func (s *instanceSetup) ensureInclude(layout proxyLayout) (bool, error) {
	main := s.path(layout.mainConfig)
	info, err := os.Lstat(main)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", layout.mainConfig)
	}
	original, err := os.ReadFile(main)
	if err != nil {
		return false, err
	}
	if includesDir(original, layout.includeDir()) {
		return false, nil
	}
	updated, err := addIncludeLine(original, layout, s.Name)
	if err != nil {
		return false, err
	}
	uid, gid, err := s.Owners.Owner(main)
	if err != nil {
		return false, err
	}
	backup := s.path(layout.backup(s.Name))
	if err := s.writeFileAtomic(backup, original, info.Mode().Perm(), uid, gid); err != nil {
		return false, fmt.Errorf("backing up %s: %w", layout.mainConfig, err)
	}
	if err := s.writeFileAtomic(main, updated, info.Mode().Perm(), uid, gid); err != nil {
		return false, fmt.Errorf("updating %s: %w", layout.mainConfig, err)
	}
	s.printf("• %s includes %s (backup %s)\n", layout.mainConfig, layout.includeDir(), layout.backup(s.Name))
	if testErr := s.Run(layout.test[0], layout.test[1:]...); testErr != nil {
		if err := s.writeFileAtomic(main, original, info.Mode().Perm(), uid, gid); err != nil {
			return false, fmt.Errorf("%s rejected the new include (%v) and restoring %s failed: %w; the original is in %s",
				strings.Join(layout.test, " "), testErr, layout.mainConfig, err, backup)
		}
		return false, fmt.Errorf("%s rejected the new include, %s is restored: %w", strings.Join(layout.test, " "), layout.mainConfig, testErr)
	}
	return true, nil
}

// includeDirectiveRe matches an nginx include or an Apache Include /
// IncludeOptional directive and captures its argument.
var includeDirectiveRe = regexp.MustCompile(`(?i)^\s*(?:include|includeoptional)\s+"?([^";\s]+)"?\s*;?\s*$`)

// includesDir reports whether config has an active include directive whose
// argument is dir itself or a pattern directly in it.
func includesDir(config []byte, dir string) bool {
	for _, line := range strings.Split(string(config), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		m := includeDirectiveRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		arg := filepath.Clean(m[1])
		if arg == filepath.Clean(dir) || filepath.Dir(arg) == filepath.Clean(dir) {
			return true
		}
	}
	return false
}

// nginxHTTPBlockRe matches the line that opens nginx's http block.
var nginxHTTPBlockRe = regexp.MustCompile(`^\s*http\s*\{\s*(#.*)?$`)

// addIncludeLine returns config with the marker and include directive added:
// for nginx as the last lines of the http block, after the operator's own
// includes and server blocks, so the first server on a listen address (nginx's
// implicit default server) stays the operator's; for Apache at the end.
func addIncludeLine(config []byte, layout proxyLayout, name string) ([]byte, error) {
	marker := instanceIncludeMarker + name
	if layout.kind != "nginx" {
		out := bytes.TrimRight(config, "\n")
		out = append(out, []byte("\n\n"+marker+"\n"+layout.directive+"\n")...)
		return out, nil
	}
	byHand := fmt.Errorf("cannot find a single 'http {' block closed by a line of its own in %s; add '%s' at the end of the http block by hand and run setup again",
		layout.mainConfig, layout.directive)
	lines := strings.Split(string(config), "\n")
	open := -1
	for i, line := range lines {
		if nginxHTTPBlockRe.MatchString(line) {
			if open >= 0 {
				return nil, byHand
			}
			open = i
		}
	}
	if open < 0 {
		return nil, byHand
	}
	closing := nginxBlockEnd(lines, open)
	if closing < 0 || strings.TrimSpace(stripNginxComment(lines[closing])) != "}" {
		return nil, byHand
	}
	httpIndent := lines[open][:len(lines[open])-len(strings.TrimLeft(lines[open], " \t"))]
	indent := httpIndent + "    "
	added := []string{indent + marker, indent + layout.directive}
	lines = slices.Insert(lines, closing, added...)
	return []byte(strings.Join(lines, "\n")), nil
}

// nginxBlockEnd returns the index of the line whose brace closes the block
// opened on lines[open], or -1. Braces in comments and quoted strings do not
// count.
func nginxBlockEnd(lines []string, open int) int {
	depth := 0
	for i := open; i < len(lines); i++ {
		var quote rune
	chars:
		for _, c := range lines[i] {
			switch {
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '#':
				break chars
			case c == '"' || c == '\'':
				quote = c
			case c == '{':
				depth++
			case c == '}':
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}

// stripNginxComment drops a trailing # comment from an nginx line.
func stripNginxComment(line string) string {
	if i := strings.Index(line, "#"); i >= 0 {
		return line[:i]
	}
	return line
}

// ensureEnvFile writes the instance's agent.env (root:nurproxy-NAME 0640)
// unless it already has exactly this content, owner and mode, and reports
// whether it wrote it.
func (s *instanceSetup) ensureEnvFile(envFile, content string, gid int) (bool, error) {
	p := s.path(envFile)
	info, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return false, err
	case !info.Mode().IsRegular():
		return false, fmt.Errorf("%s is not a regular file", envFile)
	default:
		warnDroppedProxy(s.Out, p, s.ProxyEnv)
		old, err := os.ReadFile(p)
		if err != nil {
			return false, err
		}
		uid, ogid, err := s.Owners.Owner(p)
		if err != nil {
			return false, err
		}
		if string(old) == content && uid == s.RootUID && ogid == gid && info.Mode().Perm() == 0o640 {
			return false, nil
		}
	}
	if err := s.writeFileAtomic(p, []byte(content), 0o640, s.RootUID, gid); err != nil {
		return false, fmt.Errorf("writing %s: %w", envFile, err)
	}
	s.printf("• env file %s\n", envFile)
	return true, nil
}

// writeFileAtomic replaces path with data through a temp file in the same
// directory, with the given mode and owner.
func (s *instanceSetup) writeFileAtomic(path string, data []byte, mode os.FileMode, uid, gid int) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := s.Owners.Chown(tmp.Name(), uid, gid); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	committed = true
	return nil
}

// instanceEnv is the content of a named instance's agent.env.
func instanceEnv(orchestrator, fqdn, name string, port int, layout proxyLayout, proxyEnv map[string]string) map[string]string {
	env := setupEnv(orchestrator, fqdn, proxyEnv)
	env["NP_INSTANCE"] = name
	env["NP_API_PORT"] = strconv.Itoa(port)
	env["NP_PROXY_MODE"] = "existing"
	env["NP_PROXY_TYPE"] = layout.kind
	env["NP_PROXY_CONFIG_DIR"] = layout.includeDir()
	return env
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// hostAccounts reads the host's user and group database.
type hostAccounts struct{}

func (hostAccounts) Group(name string) (int, bool, error) {
	g, err := user.LookupGroup(name)
	var unknown user.UnknownGroupError
	if errors.As(err, &unknown) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	gid, err := strconv.Atoi(g.Gid)
	return gid, err == nil, err
}

func (hostAccounts) User(name string) (int, int, bool, error) {
	u, err := user.Lookup(name)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, false, err
	}
	gid, err := strconv.Atoi(u.Gid)
	return uid, gid, err == nil, err
}

func (hostAccounts) InGroup(name, group string) (bool, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return false, err
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return false, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return false, err
	}
	return slices.Contains(ids, g.Gid), nil
}

// hostOwners reads and changes ownership on the real file system.
type hostOwners struct{}

func (hostOwners) Owner(path string) (int, int, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("cannot read the owner of %s", path)
	}
	return int(st.Uid), int(st.Gid), nil
}

func (hostOwners) Chown(path string, uid, gid int) error { return os.Lchown(path, uid, gid) }

// hostCommand runs name with args, its output going to out. Unlike the
// installer's runTool, a missing tool is an error: setup cannot finish
// without it.
func hostCommand(out io.Writer) func(string, ...string) error {
	return func(name string, args ...string) error {
		cmd := exec.Command(name, args...)
		cmd.Stdout, cmd.Stderr = out, out
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
		}
		return nil
	}
}

// tcpPortFree reports whether nothing listens on the TCP port on any local
// address.
func tcpPortFree(port int) bool {
	l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

// unitActive reports whether systemd runs unit.
func unitActive(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

// nologinShell is the login shell of system users setup creates.
func nologinShell() string {
	if p, err := exec.LookPath("nologin"); err == nil {
		return p
	}
	return "/usr/sbin/nologin"
}
