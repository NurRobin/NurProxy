//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package proxy_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/proxy"
)

// lockDeps are the deps of one agent on a host whose agents share lockDir.
// HelperManagedApply skips the permission probe, which is not under test here.
func lockDeps(lockDir string) (proxy.ReconfigureDeps, *fakeHealth) {
	hs := &fakeHealth{}
	return proxy.ReconfigureDeps{
		Health:             hs,
		HelperManagedApply: true,
		LockDir:            lockDir,
		CaddyFactory:       func() proxy.Proxy { return seedBackend{} },
	}, hs
}

func switchExisting(h *proxy.Holder, dir string, deps proxy.ReconfigureDeps) proxy.ReconfigureResult {
	return h.Reconfigure(context.Background(), proxy.ReconfigureRequest{Mode: "existing", Type: "nginx", ConfigDir: dir}, deps)
}

// mustSwitch also keeps h alive until the test ends: a holder the test no
// longer uses may be collected, which closes its lock file and frees the lock.
func mustSwitch(t *testing.T, h *proxy.Holder, dir string, deps proxy.ReconfigureDeps) {
	t.Helper()
	t.Cleanup(func() { runtime.KeepAlive(h) })
	if res := switchExisting(h, dir, deps); !res.OK || h.Mode() != "existing" {
		t.Fatalf("switch to %s: %+v (mode %s)", dir, res, h.Mode())
	}
}

func mustRefuse(t *testing.T, h *proxy.Holder, dir string, deps proxy.ReconfigureDeps, hs *fakeHealth) {
	t.Helper()
	res := switchExisting(h, dir, deps)
	if res.OK || !strings.Contains(res.Message, "is managed by another agent") {
		t.Fatalf("switch to %s should be refused: %+v", dir, res)
	}
	if msg, _, _ := hs.snapshot(); !strings.Contains(msg, "reconfigure rejected") {
		t.Fatalf("health = %q", msg)
	}
	if h.Mode() != "built-in" || h.Current().Info().Kind != "caddy" {
		t.Fatalf("refused switch changed the backend: mode %s kind %s", h.Mode(), h.Current().Info().Kind)
	}
}

func TestDirLockRefusesSecondAgentOnSameConfigDir(t *testing.T) {
	lockDir, dir := t.TempDir(), nginxLayoutTempDir(t)
	depsA, _ := lockDeps(lockDir)
	depsB, hsB := lockDeps(lockDir)
	a, b := proxy.NewHolder(seedBackend{}, "built-in"), proxy.NewHolder(seedBackend{}, "built-in")

	mustSwitch(t, a, dir, depsA)
	mustRefuse(t, b, dir, depsB, hsB)
	// The holder of the lock may reconfigure its own dir again.
	mustSwitch(t, a, dir, depsA)
	mustRefuse(t, b, dir, depsB, hsB)
}

func TestDirLockRefusesSymlinkToSameConfigDir(t *testing.T) {
	lockDir, dir := t.TempDir(), nginxLayoutTempDir(t)
	link := filepath.Join(t.TempDir(), "nginx")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	depsA, _ := lockDeps(lockDir)
	depsB, hsB := lockDeps(lockDir)
	a, b := proxy.NewHolder(seedBackend{}, "built-in"), proxy.NewHolder(seedBackend{}, "built-in")

	mustSwitch(t, a, dir, depsA)
	mustRefuse(t, b, link, depsB, hsB)
	mustRefuse(t, b, filepath.Join(link, "sites-available"), depsB, hsB)
}

func TestDirLockReleasedOnSwitchBackAndToOtherDir(t *testing.T) {
	lockDir, dir, other := t.TempDir(), nginxLayoutTempDir(t), nginxLayoutTempDir(t)
	depsA, _ := lockDeps(lockDir)
	depsB, hsB := lockDeps(lockDir)
	a, b := proxy.NewHolder(seedBackend{}, "built-in"), proxy.NewHolder(seedBackend{}, "built-in")

	mustSwitch(t, a, dir, depsA)
	mustRefuse(t, b, dir, depsB, hsB)
	if res := a.Reconfigure(context.Background(), proxy.ReconfigureRequest{Mode: "built-in"}, depsA); !res.OK {
		t.Fatalf("switch back to built-in: %+v", res)
	}
	mustSwitch(t, b, dir, depsB)

	// A moving to another dir frees the one it left.
	_, hsA := lockDeps(lockDir)
	depsA.Health = hsA
	mustSwitch(t, a, other, depsA)
	if res := b.Reconfigure(context.Background(), proxy.ReconfigureRequest{Mode: "built-in"}, depsB); !res.OK {
		t.Fatalf("b back to built-in: %+v", res)
	}
	mustSwitch(t, a, dir, depsA)
	mustRefuse(t, b, dir, depsB, hsB)
	mustSwitch(t, b, other, depsB)
}

// A refused switch must keep the lock the agent already holds.
func TestDirLockKeptWhenSwitchIsRefused(t *testing.T) {
	lockDir, dirA, dirB := t.TempDir(), nginxLayoutTempDir(t), nginxLayoutTempDir(t)
	depsA, hsA := lockDeps(lockDir)
	depsB, _ := lockDeps(lockDir)
	depsC, hsC := lockDeps(lockDir)
	a, b, c := proxy.NewHolder(seedBackend{}, "built-in"), proxy.NewHolder(seedBackend{}, "built-in"), proxy.NewHolder(seedBackend{}, "built-in")

	mustSwitch(t, a, dirA, depsA)
	mustSwitch(t, b, dirB, depsB)
	if res := switchExisting(a, dirB, depsA); res.OK {
		t.Fatalf("a took b's dir: %+v", res)
	}
	if msg, _, _ := hsA.snapshot(); !strings.Contains(msg, "is managed by another agent") {
		t.Fatalf("health = %q", msg)
	}
	mustRefuse(t, c, dirA, depsC, hsC)
}

// The default instance must not get onto a named instance's dir, even when
// it names the dir differently ("/etc/nginx" vs ".../sites-available").
func TestDirLockKeepsDefaultInstanceOffNamedInstanceDir(t *testing.T) {
	lockDir, root := t.TempDir(), nginxLayoutTempDir(t)
	available := filepath.Join(root, "sites-available")
	named, _ := lockDeps(lockDir)
	named.NamedInstance, named.PinnedConfigDir = true, available
	def, hsDef := lockDeps(lockDir)
	n := proxy.NewHolder(seedBackend{}, "built-in").WithInstance("dwl")
	d := proxy.NewHolder(seedBackend{}, "built-in")

	mustSwitch(t, n, available, named)
	mustRefuse(t, d, root, def, hsDef)
	mustRefuse(t, d, filepath.Join(root, "sites-enabled"), def, hsDef)
}

func TestDirLockMissingLockDirOnlyWarns(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	dir := nginxLayoutTempDir(t)
	depsA, _ := lockDeps(missing)
	depsB, _ := lockDeps(missing)
	a, b := proxy.NewHolder(seedBackend{}, "built-in"), proxy.NewHolder(seedBackend{}, "built-in")

	res := switchExisting(a, dir, depsA)
	if !res.OK || !strings.Contains(res.Message, "warning") || !strings.Contains(res.Message, "absent") {
		t.Fatalf("missing lock dir should warn, not refuse: %+v", res)
	}
	mustSwitch(t, b, dir, depsB)
}

func lockFileFor(t *testing.T, lockDir, dir string) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(resolved))
	return filepath.Join(lockDir, hex.EncodeToString(sum[:])+".lock")
}

func TestDirLockFileIsGroupReadableAndNotTheConfigDir(t *testing.T) {
	lockDir, root := t.TempDir(), nginxLayoutTempDir(t)
	deps, _ := lockDeps(lockDir)
	mustSwitch(t, proxy.NewHolder(seedBackend{}, "built-in"), root, deps)

	fi, err := os.Lstat(lockFileFor(t, lockDir, filepath.Join(root, "sites-available")))
	if err != nil {
		t.Fatalf("lock file for the managed dir: %v", err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Fatalf("lock file mode = %v, want regular 0640", fi.Mode())
	}
}

// A symlink planted as the lock file is not followed.
func TestDirLockRefusesSymlinkedLockFile(t *testing.T) {
	lockDir, root := t.TempDir(), nginxLayoutTempDir(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, lockFileFor(t, lockDir, filepath.Join(root, "sites-available"))); err != nil {
		t.Fatal(err)
	}
	deps, _ := lockDeps(lockDir)
	h := proxy.NewHolder(seedBackend{}, "built-in")
	res := switchExisting(h, root, deps)
	if res.OK || !strings.Contains(res.Message, "cannot take the config dir lock") || h.Mode() != "built-in" {
		t.Fatalf("symlinked lock file must refuse the switch: %+v", res)
	}
}

// A lock dir the agent may not write (it lacks the group nurproxy-locks, or
// its unit sandbox keeps the dir read-only) is treated like a missing one:
// the switch goes ahead with a warning that names the group, never a refusal.
func TestDirLockUnwritableLockDirOnlyWarns(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the lock dir's mode")
	}
	lockDir, dir := t.TempDir(), nginxLayoutTempDir(t)
	if err := os.Chmod(lockDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lockDir, 0o700) })
	deps, hs := lockDeps(lockDir)
	h := proxy.NewHolder(seedBackend{}, "built-in")

	res := switchExisting(h, dir, deps)
	if !res.OK || h.Mode() != "existing" {
		t.Fatalf("unwritable lock dir should warn, not refuse: %+v (mode %s)", res, h.Mode())
	}
	if !strings.Contains(res.Message, "warning") || !strings.Contains(res.Message, "nurproxy-locks") {
		t.Fatalf("message should warn and name the group nurproxy-locks: %q", res.Message)
	}
	if msg, _, _ := hs.snapshot(); strings.Contains(msg, "rejected") {
		t.Fatalf("health = %q", msg)
	}
}

// An existing lock file this agent may not open is taken: for a freely chosen
// dir the switch is refused and the message names the file's owner.
func TestDirLockUnreadableLockFileRefusesFreeDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the lock file's mode")
	}
	lockDir, root := t.TempDir(), nginxLayoutTempDir(t)
	if err := os.WriteFile(lockFileFor(t, lockDir, filepath.Join(root, "sites-available")), nil, 0o000); err != nil {
		t.Fatal(err)
	}
	deps, hs := lockDeps(lockDir)
	h := proxy.NewHolder(seedBackend{}, "built-in")
	mustRefuse(t, h, root, deps, hs)
	if res := switchExisting(h, root, deps); !strings.Contains(res.Message, "owned by") || !strings.Contains(res.Message, "cannot be opened") {
		t.Fatalf("refusal should name the lock file's owner: %q", res.Message)
	}
}

// A refusal for a freely chosen dir names who owns the lock file.
func TestDirLockRefusalNamesLockFileOwner(t *testing.T) {
	lockDir, dir := t.TempDir(), nginxLayoutTempDir(t)
	proxy.HoldDirLockForTest(t, lockDir, filepath.Join(dir, "sites-available"))
	deps, hs := lockDeps(lockDir)
	h := proxy.NewHolder(seedBackend{}, "built-in")
	mustRefuse(t, h, dir, deps, hs)
	res := switchExisting(h, dir, deps)
	if !strings.Contains(res.Message, "owned by uid "+strconv.Itoa(os.Geteuid())) && !strings.Contains(res.Message, "(uid "+strconv.Itoa(os.Geteuid())+")") {
		t.Fatalf("refusal should name the lock file's owner: %q", res.Message)
	}
}

// The creator of a lock file makes it 0640 only after creating it 0600 under
// UMask=0077. A second agent that hits the file in that window retries and
// then finds it held, instead of treating the unopenable file as no lock.
func TestDirLockRetriesLockFileBeingCreated(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the lock file's mode")
	}
	lockDir, dir := t.TempDir(), nginxLayoutTempDir(t)
	available := filepath.Join(dir, "sites-available")
	proxy.HoldDirLockForTest(t, lockDir, available)
	file := lockFileFor(t, lockDir, available)
	if err := os.Chmod(file, 0o000); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(5 * time.Millisecond)
		_ = os.Chmod(file, 0o640)
	}()
	deps, _ := lockDeps(lockDir)
	h := proxy.NewHolder(seedBackend{}, "built-in")
	res := switchExisting(h, dir, deps)
	<-done
	if res.OK || !strings.Contains(res.Message, "is held") || h.Mode() != "built-in" {
		t.Fatalf("second agent should wait out the chmod and see the held lock: %+v", res)
	}
}

// instanceLayout puts the per-instance and default proxy layouts under a temp
// /etc and returns that root.
func instanceLayout(t *testing.T) string {
	t.Helper()
	etc, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"nginx/nurproxy-dwl/conf.d", "nginx/sites-available", "nginx/sites-enabled"} {
		if err := os.MkdirAll(filepath.Join(etc, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	proxy.SetEtcRootForTest(t, etc)
	return etc
}

func namedDeps(lockDir, pinned string) (proxy.ReconfigureDeps, *fakeHealth) {
	deps, hs := lockDeps(lockDir)
	deps.NamedInstance, deps.PinnedConfigDir = true, pinned
	return deps, hs
}

func mustNotBeEntitled(t *testing.T, h *proxy.Holder, dir string, deps proxy.ReconfigureDeps, hs *fakeHealth, owner string) {
	t.Helper()
	res := switchExisting(h, dir, deps)
	if res.OK || !strings.Contains(res.Message, "may never manage it") || !strings.Contains(res.Message, owner) {
		t.Fatalf("switch to %s should be refused as another instance's dir (%s): %+v", dir, owner, res)
	}
	if msg, _, _ := hs.snapshot(); !strings.Contains(msg, "reconfigure rejected") {
		t.Fatalf("health = %q", msg)
	}
	if h.Mode() != "built-in" {
		t.Fatalf("refused switch changed the mode to %s", h.Mode())
	}
}

// The default agent never gets a named instance's dir, even when nobody holds
// its lock (the default agent starts first after a package upgrade), and
// without leaving a lock file behind that would block the instance.
func TestDirLockDefaultAgentRefusedForInstanceDirWithoutLock(t *testing.T) {
	etc := instanceLayout(t)
	lockDir := t.TempDir()
	dwlDir := filepath.Join(etc, "nginx/nurproxy-dwl/conf.d")
	def, hsDef := lockDeps(lockDir)
	d := proxy.NewHolder(seedBackend{}, "built-in")

	mustNotBeEntitled(t, d, dwlDir, def, hsDef, "user nurproxy-dwl")
	mustNotBeEntitled(t, d, filepath.Join(etc, "nginx/nurproxy-dwl"), def, hsDef, "user nurproxy-dwl")
	if _, err := os.Lstat(lockFileFor(t, lockDir, dwlDir)); !os.IsNotExist(err) {
		t.Fatalf("a refused agent must not create the instance's lock file: %v", err)
	}
	// Also with the lock disabled.
	def.LockDir = ""
	mustNotBeEntitled(t, d, dwlDir, def, hsDef, "user nurproxy-dwl")

	named, _ := namedDeps(lockDir, dwlDir)
	mustSwitch(t, proxy.NewHolder(seedBackend{}, "built-in").WithInstance("dwl"), dwlDir, named)
}

// A named instance never gets the default layout or another instance's dir.
func TestDirLockNamedInstanceRefusedForOtherOwnersDir(t *testing.T) {
	etc := instanceLayout(t)
	lockDir := t.TempDir()
	other := filepath.Join(etc, "nginx/nurproxy-dwl/conf.d")
	defaultDir := filepath.Join(etc, "nginx/sites-available")

	deps, hs := namedDeps(lockDir, defaultDir)
	mustNotBeEntitled(t, proxy.NewHolder(seedBackend{}, "built-in").WithInstance("edge"), defaultDir, deps, hs, "default agent instance (user nurproxy)")
	deps, hs = namedDeps(lockDir, other)
	mustNotBeEntitled(t, proxy.NewHolder(seedBackend{}, "built-in").WithInstance("edge"), other, deps, hs, "user nurproxy-dwl")
}

// A lock on an instance's own dir that someone else holds (any member of
// nurproxy-locks can create and flock it) does not keep that instance off its
// dir: it starts and reports the lock loudly.
func TestDirLockForeignHeldLockDoesNotBlockEntitledInstance(t *testing.T) {
	etc := instanceLayout(t)
	lockDir := t.TempDir()
	dwlDir := filepath.Join(etc, "nginx/nurproxy-dwl/conf.d")
	proxy.HoldDirLockForTest(t, lockDir, dwlDir)

	named, hs := namedDeps(lockDir, dwlDir)
	n := proxy.NewHolder(seedBackend{}, "built-in").WithInstance("dwl")
	res := switchExisting(n, dwlDir, named)
	if !res.OK || n.Mode() != "existing" {
		t.Fatalf("entitled instance must start despite a foreign lock: %+v", res)
	}
	if !strings.Contains(res.Message, "warning") || !strings.Contains(res.Message, "taken by someone else") {
		t.Fatalf("result should warn about the foreign lock: %q", res.Message)
	}
	if msg, _, _ := hs.snapshot(); !strings.Contains(msg, "taken by someone else") {
		t.Fatalf("health should show the foreign lock: %q", msg)
	}
}

// The same holds for the default agent and its default layout, and for a
// lock file it may not even open.
func TestDirLockUnreadableLockFileDoesNotBlockEntitledDefaultAgent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the lock file's mode")
	}
	etc := instanceLayout(t)
	lockDir := t.TempDir()
	defaultDir := filepath.Join(etc, "nginx/sites-available")
	if err := os.WriteFile(lockFileFor(t, lockDir, defaultDir), nil, 0o000); err != nil {
		t.Fatal(err)
	}
	def, _ := lockDeps(lockDir)
	d := proxy.NewHolder(seedBackend{}, "built-in")
	res := switchExisting(d, filepath.Join(etc, "nginx"), def)
	if !res.OK || d.Mode() != "existing" || !strings.Contains(res.Message, "taken by someone else") {
		t.Fatalf("default agent must start on its own layout despite an unreadable lock: %+v", res)
	}
}

// A free lock file on an instance's own dir that another user created (any
// member of nurproxy-locks can create it first) is reported as a foreign
// lock, and keeps being reported on every later reconfigure of that dir. A
// file the instance's own user created is not, and on a freely chosen dir
// only flock decides.
func TestDirLockForeignCreatedLockFileWarnsEntitledInstance(t *testing.T) {
	etc := instanceLayout(t)
	lockDir := t.TempDir()
	dwlDir := filepath.Join(etc, "nginx/nurproxy-dwl/conf.d")
	me := os.Geteuid()
	if err := os.WriteFile(lockFileFor(t, lockDir, dwlDir), nil, 0o640); err != nil {
		t.Fatal(err)
	}

	// The file's owner (me) is neither this agent nor nurproxy-dwl.
	proxy.SetLockUsersForTest(t, me+1, map[string]int{"nurproxy-dwl": me + 1})
	named, hs := namedDeps(lockDir, dwlDir)
	n := proxy.NewHolder(seedBackend{}, "built-in").WithInstance("dwl")
	for i := 0; i < 2; i++ {
		res := switchExisting(n, dwlDir, named)
		if !res.OK || n.Mode() != "existing" {
			t.Fatalf("reconfigure %d: entitled instance must start: %+v", i, res)
		}
		if !strings.Contains(res.Message, "created by") || !strings.Contains(res.Message, "taken by someone else") {
			t.Fatalf("reconfigure %d: result should report the foreign lock file: %q", i, res.Message)
		}
		if msg, _, _ := hs.snapshot(); !strings.Contains(msg, "taken by someone else") {
			t.Fatalf("reconfigure %d: health should show the foreign lock file: %q", i, msg)
		}
	}

	// nurproxy-dwl itself created the file (the agent may run as another
	// uid, e.g. root on an install.sh host): nothing to report.
	proxy.SetLockUsersForTest(t, me+1, map[string]int{"nurproxy-dwl": me})
	named, hs = namedDeps(lockDir, dwlDir)
	n2 := proxy.NewHolder(seedBackend{}, "built-in").WithInstance("dwl")
	n.Reconfigure(context.Background(), proxy.ReconfigureRequest{Mode: "built-in"}, named)
	res := switchExisting(n2, dwlDir, named)
	if !res.OK || strings.Contains(res.Message, "warning") {
		t.Fatalf("lock file of the instance's own user must not warn: %+v", res)
	}
	if msg, _, _ := hs.snapshot(); msg != "" {
		t.Fatalf("health = %q, want none", msg)
	}

	// A freely chosen dir has no rightful owner: a free lock file is just used.
	free := nginxLayoutTempDir(t)
	if err := os.WriteFile(lockFileFor(t, lockDir, filepath.Join(free, "sites-available")), nil, 0o640); err != nil {
		t.Fatal(err)
	}
	deps, _ := lockDeps(lockDir)
	if res := switchExisting(proxy.NewHolder(seedBackend{}, "built-in"), free, deps); !res.OK || strings.Contains(res.Message, "warning") {
		t.Fatalf("free lock file on a freely chosen dir: %+v", res)
	}
}

// The lock file is checked with fstat to be a regular file: a FIFO or a
// directory planted under its name refuses a freely chosen dir and only
// warns the rightful owner of an instance dir.
func TestDirLockNonRegularLockFile(t *testing.T) {
	plant := map[string]func(path string) error{
		"fifo": func(path string) error { return syscall.Mkfifo(path, 0o640) },
		"dir":  func(path string) error { return os.Mkdir(path, 0o750) },
	}
	for kind, mk := range plant {
		t.Run(kind, func(t *testing.T) {
			lockDir, root := t.TempDir(), nginxLayoutTempDir(t)
			if err := mk(lockFileFor(t, lockDir, filepath.Join(root, "sites-available"))); err != nil {
				t.Fatal(err)
			}
			deps, _ := lockDeps(lockDir)
			h := proxy.NewHolder(seedBackend{}, "built-in")
			res := switchExisting(h, root, deps)
			if res.OK || !strings.Contains(res.Message, "not a regular file") || h.Mode() != "built-in" {
				t.Fatalf("%s as lock file must refuse a free dir: %+v", kind, res)
			}

			etc := instanceLayout(t)
			dwlDir := filepath.Join(etc, "nginx/nurproxy-dwl/conf.d")
			if err := mk(lockFileFor(t, lockDir, dwlDir)); err != nil {
				t.Fatal(err)
			}
			named, _ := namedDeps(lockDir, dwlDir)
			n := proxy.NewHolder(seedBackend{}, "built-in").WithInstance("dwl")
			res = switchExisting(n, dwlDir, named)
			if !res.OK || !strings.Contains(res.Message, "not a regular file") || !strings.Contains(res.Message, "taken by someone else") {
				t.Fatalf("%s as lock file must only warn the rightful instance: %+v", kind, res)
			}
		})
	}
}

// A lock dir this agent may not even stat (no search right on its parent)
// is no lock dir: the switch goes ahead with a warning.
func TestDirLockStatDeniedLockDirOnlyWarns(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the parent's mode")
	}
	parent := t.TempDir()
	lockDir := filepath.Join(parent, "locks")
	if err := os.Mkdir(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	deps, hs := lockDeps(lockDir)
	h := proxy.NewHolder(seedBackend{}, "built-in")
	res := switchExisting(h, nginxLayoutTempDir(t), deps)
	if !res.OK || h.Mode() != "existing" || !strings.Contains(res.Message, "warning") || !strings.Contains(res.Message, "nurproxy-locks") {
		t.Fatalf("lock dir that cannot be stat'ed should warn, not refuse: %+v (mode %s)", res, h.Mode())
	}
	if msg, _, _ := hs.snapshot(); strings.Contains(msg, "rejected") {
		t.Fatalf("health = %q", msg)
	}
}
