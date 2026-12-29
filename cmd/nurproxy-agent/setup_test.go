package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/shared/install"
)

func TestProbeOrchestrator(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer up.Close()
	down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	downURL := down.URL
	down.Close()

	tests := []struct {
		name     string
		url      string
		wantOK   bool
		wantText string
	}{
		{name: "any HTTP answer counts as reachable", url: up.URL, wantOK: true, wantText: "✓ reached"},
		{name: "refused connection warns and continues", url: downURL, wantOK: false, wantText: "reachable FROM THIS machine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			ok := probeOrchestrator(&out, &http.Client{Timeout: 2 * time.Second}, tt.url)
			if ok != tt.wantOK {
				t.Fatalf("probeOrchestrator() = %v, want %v", ok, tt.wantOK)
			}
			if !strings.Contains(out.String(), tt.wantText) {
				t.Fatalf("output %q does not contain %q", out.String(), tt.wantText)
			}
		})
	}
}

func TestPrintApproveHintNamesTheDashboard(t *testing.T) {
	var out strings.Builder
	printApproveHint(&out)
	if !strings.Contains(out.String(), "approve") || !strings.Contains(out.String(), "dashboard") {
		t.Fatalf("hint %q does not point to approving in the dashboard", out.String())
	}
}

func TestAgentServiceWithoutProxyKeepsUnit(t *testing.T) {
	cfg := agentconfig.Config{OrchestratorURL: "https://np.example.com", FQDN: "edge1.example.com"}
	svc, err := agentService("/usr/local/bin/nurproxy-agent", "/var/lib/nurproxy-agent", cfg, "nurproxy", nil)
	if err != nil {
		t.Fatal(err)
	}
	if svc.EnvFile != "" || svc.Env != nil {
		t.Fatalf("agent unit without --proxy got EnvFile=%q Env=%v", svc.EnvFile, svc.Env)
	}
	if unit := install.RenderUnit(svc); strings.Contains(unit, "EnvironmentFile=") || strings.Contains(unit, "PROXY") {
		t.Errorf("unit without --proxy mentions an environment:\n%s", unit)
	}
}

func TestAgentServiceWithProxyGetsEnvFile(t *testing.T) {
	proxyEnv, err := install.ProxyEnv("http://proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	cfg := agentconfig.Config{OrchestratorURL: "https://np.example.com", FQDN: "edge1.example.com"}
	svc, err := agentService("/usr/local/bin/nurproxy-agent", "/var/lib/nurproxy-agent", cfg, "nurproxy", proxyEnv)
	if err != nil {
		t.Fatal(err)
	}
	if svc.EnvFile != agentEnvFile {
		t.Errorf("EnvFile = %q, want %q", svc.EnvFile, agentEnvFile)
	}
	if !strings.Contains(install.RenderUnit(svc), "EnvironmentFile="+agentEnvFile+"\n") {
		t.Errorf("unit does not read %s:\n%s", agentEnvFile, install.RenderUnit(svc))
	}
	want := "HTTPS_PROXY=http://proxy.example.com:3128\nHTTP_PROXY=http://proxy.example.com:3128\nNO_PROXY=localhost,127.0.0.1,::1\n"
	if got := install.RenderEnv(svc.Env); got != want {
		t.Errorf("env file = %q, want %q", got, want)
	}
}

func TestSetupEnvAddsProxy(t *testing.T) {
	if got := setupEnv("https://np.example.com", "edge1.example.com", nil); len(got) != 2 {
		t.Errorf("setupEnv without proxy = %v, want only NP_ORCHESTRATOR and NP_FQDN", got)
	}
	proxyEnv, err := install.ProxyEnv("http://proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	got := install.RenderEnv(setupEnv("https://np.example.com", "edge1.example.com", proxyEnv))
	want := "HTTPS_PROXY=http://proxy.example.com:3128\nHTTP_PROXY=http://proxy.example.com:3128\nNO_PROXY=localhost,127.0.0.1,::1\nNP_FQDN=edge1.example.com\nNP_ORCHESTRATOR=https://np.example.com\n"
	if got != want {
		t.Errorf("agent.env = %q, want %q", got, want)
	}
}

func TestProbeClientUsesGivenProxy(t *testing.T) {
	var proxied string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = r.URL.String()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()
	proxyEnv, err := install.ProxyEnv(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if !probeOrchestrator(&out, probeClient(proxyEnv), "http://orchestrator.example.test/") {
		t.Fatalf("probe through the proxy failed: %s", out.String())
	}
	if proxied != "http://orchestrator.example.test/" {
		t.Errorf("proxy saw %q, want the orchestrator URL", proxied)
	}

	// Loopback stays direct, as NO_PROXY says.
	proxied = ""
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer direct.Close()
	if !probeOrchestrator(&out, probeClient(proxyEnv), direct.URL) {
		t.Fatalf("direct loopback probe failed: %s", out.String())
	}
	if proxied != "" {
		t.Errorf("loopback probe went through the proxy: %q", proxied)
	}
}

func TestUnitReadsEnvFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := agentconfig.Config{OrchestratorURL: "https://np.example.com", FQDN: "edge1.example.com"}
	plain, err := agentService("/usr/local/bin/nurproxy-agent", "/var/lib/nurproxy-agent", cfg, "nurproxy", nil)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, unit string
		want       bool
	}{
		{"install without --proxy", install.RenderUnit(plain), false},
		{"packaged unit", "[Service]\nEnvironmentFile=" + agentEnvFile + "\nExecStart=/usr/bin/nurproxy-agent\n", true},
		{"optional env file", "[Service]\nEnvironmentFile=-" + agentEnvFile + "\n", true},
		{"other env file", "[Service]\nEnvironmentFile=/etc/other.env\n", false},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := write(fmt.Sprintf("unit%d.service", i), tt.unit)
			if got := unitReadsEnvFile(p, agentEnvFile); got != tt.want {
				t.Errorf("unitReadsEnvFile = %v, want %v", got, tt.want)
			}
		})
	}
	if unitReadsEnvFile(filepath.Join(dir, "missing.service"), agentEnvFile) {
		t.Error("a missing unit reads the env file")
	}
}

func TestWarnDroppedProxy(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), "agent.env")
	if err := os.WriteFile(envFile, []byte("HTTPS_PROXY=http://proxy.example.com:3128\nHTTP_PROXY=http://proxy.example.com:3128\nNO_PROXY=localhost\nNP_FQDN=edge1.example.com\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	warnDroppedProxy(&out, envFile, nil)
	if !strings.Contains(out.String(), "HTTPS_PROXY, HTTP_PROXY, NO_PROXY") || !strings.Contains(out.String(), "--proxy") {
		t.Errorf("no warning about the dropped proxy: %q", out.String())
	}
	if strings.Contains(out.String(), "proxy.example.com") {
		t.Errorf("warning repeats the proxy URL (may carry credentials): %q", out.String())
	}

	proxyEnv, err := install.ProxyEnv("http://proxy.example.com:3128")
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	warnDroppedProxy(&out, envFile, proxyEnv)
	warnDroppedProxy(&out, filepath.Join(t.TempDir(), "missing.env"), nil)
	if out.Len() != 0 {
		t.Errorf("unexpected warning: %q", out.String())
	}
}

func TestUninstallServicePurgesEnvFileWithoutPackage(t *testing.T) {
	if got := uninstallService("/var/lib/nurproxy-agent", false).EnvFile; got != agentEnvFile {
		t.Errorf("manual install: EnvFile = %q, want %q so --purge removes it", got, agentEnvFile)
	}
	if got := uninstallService("/var/lib/nurproxy-agent", true).EnvFile; got != "" {
		t.Errorf("packaged install: EnvFile = %q, want it left to the package", got)
	}
}

// TestInstalledUnitPathFollowsSystemdPrecedence guards that setup checks the
// unit systemd actually loads: one in /etc/systemd/system shadows the packaged
// unit, so a proxy check against the packaged one would pass while the running
// unit never reads agent.env.
func TestInstalledUnitPathFollowsSystemdPrecedence(t *testing.T) {
	if unitSearchPaths[0] != "/etc/systemd/system/nurproxy-agent.service" {
		t.Fatalf("unitSearchPaths starts with %s, want the /etc/systemd/system unit", unitSearchPaths[0])
	}
	dir := t.TempDir()
	etc := filepath.Join(dir, "etc.service")
	pkg := filepath.Join(dir, "pkg.service")
	paths := []string{etc, pkg}
	if got := firstExisting(paths); got != "" {
		t.Errorf("firstExisting with no files = %q, want empty", got)
	}
	for _, p := range []string{pkg, etc} {
		if err := os.WriteFile(p, []byte("[Service]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := firstExisting(paths); got != etc {
		t.Errorf("firstExisting = %q, want the shadowing unit %q", got, etc)
	}
	if err := os.Remove(etc); err != nil {
		t.Fatal(err)
	}
	if got := firstExisting(paths); got != pkg {
		t.Errorf("firstExisting = %q, want the packaged unit %q", got, pkg)
	}
}

// fakeAccounts is the user and group database setup --instance sees in tests.
type fakeAccounts struct {
	groups map[string]int
	users  map[string]fakeUser
}

type fakeUser struct {
	uid, gid int
	groups   []string
}

func (a *fakeAccounts) Group(name string) (int, bool, error) {
	gid, ok := a.groups[name]
	return gid, ok, nil
}

func (a *fakeAccounts) User(name string) (int, int, bool, error) {
	u, ok := a.users[name]
	return u.uid, u.gid, ok, nil
}

func (a *fakeAccounts) InGroup(name, group string) (bool, error) {
	return slices.Contains(a.users[name].groups, group), nil
}

// fakeOwners records ownership per inode, so it survives the rename of an
// atomic write; anything setup did not chown counts as root's.
type fakeOwners map[uint64][2]int

func inode(t testing.TB, path string) uint64 {
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Ino
}

func (o fakeOwners) Owner(path string) (int, int, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, 0, err
	}
	ids := o[info.Sys().(*syscall.Stat_t).Ino]
	return ids[0], ids[1], nil
}

func (o fakeOwners) Chown(path string, uid, gid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	o[info.Sys().(*syscall.Stat_t).Ino] = [2]int{uid, gid}
	return nil
}

// instanceHost is a temp-dir host for setup --instance with a fake account
// database and command runner.
type instanceHost struct {
	t        *testing.T
	root     string
	accounts *fakeAccounts
	owners   fakeOwners
	calls    []string
	testErr  error
	// stopped says the instance's unit is not running.
	stopped bool
	// restartErr fails systemctl try-restart.
	restartErr error
	busy       map[int]bool
}

const testNginxConf = "user www-data;\nevents {\n    worker_connections 768;\n}\n\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;\n}\n"

func newInstanceHost(t *testing.T) *instanceHost {
	t.Helper()
	h := &instanceHost{
		t:        t,
		root:     t.TempDir(),
		accounts: &fakeAccounts{groups: map[string]int{}, users: map[string]fakeUser{}},
		owners:   fakeOwners{},
		busy:     map[int]bool{},
	}
	for _, d := range []string{"etc/nginx", "etc/systemd/system", "usr/lib/systemd/system", "var/lib"} {
		if err := os.MkdirAll(filepath.Join(h.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.write("etc/nginx/nginx.conf", testNginxConf)
	h.write("usr/lib/systemd/system/nurproxy-agent@.service", "[Service]\n")
	return h
}

func (h *instanceHost) write(rel, body string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.root, rel), []byte(body), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *instanceHost) read(rel string) string {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.root, rel))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(data)
}

func (h *instanceHost) run(name string, args ...string) error {
	h.calls = append(h.calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	switch name {
	case "groupadd":
		h.accounts.groups[args[len(args)-1]] = 1000 + len(h.accounts.groups)
	case "useradd":
		var u fakeUser
		for i := 0; i < len(args)-1; i++ {
			switch args[i] {
			case "--gid":
				u.gid = h.accounts.groups[args[i+1]]
			case "--groups":
				u.groups = strings.Split(args[i+1], ",")
			}
		}
		u.uid = 2000 + len(h.accounts.users)
		h.accounts.users[args[len(args)-1]] = u
	case "usermod":
		u := h.accounts.users[args[len(args)-1]]
		u.groups = append(u.groups, args[len(args)-2])
		h.accounts.users[args[len(args)-1]] = u
	case "gpasswd":
		// gpasswd --delete USER GROUP
		u := h.accounts.users[args[1]]
		u.groups = slices.DeleteFunc(slices.Clone(u.groups), func(g string) bool { return g == args[2] })
		h.accounts.users[args[1]] = u
	case "nginx", "apache2ctl", "apachectl":
		return h.testErr
	case "systemctl":
		if args[0] == "try-restart" {
			return h.restartErr
		}
	}
	return nil
}

func (h *instanceHost) setup(name string) *instanceSetup {
	return &instanceSetup{
		Root: h.root, Name: name, Orchestrator: "https://np.example.com", FQDN: "edge-" + name + ".example.com",
		Out: io.Discard, Run: h.run, Accounts: h.accounts, Owners: h.owners,
		PortFree: func(port int) bool { return !h.busy[port] }, Active: func(string) bool { return !h.stopped }, Nologin: "/usr/sbin/nologin",
	}
}

// snapshot is every path below the host root with its mode, owner and content.
func (h *instanceHost) snapshot() map[string]string {
	h.t.Helper()
	out := map[string]string{}
	err := filepath.Walk(h.root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		uid, gid, _ := h.owners.Owner(p)
		entry := fmt.Sprintf("%v %d:%d %d", info.Mode(), uid, gid, inode(h.t, p))
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			entry += " " + string(data)
		}
		out[strings.TrimPrefix(p, h.root)] = entry
		return nil
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func TestInstanceSetupFirstRunCreatesInstance(t *testing.T) {
	h := newInstanceHost(t)
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	wantCalls := []string{
		"groupadd --system nurproxy-locks",
		"groupadd --system nurproxy-dwl",
		"useradd --system --gid nurproxy-dwl --groups nurproxy-locks --home-dir /var/lib/nurproxy-agent/instances/dwl/state --no-create-home --shell /usr/sbin/nologin nurproxy-dwl",
		"nginx -t",
		"systemctl daemon-reload",
		"systemctl try-restart nurproxy-agent@dwl.service",
		"systemctl enable --now nurproxy-agent@dwl.service",
	}
	if !slices.Equal(h.calls, wantCalls) {
		t.Errorf("commands:\n%s\nwant:\n%s", strings.Join(h.calls, "\n"), strings.Join(wantCalls, "\n"))
	}
	agent := h.accounts.users["nurproxy-dwl"]
	gid := h.accounts.groups["nurproxy-dwl"]
	for _, d := range []struct {
		path     string
		mode     os.FileMode
		uid, gid int
	}{
		{"/etc/nurproxy-agent", 0o755, 0, 0},
		{"/etc/nurproxy-agent/instances", 0o755, 0, 0},
		{"/etc/nurproxy-agent/instances/dwl", 0o755, 0, 0},
		{"/var/lib/nurproxy-agent/instances", 0o755, 0, 0},
		{"/var/lib/nurproxy-agent/instances/dwl", 0o755, 0, 0},
		{"/var/lib/nurproxy-agent/instances/dwl/state", 0o700, agent.uid, gid},
		{"/var/lib/nurproxy-agent/instances/dwl/helper-staging", 0o770, 0, gid},
		{"/var/lib/nurproxy-agent/instances/dwl/helper", 0o700, 0, 0},
		{"/var/lib/nurproxy-agent/instances/dwl/certs", 0o700, 0, 0},
		{"/etc/nginx/nurproxy-dwl/conf.d", 0o755, 0, 0},
		{"/etc/nurproxy-agent/instances/dwl/agent.env", 0o640, 0, gid},
	} {
		p := filepath.Join(h.root, d.path)
		info, err := os.Lstat(p)
		if err != nil {
			t.Errorf("%s: %v", d.path, err)
			continue
		}
		uid, ogid, _ := h.owners.Owner(p)
		if info.Mode().Perm() != d.mode || uid != d.uid || ogid != d.gid {
			t.Errorf("%s: mode %o owner %d:%d, want %o %d:%d", d.path, info.Mode().Perm(), uid, ogid, d.mode, d.uid, d.gid)
		}
	}
	wantEnv := "NP_API_PORT=8781\nNP_FQDN=edge-dwl.example.com\nNP_INSTANCE=dwl\nNP_ORCHESTRATOR=https://np.example.com\n" +
		"NP_PROXY_CONFIG_DIR=/etc/nginx/nurproxy-dwl/conf.d\nNP_PROXY_MODE=existing\nNP_PROXY_TYPE=nginx\n"
	if got := h.read("etc/nurproxy-agent/instances/dwl/agent.env"); got != wantEnv {
		t.Errorf("agent.env = %q, want %q", got, wantEnv)
	}
	conf := h.read("etc/nginx/nginx.conf")
	want := "http {\n    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;\n" +
		"    # nurproxy-agent instance dwl\n    include /etc/nginx/nurproxy-dwl/conf.d/*.conf;\n}\n"
	if !strings.HasSuffix(conf, want) {
		t.Errorf("nginx.conf does not include the instance dir at the end of the http block:\n%s", conf)
	}
	if got := h.read("etc/nginx/nginx.conf.nurproxy-dwl.bak"); got != testNginxConf {
		t.Errorf("backup = %q, want the original nginx.conf", got)
	}
}

// TestInstanceSetupOutput checks what setup reports: the backup by its host
// path, which must not depend on Root (on a real host Root is "/"), and a
// restart only when the unit was running.
func TestInstanceSetupOutput(t *testing.T) {
	const restarted = "restarted nurproxy-agent@dwl.service"
	for _, stopped := range []bool{true, false} {
		t.Run(fmt.Sprintf("stopped=%v", stopped), func(t *testing.T) {
			h := newInstanceHost(t)
			h.stopped = stopped
			// A user prepared by hand that still lacks the lock group.
			h.accounts.groups["nurproxy-dwl"] = 984
			h.accounts.users["nurproxy-dwl"] = fakeUser{uid: 985, gid: 984}
			var out strings.Builder
			s := h.setup("dwl")
			s.Out = &out
			if err := s.apply(); err != nil {
				t.Fatal(err)
			}
			if want := "(backup /etc/nginx/nginx.conf.nurproxy-dwl.bak)"; !strings.Contains(out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, out.String())
			}
			if got := strings.Contains(out.String(), restarted); got == stopped {
				t.Errorf("restart reported = %v with stopped = %v:\n%s", got, stopped, out.String())
			}
		})
	}
}

func TestInstanceSetupSecondRunIsNoop(t *testing.T) {
	h := newInstanceHost(t)
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	before := h.snapshot()
	h.calls = nil
	// The running agent now holds its API port.
	h.busy[8781] = true
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	after := h.snapshot()
	for p, entry := range after {
		if before[p] != entry {
			t.Errorf("second run changed %s:\n  before %q\n  after  %q", p, before[p], entry)
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			t.Errorf("second run removed %s", p)
		}
	}
	want := []string{"systemctl daemon-reload", "systemctl enable --now nurproxy-agent@dwl.service"}
	if !slices.Equal(h.calls, want) {
		t.Errorf("second run ran %q, want only %q", h.calls, want)
	}
}

func TestInstanceSetupRollsBackOnFailedConfigTest(t *testing.T) {
	h := newInstanceHost(t)
	h.testErr = errors.New("exit status 1")
	err := h.setup("dwl").apply()
	if err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatalf("apply() = %v, want a rollback error", err)
	}
	if got := h.read("etc/nginx/nginx.conf"); got != testNginxConf {
		t.Errorf("nginx.conf after rollback = %q, want the original", got)
	}
	for _, c := range h.calls {
		if strings.HasPrefix(c, "systemctl") {
			t.Errorf("setup went on to %q after the failed config test", c)
		}
	}
	if _, err := os.Stat(filepath.Join(h.root, "etc/nurproxy-agent/instances/dwl/agent.env")); err == nil {
		t.Error("agent.env written although the include was rolled back")
	}
}

func TestInstanceSetupNeedsTemplateUnit(t *testing.T) {
	h := newInstanceHost(t)
	if err := os.Remove(filepath.Join(h.root, "usr/lib/systemd/system/nurproxy-agent@.service")); err != nil {
		t.Fatal(err)
	}
	before := h.snapshot()
	err := h.setup("dwl").apply()
	if err == nil || !strings.Contains(err.Error(), "nurproxy-agent@.service") {
		t.Fatalf("apply() = %v, want a missing template unit error", err)
	}
	if len(h.calls) != 0 {
		t.Errorf("ran %q without a template unit", h.calls)
	}
	if after := h.snapshot(); len(after) != len(before) {
		t.Errorf("setup created files without a template unit")
	}
}

func TestInstanceSetupRefusesDefaultName(t *testing.T) {
	for _, name := range []string{"", "default", "helper", "locks", "Bad"} {
		h := newInstanceHost(t)
		if err := h.setup(name).apply(); err == nil {
			t.Errorf("apply() with name %q succeeded", name)
		}
		if len(h.calls) != 0 {
			t.Errorf("name %q ran %q", name, h.calls)
		}
	}
}

func TestInstanceSetupAPIPort(t *testing.T) {
	tests := []struct {
		name    string
		flag    int
		prepare func(h *instanceHost)
		want    int
		wantErr string
	}{
		{name: "first free port", want: 8781},
		{name: "skips ports of other instances and busy ones", prepare: func(h *instanceHost) {
			if err := os.MkdirAll(filepath.Join(h.root, "etc/nurproxy-agent/instances/other"), 0o755); err != nil {
				h.t.Fatal(err)
			}
			h.write("etc/nurproxy-agent/instances/other/agent.env", "NP_API_PORT=8781\n")
			h.busy[8782] = true
		}, want: 8783},
		{name: "refuses the default agent's port", flag: 8780, wantErr: "default agent"},
		{name: "refuses the default agent's configured port", flag: 9000, prepare: func(h *instanceHost) {
			if err := os.MkdirAll(filepath.Join(h.root, "etc/nurproxy-agent"), 0o755); err != nil {
				h.t.Fatal(err)
			}
			h.write("etc/nurproxy-agent/agent.env", "NP_API_PORT=9000\n")
		}, wantErr: "default agent"},
		{name: "refuses a busy port", flag: 9001, prepare: func(h *instanceHost) { h.busy[9001] = true }, wantErr: "in use"},
		{name: "takes a free flag port", flag: 9002, want: 9002},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newInstanceHost(t)
			if tt.prepare != nil {
				tt.prepare(h)
			}
			s := h.setup("dwl")
			s.APIPort = tt.flag
			err := s.apply()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("apply() = %v, want error containing %q", err, tt.wantErr)
				}
				if len(h.calls) != 0 {
					t.Errorf("refused port still ran %q", h.calls)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			env := filepath.Join(h.root, "etc/nurproxy-agent/instances/dwl/agent.env")
			if got := envFileValue(env, "NP_API_PORT"); got != fmt.Sprint(tt.want) {
				t.Errorf("NP_API_PORT = %s, want %d", got, tt.want)
			}
		})
	}
}

func TestInstanceSetupAddsExistingUserToLocksGroup(t *testing.T) {
	h := newInstanceHost(t)
	h.accounts.groups["nurproxy-locks"] = 899
	h.accounts.groups["nurproxy-dwl"] = 901
	h.accounts.users["nurproxy-dwl"] = fakeUser{uid: 950, gid: 901}
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	if h.calls[0] != "usermod --append --groups nurproxy-locks nurproxy-dwl" {
		t.Errorf("first command = %q, want usermod adding group nurproxy-locks", h.calls[0])
	}
	for _, c := range h.calls {
		if strings.HasPrefix(c, "groupadd") || strings.HasPrefix(c, "useradd") {
			t.Errorf("recreated an existing account: %q", c)
		}
	}
}

// TestInstanceSetupNeverJoinsDefaultGroup guards the instance isolation: group
// nurproxy opens the default agent's agent.env, helper-staging and root
// helper socket, so an instance user must never be in it after setup, and
// setup must never create it.
func TestInstanceSetupNeverJoinsDefaultGroup(t *testing.T) {
	tests := []struct {
		name     string
		prepare  func(h *instanceHost)
		wantCall string
	}{
		{name: "new user on a host with the default agent", prepare: func(h *instanceHost) {
			h.accounts.groups["nurproxy"] = 900
			h.accounts.users["nurproxy"] = fakeUser{uid: 900, gid: 900}
		}},
		{name: "new user on a host without the default agent"},
		{name: "existing user in nurproxy is taken out", prepare: func(h *instanceHost) {
			h.accounts.groups["nurproxy"] = 900
			h.accounts.groups["nurproxy-dwl"] = 901
			h.accounts.users["nurproxy-dwl"] = fakeUser{uid: 950, gid: 901, groups: []string{"nurproxy"}}
		}, wantCall: "gpasswd --delete nurproxy-dwl nurproxy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newInstanceHost(t)
			if tt.prepare != nil {
				tt.prepare(h)
			}
			if err := h.setup("dwl").apply(); err != nil {
				t.Fatal(err)
			}
			u := h.accounts.users["nurproxy-dwl"]
			if slices.Contains(u.groups, "nurproxy") {
				t.Errorf("nurproxy-dwl is in group nurproxy after setup: %q", u.groups)
			}
			if !slices.Contains(u.groups, "nurproxy-locks") {
				t.Errorf("nurproxy-dwl is not in group nurproxy-locks: %q", u.groups)
			}
			for _, c := range h.calls {
				if c == "groupadd --system nurproxy" || strings.Contains(c, "--groups nurproxy ") || strings.HasSuffix(c, "--groups nurproxy nurproxy-dwl") {
					t.Errorf("setup ran %q", c)
				}
			}
			if tt.wantCall != "" && !slices.Contains(h.calls, tt.wantCall) {
				t.Errorf("calls %q lack %q", h.calls, tt.wantCall)
			}
		})
	}
}

func TestInstanceSetupRefusesDefaultPrimaryGroup(t *testing.T) {
	h := newInstanceHost(t)
	h.accounts.groups["nurproxy"] = 900
	h.accounts.groups["nurproxy-dwl"] = 901
	h.accounts.users["nurproxy-dwl"] = fakeUser{uid: 950, gid: 900}
	err := h.setup("dwl").apply()
	if err == nil || !strings.Contains(err.Error(), "primary group") {
		t.Fatalf("apply() = %v, want the primary group nurproxy refused", err)
	}
	for _, c := range h.calls {
		if strings.HasPrefix(c, "systemctl") || strings.HasPrefix(c, "usermod") || strings.HasPrefix(c, "gpasswd") {
			t.Errorf("setup went on to %q", c)
		}
	}
}

// TestInstanceSetupRestartsOnChangedAnswers guards that a second run with
// other answers reaches the running agent: enable --now alone would leave it
// on the old orchestrator.
func TestInstanceSetupRestartsOnChangedAnswers(t *testing.T) {
	h := newInstanceHost(t)
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	h.calls = nil
	h.busy[8781] = true
	s := h.setup("dwl")
	s.Orchestrator = "https://np2.example.com"
	if err := s.apply(); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl daemon-reload", "systemctl try-restart nurproxy-agent@dwl.service", "systemctl enable --now nurproxy-agent@dwl.service"}
	if !slices.Equal(h.calls, want) {
		t.Errorf("second run ran %q, want %q", h.calls, want)
	}
	env := filepath.Join(h.root, "etc/nurproxy-agent/instances/dwl/agent.env")
	if got := envFileValue(env, "NP_ORCHESTRATOR"); got != "https://np2.example.com" {
		t.Errorf("NP_ORCHESTRATOR = %q", got)
	}
}

// TestInstanceSetupRestartsOnChangedGroups guards that a group change reaches
// a running agent: a process keeps the supplementary groups it started with,
// so an agent still in group nurproxy (or not yet in nurproxy-locks) would
// keep that access until its next restart even with agent.env and the include
// unchanged. The restart follows the group change directly.
func TestInstanceSetupRestartsOnChangedGroups(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(h *instanceHost)
		change  string
	}{
		{name: "taken out of nurproxy", prepare: func(h *instanceHost) {
			u := h.accounts.users["nurproxy-dwl"]
			u.groups = append(u.groups, "nurproxy")
			h.accounts.users["nurproxy-dwl"] = u
		}, change: "gpasswd --delete nurproxy-dwl nurproxy"},
		{name: "added to nurproxy-locks", prepare: func(h *instanceHost) {
			u := h.accounts.users["nurproxy-dwl"]
			u.groups = slices.DeleteFunc(slices.Clone(u.groups), func(g string) bool { return g == "nurproxy-locks" })
			h.accounts.users["nurproxy-dwl"] = u
		}, change: "usermod --append --groups nurproxy-locks nurproxy-dwl"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newInstanceHost(t)
			h.accounts.groups["nurproxy"] = 900
			if err := h.setup("dwl").apply(); err != nil {
				t.Fatal(err)
			}
			tt.prepare(h)
			h.calls = nil
			h.busy[8781] = true
			if err := h.setup("dwl").apply(); err != nil {
				t.Fatal(err)
			}
			want := []string{tt.change, "systemctl try-restart nurproxy-agent@dwl.service",
				"systemctl daemon-reload", "systemctl enable --now nurproxy-agent@dwl.service"}
			if !slices.Equal(h.calls, want) {
				t.Errorf("second run ran %q, want %q", h.calls, want)
			}
			if _, err := os.Lstat(h.setup("dwl").restartMarker()); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("restart marker left behind after a successful restart: %v", err)
			}
		})
	}
}

// TestInstanceSetupRestartsBeforeLaterStepsFail guards that the restart after
// a group change does not depend on the steps after it: an agent taken out of
// group nurproxy must lose that access even when setup then stops.
func TestInstanceSetupRestartsBeforeLaterStepsFail(t *testing.T) {
	h := newInstanceHost(t)
	h.accounts.groups["nurproxy"] = 900
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	u := h.accounts.users["nurproxy-dwl"]
	u.groups = append(u.groups, "nurproxy")
	h.accounts.users["nurproxy-dwl"] = u
	// ensureDirs now refuses the certs directory.
	certs := filepath.Join(h.root, "var/lib/nurproxy-agent/instances/dwl/certs")
	if err := os.Remove(certs); err != nil {
		t.Fatal(err)
	}
	h.write("var/lib/nurproxy-agent/instances/dwl/certs", "")
	h.calls = nil
	h.busy[8781] = true
	err := h.setup("dwl").apply()
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("apply() = %v, want ensureDirs to fail", err)
	}
	want := []string{"gpasswd --delete nurproxy-dwl nurproxy", "systemctl try-restart nurproxy-agent@dwl.service"}
	if !slices.Equal(h.calls, want) {
		t.Errorf("ran %q, want %q", h.calls, want)
	}
}

// TestInstanceSetupRetriesFailedRestart guards that a restart after a group
// change that failed is not lost: the group is already gone, so only the
// marker tells the next run that the running agent still holds it.
func TestInstanceSetupRetriesFailedRestart(t *testing.T) {
	h := newInstanceHost(t)
	h.accounts.groups["nurproxy"] = 900
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	u := h.accounts.users["nurproxy-dwl"]
	u.groups = append(u.groups, "nurproxy")
	h.accounts.users["nurproxy-dwl"] = u
	h.busy[8781] = true

	h.calls = nil
	h.restartErr = errors.New("exit status 1")
	if err := h.setup("dwl").apply(); err == nil || !strings.Contains(err.Error(), "retries") {
		t.Fatalf("apply() = %v, want the failed restart reported", err)
	}
	want := []string{"gpasswd --delete nurproxy-dwl nurproxy", "systemctl try-restart nurproxy-agent@dwl.service"}
	if !slices.Equal(h.calls, want) {
		t.Errorf("first run ran %q, want %q", h.calls, want)
	}

	h.calls = nil
	h.restartErr = nil
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	want = []string{"systemctl try-restart nurproxy-agent@dwl.service", "systemctl daemon-reload", "systemctl enable --now nurproxy-agent@dwl.service"}
	if !slices.Equal(h.calls, want) {
		t.Errorf("second run ran %q, want the pending restart first: %q", h.calls, want)
	}

	h.calls = nil
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	want = []string{"systemctl daemon-reload", "systemctl enable --now nurproxy-agent@dwl.service"}
	if !slices.Equal(h.calls, want) {
		t.Errorf("third run ran %q, want no restart: %q", h.calls, want)
	}
}

// TestInstanceSetupCatchesUpRestartBeforeInputChecks guards that a restart
// left pending by an interrupted run does not wait for a run that passes the
// checks on the operator's input: a refused --api-port must still restart the
// agent that kept group nurproxy.
func TestInstanceSetupCatchesUpRestartBeforeInputChecks(t *testing.T) {
	h := newInstanceHost(t)
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	// An earlier run changed the groups and stopped before its restart.
	if err := h.setup("dwl").markRestart(); err != nil {
		t.Fatal(err)
	}
	h.calls = nil
	s := h.setup("dwl")
	s.APIPort = 8780
	if err := s.apply(); err == nil || !strings.Contains(err.Error(), "default agent") {
		t.Fatalf("apply() = %v, want --api-port 8780 refused", err)
	}
	want := []string{"systemctl try-restart nurproxy-agent@dwl.service"}
	if !slices.Equal(h.calls, want) {
		t.Errorf("refused run ran %q, want the pending restart: %q", h.calls, want)
	}
	if _, err := os.Lstat(h.setup("dwl").restartMarker()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("restart marker left behind after the restart: %v", err)
	}
}

// TestCheckInstanceUser guards that an instance user can never be one of the
// shared groups, whatever names instance.Validate lets through.
func TestCheckInstanceUser(t *testing.T) {
	for _, bad := range []string{"nurproxy-locks", "nurproxy"} {
		if err := checkInstanceUser(bad); err == nil {
			t.Errorf("checkInstanceUser(%q) accepted", bad)
		}
	}
	if err := checkInstanceUser("nurproxy-dwl"); err != nil {
		t.Errorf("checkInstanceUser(nurproxy-dwl) = %v", err)
	}
}

// TestInstanceSetupWaitsForOtherRun guards that concurrent setup runs are
// serialized: both would otherwise pick the same API port and the later
// rename of the proxy's main config would drop the earlier run's include.
func TestInstanceSetupWaitsForOtherRun(t *testing.T) {
	h := newInstanceHost(t)
	held, err := (&instanceSetup{Root: h.root, Out: io.Discard}).lock()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- h.setup("dwl").apply() }()
	select {
	case err := <-done:
		t.Fatalf("apply() finished while another run held the lock: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	// h.calls is not read here: the flock orders the runs, but the race
	// detector does not see that.
	held()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("apply() did not finish after the lock was released")
	}
}

// TestInstanceSetupConcurrentRunsKeepBothIncludes runs two instances' setup
// at once and checks that neither include nor API port is lost.
func TestInstanceSetupConcurrentRunsKeepBothIncludes(t *testing.T) {
	h := newInstanceHost(t)
	var mu sync.Mutex
	run := func(name string, args ...string) error {
		mu.Lock()
		defer mu.Unlock()
		return h.run(name, args...)
	}
	errs := make(chan error, 2)
	for _, name := range []string{"a", "b"} {
		s := h.setup(name)
		s.Run = run
		s.Accounts = lockedAccounts{&mu, h.accounts}
		s.Owners = lockedOwners{&mu, h.owners}
		go func() { errs <- s.apply() }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	conf := h.read("etc/nginx/nginx.conf")
	for _, name := range []string{"a", "b"} {
		if !strings.Contains(conf, "include /etc/nginx/nurproxy-"+name+"/conf.d/*.conf;") {
			t.Errorf("nginx.conf lost the include of instance %s:\n%s", name, conf)
		}
	}
	pa := envFileValue(filepath.Join(h.root, "etc/nurproxy-agent/instances/a/agent.env"), "NP_API_PORT")
	pb := envFileValue(filepath.Join(h.root, "etc/nurproxy-agent/instances/b/agent.env"), "NP_API_PORT")
	if pa == pb {
		t.Errorf("both instances got API port %s", pa)
	}
}

// lockedAccounts and lockedOwners share the fakes between concurrent runs.
type lockedAccounts struct {
	mu *sync.Mutex
	a  *fakeAccounts
}

func (l lockedAccounts) Group(name string) (int, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.a.Group(name)
}

func (l lockedAccounts) User(name string) (int, int, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.a.User(name)
}

func (l lockedAccounts) InGroup(name, group string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.a.InGroup(name, group)
}

type lockedOwners struct {
	mu *sync.Mutex
	o  fakeOwners
}

func (l lockedOwners) Owner(path string) (int, int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.o.Owner(path)
}

func (l lockedOwners) Chown(path string, uid, gid int) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.o.Chown(path, uid, gid)
}

// TestInstanceSetupNeedsTraversableDirs guards that setup does not accept a
// hand-made instance directory the agent cannot pass through to its state.
func TestInstanceSetupNeedsTraversableDirs(t *testing.T) {
	tests := []struct {
		name    string
		mode    os.FileMode
		group   bool
		wantErr bool
	}{
		{name: "root:root 0700", mode: 0o700, wantErr: true},
		{name: "root:root 0750", mode: 0o750, wantErr: true},
		{name: "root:nurproxy-dwl 0710", mode: 0o710, group: true},
		{name: "root:root 0711", mode: 0o711},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newInstanceHost(t)
			h.accounts.groups["nurproxy-dwl"] = 901
			dir := filepath.Join(h.root, "var/lib/nurproxy-agent/instances/dwl")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, tt.mode); err != nil {
				t.Fatal(err)
			}
			if tt.group {
				if err := h.owners.Chown(dir, 0, 901); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
			err := h.setup("dwl").apply()
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "locks out") {
					t.Fatalf("apply() = %v, want the closed instance dir refused", err)
				}
				for _, c := range h.calls {
					if strings.HasPrefix(c, "systemctl") {
						t.Errorf("setup went on to %q", c)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestInstanceSetupRefusesWritableInstanceRoot guards KN-6118: setup must not
// accept an instance directory the agent (or its group) could write, because
// the root helper keeps its store and certificates in it.
func TestInstanceSetupRefusesWritableInstanceRoot(t *testing.T) {
	h := newInstanceHost(t)
	dir := filepath.Join(h.root, "var/lib/nurproxy-agent/instances/dwl")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	err := h.setup("dwl").apply()
	if err == nil || !strings.Contains(err.Error(), "/var/lib/nurproxy-agent/instances/dwl ") {
		t.Fatalf("apply() = %v, want the group-writable instance dir refused", err)
	}
}

func TestInstanceSetupApacheDebian(t *testing.T) {
	h := newInstanceHost(t)
	if err := os.Remove(filepath.Join(h.root, "etc/nginx/nginx.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.root, "etc/apache2"), 0o755); err != nil {
		t.Fatal(err)
	}
	const conf = "ServerRoot \"/etc/apache2\"\nIncludeOptional sites-enabled/*.conf\n"
	h.write("etc/apache2/apache2.conf", conf)
	if err := h.setup("dwl").apply(); err != nil {
		t.Fatal(err)
	}
	want := conf + "\n# nurproxy-agent instance dwl\nIncludeOptional /etc/apache2/nurproxy-dwl/*.conf\n"
	if got := h.read("etc/apache2/apache2.conf"); got != want {
		t.Errorf("apache2.conf = %q, want %q", got, want)
	}
	if !slices.Contains(h.calls, "apache2ctl configtest") {
		t.Errorf("no apache2ctl configtest in %q", h.calls)
	}
	env := filepath.Join(h.root, "etc/nurproxy-agent/instances/dwl/agent.env")
	if got := envFileValue(env, "NP_PROXY_CONFIG_DIR"); got != "/etc/apache2/nurproxy-dwl" {
		t.Errorf("NP_PROXY_CONFIG_DIR = %q", got)
	}
	if got := envFileValue(env, "NP_PROXY_TYPE"); got != "apache" {
		t.Errorf("NP_PROXY_TYPE = %q", got)
	}
}

func TestInstanceSetupProxyType(t *testing.T) {
	h := newInstanceHost(t)
	if err := os.MkdirAll(filepath.Join(h.root, "etc/apache2"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.write("etc/apache2/apache2.conf", "\n")
	if err := h.setup("dwl").apply(); err == nil || !strings.Contains(err.Error(), "--proxy-type") {
		t.Fatalf("apply() with nginx and Apache = %v, want a --proxy-type hint", err)
	}
	s := h.setup("dwl")
	s.ProxyType = "caddy"
	if err := s.apply(); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("apply() with caddy = %v", err)
	}
	s = h.setup("dwl")
	s.ProxyType = "nginx"
	if err := s.apply(); err != nil {
		t.Fatal(err)
	}
}

func TestIncludesDir(t *testing.T) {
	const dir = "/etc/nginx/nurproxy-dwl/conf.d"
	tests := []struct {
		conf string
		want bool
	}{
		{"http {\n    include /etc/nginx/nurproxy-dwl/conf.d/*.conf;\n}\n", true},
		{"http {\n  include \"/etc/nginx/nurproxy-dwl/conf.d/*.conf\"; # mine\n}\n", true},
		{"IncludeOptional /etc/nginx/nurproxy-dwl/conf.d/*.conf\n", true},
		{"http {\n    # include /etc/nginx/nurproxy-dwl/conf.d/*.conf;\n}\n", false},
		{"http {\n    include /etc/nginx/nurproxy-dwl2/conf.d/*.conf;\n}\n", false},
		{"http {\n    include /etc/nginx/conf.d/*.conf;\n}\n", false},
	}
	for _, tt := range tests {
		if got := includesDir([]byte(tt.conf), dir); got != tt.want {
			t.Errorf("includesDir(%q) = %v, want %v", tt.conf, got, tt.want)
		}
	}
}

// TestAddIncludeLineAfterOperatorServers guards nginx's implicit default
// server: the first server block on a listen address answers unknown names,
// so the instance's include must come after the operator's includes and
// server blocks.
func TestAddIncludeLineAfterOperatorServers(t *testing.T) {
	l := proxyLayout{kind: "nginx", mainConfig: "/etc/nginx/nginx.conf", directive: "include /x/*.conf;"}
	conf := "http { # main\n    include /etc/nginx/sites-enabled/*;\n    server {\n        listen 443 ssl;\n        location / { return 200 \"{\"; } # }\n    }\n}\n\nstream {\n}\n"
	got, err := addIncludeLine([]byte(conf), l, "dwl")
	if err != nil {
		t.Fatal(err)
	}
	want := "http { # main\n    include /etc/nginx/sites-enabled/*;\n    server {\n        listen 443 ssl;\n        location / { return 200 \"{\"; } # }\n    }\n" +
		"    # nurproxy-agent instance dwl\n    include /x/*.conf;\n}\n\nstream {\n}\n"
	if string(got) != want {
		t.Errorf("addIncludeLine =\n%s\nwant\n%s", got, want)
	}
	if strings.Index(string(got), "include /x/*.conf;") < strings.Index(string(got), "include /etc/nginx/sites-enabled/*;") {
		t.Error("instance include comes before sites-enabled")
	}
}

func TestAddIncludeLineNeedsOneHTTPBlock(t *testing.T) {
	l := proxyLayout{kind: "nginx", mainConfig: "/etc/nginx/nginx.conf", directive: "include /x/*.conf;"}
	for _, conf := range []string{"events {}\n", "http {\n}\nhttp {\n}\n", "http {\n    include a;\n", "http {\n    include a; }\n"} {
		if _, err := addIncludeLine([]byte(conf), l, "dwl"); err == nil {
			t.Errorf("addIncludeLine(%q) succeeded", conf)
		}
	}
}

// TestSetupFlagsFit guards the default setup: it takes exactly the flags it
// took before --instance, and the instance flags only come with a name.
func TestSetupFlagsFit(t *testing.T) {
	tests := []struct {
		args    []string
		named   bool
		wantErr bool
	}{
		{[]string{"--orchestrator", "https://np.example.com", "--data-dir", "/srv/np", "--user", "np", "--bin", "/opt/np"}, false, false},
		{[]string{"--proxy-type", "nginx"}, false, true},
		{[]string{"--api-port", "8790"}, false, true},
		{[]string{"--instance", "dwl", "--proxy-type", "nginx", "--api-port", "8790"}, true, false},
		{[]string{"--instance", "dwl", "--data-dir", "/srv/np"}, true, true},
		{[]string{"--instance", "dwl", "--user", "np"}, true, true},
	}
	for _, tt := range tests {
		fs := flag.NewFlagSet("setup", flag.ContinueOnError)
		for _, name := range []string{"orchestrator", "data-dir", "user", "bin", "instance", "proxy-type"} {
			fs.String(name, "", "")
		}
		fs.Int("api-port", 0, "")
		if err := fs.Parse(tt.args); err != nil {
			t.Fatal(err)
		}
		if err := setupFlagsFit(fs, tt.named); (err != nil) != tt.wantErr {
			t.Errorf("setupFlagsFit(%q) = %v, wantErr %v", tt.args, err, tt.wantErr)
		}
	}
}

// TestSetupTargetDefaultUnchanged guards the default setup: without
// --instance and with --instance default it configures the default agent's
// env file and unit exactly as before instances, without instance fields.
func TestSetupTargetDefaultUnchanged(t *testing.T) {
	for _, args := range [][]string{
		{"--orchestrator", "https://np.example.com", "--fqdn", "edge1.example.com"},
		{"--instance", "default", "--orchestrator", "https://np.example.com", "--fqdn", "edge1.example.com"},
	} {
		opts, err := parseSetupFlags(args, io.Discard)
		if err != nil {
			t.Fatalf("parseSetupFlags(%q): %v", args, err)
		}
		want := setupTarget{envFile: "/etc/nurproxy-agent/agent.env", service: "nurproxy-agent"}
		if opts.target != want {
			t.Errorf("parseSetupFlags(%q).target = %+v, want %+v", args, opts.target, want)
		}
		if def := instance.For(""); def.EnvFile != want.envFile || def.AgentUnit != want.service+".service" {
			t.Errorf("default target %+v disagrees with instance.For(\"\") %+v", want, def)
		}
		if opts.dataDir != "/var/lib/nurproxy-agent/state" || opts.user != "nurproxy" {
			t.Errorf("default data dir %q / user %q changed", opts.dataDir, opts.user)
		}
	}
	env := setupEnv("https://np.example.com", "edge1.example.com", nil)
	if len(env) != 2 || env["NP_ORCHESTRATOR"] == "" || env["NP_FQDN"] == "" {
		t.Errorf("default env = %v, want only NP_ORCHESTRATOR and NP_FQDN", env)
	}
	opts, err := parseSetupFlags([]string{"--instance", "dwl"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.target.named || opts.target.envFile != "" || opts.target.service != "" {
		t.Errorf("--instance dwl target = %+v, want the named path", opts.target)
	}
	if _, err := parseSetupFlags([]string{"--instance", "default", "--api-port", "8790"}, io.Discard); err == nil {
		t.Error("--instance default accepted --api-port")
	}
}

// Running setup again has to repair what an earlier release left behind,
// without touching anything else in the unit.
func TestRepairUnit(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nurproxy-agent")
	paths := instance.Paths{Root: root, DataDir: root + "/state", HelperStagingDir: root + "/helper-staging"}
	if err := os.Mkdir(root, 0o750); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(t.TempDir(), "unit")
	before := "[Service]\nUser=someone\nExecStart=/opt/nurproxy-agent --data-dir " + paths.DataDir +
		"\nReadWritePaths=" + paths.DataDir + "\nReadWritePaths=" + paths.HelperStagingDir + "\nNice=5\n"
	if err := os.WriteFile(unit, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(before, "="+paths.HelperStagingDir, "=-"+paths.HelperStagingDir, 1)
	for _, wantOut := range []bool{true, false} {
		var out strings.Builder
		if err := repairUnit(unit, paths, &out); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(unit); string(got) != want {
			t.Errorf("unit:\n%s\nwant\n%s", got, want)
		}
		if fi, err := os.Stat(root); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v, want 0755", root, fi, err)
		}
		if (out.Len() > 0) != wantOut {
			t.Errorf("output %q, want some: %v", out.String(), wantOut)
		}
	}
}
