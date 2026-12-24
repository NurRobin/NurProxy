package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/NurRobin/NurProxy/internal/orchestrator/dataperms"
)

func TestApplyDataDir(t *testing.T) {
	base := t.TempDir()
	with, without := filepath.Join(base, "with"), filepath.Join(base, "without")
	for _, d := range []string{with, without} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(with, "agent-id"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, flag, instance string
		dirs                 applyDirs
		want, wantErr        string
	}{
		{name: "flag wins", flag: "/srv/a", dirs: applyDirs{env: "/data"}, want: "/srv/a"},
		{name: "NP_DATA_DIR", dirs: applyDirs{env: "/data", dirs: []string{with}}, want: "/data"},
		{name: "named instance", instance: "no-such-instance", dirs: applyDirs{env: "/data"}, wantErr: "/var/lib/nurproxy-agent/instances/no-such-instance/state"},
		{name: "directory with an identity", instance: "default", dirs: applyDirs{dirs: []string{without, with}}, want: with},
		{name: "invalid instance", instance: "../x", wantErr: "invalid instance name"},
		{name: "both", flag: "/srv/a", instance: "work", wantErr: "exclude"},
		{name: "only named instances", dirs: applyDirs{dirs: []string{without}, instances: []string{"work"}}, wantErr: "--instance"},
		{name: "nothing", dirs: applyDirs{dirs: []string{without}}, wantErr: "--data-dir"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := applyDataDir(tt.flag, tt.instance, tt.dirs)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("got %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}

func TestHostApplyDirsKnowsPackageAndInstallLayout(t *testing.T) {
	t.Setenv("NP_DATA_DIR", "/data")
	d := hostApplyDirs(false)
	if d.env != "/data" {
		t.Errorf("env = %q", d.env)
	}
	if n := len(d.dirs); n < 2 || d.dirs[n-2] != "/var/lib/nurproxy-agent/state" || d.dirs[n-1] != "/var/lib/nurproxy-agent" {
		t.Errorf("dirs = %v", d.dirs)
	}
	if slices.Contains(d.dirs, "/data") {
		t.Errorf("dirs = %v, but /data means nothing outside a container", d.dirs)
	}
	if dirs := hostApplyDirs(true).dirs; dirs[0] != "/data" {
		t.Errorf("dirs in a container = %v, want the image's /data first", dirs)
	}
}

func TestUnitDataDir(t *testing.T) {
	for unit, want := range map[string]string{
		"[Service]\nExecStart=/usr/bin/nurproxy-agent --data-dir /srv/a\n":           "/srv/a",
		"[Service]\nExecStart=/usr/bin/nurproxy-agent -data-dir=/srv/b --fqdn x.y\n": "/srv/b",
		"[Service]\nExecStart=/usr/bin/nurproxy-agent --data-dir\n":                  "",
		"[Service]\nExecStart=/usr/bin/nurproxy-agent\n":                             "",
	} {
		path := filepath.Join(t.TempDir(), "unit")
		if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := unitDataDir(path); got != want {
			t.Errorf("unitDataDir(%q) = %q, want %q", unit, got, want)
		}
	}
}

func TestApplyLeavesRoot(t *testing.T) {
	agents := dataperms.ServiceDirInfo{UID: 990, RootOnlyPath: true}
	roots := dataperms.ServiceDirInfo{UID: 0, RootOnlyPath: true}
	replaceable := dataperms.ServiceDirInfo{UID: 0}
	writable := dataperms.ServiceDirInfo{UID: 0, RootOnlyPath: true, OthersWrite: true}
	tests := []struct {
		name      string
		info      dataperms.ServiceDirInfo
		idOwner   int
		container bool
		drop, ok  bool
	}{
		{"package agent", agents, 990, false, true, true},
		{"package agent, root's agent-id moved in", agents, 0, false, true, true},
		{"root agent", roots, 0, false, false, true},
		{"root's directory below the agent's", replaceable, 0, false, false, false},
		{"root's directory others can write in", writable, 0, false, false, false},
		{"container volume", roots, 0, true, false, true},
		{"container bind mount of a host user", agents, 0, true, false, true},
		{"unprivileged agent in a container", agents, 990, true, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			drop, err := applyLeavesRoot(tt.info, tt.idOwner, tt.container)
			if drop != tt.drop || (err == nil) != tt.ok {
				t.Errorf("got %v, %v, want %v, ok %v", drop, err, tt.drop, tt.ok)
			}
		})
	}
}

// applyOrchestrator answers claim and ack for one set_proxy_mode change and
// counts the claims.
func applyOrchestrator(t *testing.T) (url string, claims *int) {
	t.Helper()
	claims = new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/claim") {
			*claims++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "op-1", "op_type": "set_proxy_mode",
				"payload": map[string]any{"proxy_mode": "existing", "proxy_type": "nginx"}})
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, claims
}

// writeAgentData lays out an agent's data dir whose agent.yaml is a link to
// target, the way a compromised agent would leave it. Port 1 has no listener,
// so apply only saves the change.
func writeAgentData(t *testing.T, dir, orchestrator, target string) {
	t.Helper()
	runtimeInfo, err := json.Marshal(map[string]any{"orchestrator_url": orchestrator, "fqdn": "x\nid >/tmp/pwned\n", "api_port": 1})
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"agent-id": "agent-1", "token": "tok", "runtime.json": string(runtimeInfo)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(target, filepath.Join(dir, "agent.yaml")); err != nil {
		t.Fatal(err)
	}
}

func TestRunApplyDoesNotWriteThroughALink(t *testing.T) {
	url, _ := applyOrchestrator(t)
	base := t.TempDir()
	dir, target := filepath.Join(base, "data"), filepath.Join(base, "zz-np.sh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeAgentData(t, dir, url, target)
	if err := runApply(dir, "", 0, "ABCD-1234"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Errorf("the link's target was created (%v)", err)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "agent.yaml")); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("agent.yaml was not saved as a regular file: %v %v", fi, err)
	}
}

func TestRunApplyKeepsTheCodeWhenConfigIsUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	url, claims := applyOrchestrator(t)
	dir := t.TempDir()
	for name, mode := range map[string]os.FileMode{"agent-id": 0o600, "token": 0o600, "agent.yaml": 0} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	err := runApply(dir, url, 1, "ABCD-1234")
	if err == nil || !strings.Contains(err.Error(), "chown") {
		t.Errorf("err = %v, want the chown to run", err)
	}
	if *claims != 0 {
		t.Error("the one-time code was used up")
	}
}

// checkThreadIdentities fails when a thread of this process has another user or
// group than id.
func checkThreadIdentities(t *testing.T, id string) {
	t.Helper()
	files, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil || (runtime.GOOS == "linux" && len(files) < 5) {
		t.Fatalf("found %d threads (%v), want at least 5", len(files), err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if os.IsNotExist(err) {
			continue // the thread has ended
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			name, ids, _ := strings.Cut(line, ":")
			if name != "Uid" && name != "Gid" && name != "Groups" {
				continue
			}
			fields := strings.Fields(ids)
			if len(fields) == 0 || slices.ContainsFunc(fields, func(f string) bool { return f != id }) {
				t.Errorf("%s: %q, want only %s", file, line, id)
			}
		}
	}
}

const applyAsRootEnv = "NP_TEST_APPLY_AS_ROOT"

// TestApplyAsRootWorksAsTheAgent runs the whole command as root on a data dir
// of another user. It only runs as root (test/freshinstall/run.sh does that in
// a container), in a child process because the switch of users is final.
func TestApplyAsRootWorksAsTheAgent(t *testing.T) {
	if dir := os.Getenv(applyAsRootEnv); dir != "" {
		// Threads that exist before the switch are the ones that could keep
		// root's groups.
		release := make(chan struct{})
		defer close(release)
		for range 4 {
			locked := make(chan struct{})
			go func() {
				runtime.LockOSThread()
				close(locked)
				<-release
			}()
			<-locked
		}
		cmdApply([]string{"ABCD-1234", "--data-dir", dir})
		checkThreadIdentities(t, "65534")
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const agentUID = 65534
	url, _ := applyOrchestrator(t)
	base := t.TempDir()
	// t.TempDir lies in a directory only its creator can enter.
	if err := os.Chmod(filepath.Dir(base), 0o755); err != nil {
		t.Fatal(err)
	}
	dir, target := filepath.Join(base, "state"), filepath.Join(base, "zz-np.sh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeAgentData(t, dir, url, target)
	for _, p := range []string{dir, dir + "/agent-id", dir + "/token", dir + "/runtime.json", dir + "/agent.yaml"} {
		if err := os.Lchown(p, agentUID, agentUID); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestApplyAsRootWorksAsTheAgent$")
	cmd.Env = append(os.Environ(), applyAsRootEnv+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apply: %v\n%s", err, out)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Errorf("root created the link's target (%v)", err)
	}
	fi, err := os.Lstat(dir + "/agent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); !fi.Mode().IsRegular() || st.Uid != agentUID {
		t.Errorf("agent.yaml is %v of uid %d; the agent could not read it", fi.Mode(), st.Uid)
	}
}
