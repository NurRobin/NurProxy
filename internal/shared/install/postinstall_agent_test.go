package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// postinstallHost runs the whole postinstall-agent.sh unprivileged: its
// absolute paths point into a temp dir and every command that needs root or
// systemd is a stub. The directories survive between runs, so a test can run
// the upgrade twice.
type postinstallHost struct {
	t    *testing.T
	root string
	data string
}

func newPostinstallHost(t *testing.T) *postinstallHost {
	t.Helper()
	h := &postinstallHost{t: t, root: t.TempDir()}
	h.data = filepath.Join(h.root, "var/lib/nurproxy-agent")
	for _, dir := range []string{h.data, filepath.Join(h.root, "run"), filepath.Join(h.root, "etc/systemd/system/nurproxy-agent.service.d")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"work", "edge-2"} {
		dir := filepath.Dir(h.instanceEnv(name))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.instanceEnv(name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *postinstallHost) instanceEnv(name string) string {
	return filepath.Join(h.root, "etc/nurproxy-agent/instances", name, "agent.env")
}

// pending returns the units recorded for the next run.
func (h *postinstallHost) pending() string {
	h.t.Helper()
	payload, err := os.ReadFile(filepath.Join(h.root, "run/nurproxy-agent-upgrade.pending"))
	if err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
	return strings.TrimSpace(string(payload))
}

// write creates files (name ending in "/" for a directory) below the data
// dir; each file holds its own name.
func (h *postinstallHost) write(names ...string) {
	h.t.Helper()
	for _, name := range names {
		path := filepath.Join(h.data, name)
		dir := filepath.Dir(path)
		if strings.HasSuffix(name, "/") {
			dir = path
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			h.t.Fatal(err)
		}
		if dir != path {
			if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
				h.t.Fatal(err)
			}
		}
	}
}

func (h *postinstallHost) entries(dir string) string {
	h.t.Helper()
	list, err := os.ReadDir(filepath.Join(h.data, dir))
	if err != nil {
		h.t.Fatal(err)
	}
	var names []string
	for _, entry := range list {
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return strings.Join(names, " ")
}

type postinstallRun struct {
	stubRun
	// owners lists "NAME=UID" for entries of the data dir; others are root's.
	owners string
	// failOn makes the stubbed install, chown or mv fail when its arguments
	// contain this text.
	failOn string
	// execStart is the ExecStart of the default agent's loaded unit.
	execStart string
}

func (h *postinstallHost) run(r postinstallRun) (int, string, []string) {
	h.t.Helper()
	payload, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "packaging", "postinstall-agent.sh"))
	if err != nil {
		h.t.Fatal(err)
	}
	mv, err := exec.LookPath("mv")
	if err != nil {
		h.t.Skip("no mv on PATH")
	}
	script := string(payload)
	for _, dir := range []string{"/var/lib/nurproxy-agent", "/var/backups/", "/etc/nurproxy-agent", "/etc/systemd/", "/run/nurproxy-agent"} {
		script = strings.ReplaceAll(script, dir, h.root+dir)
	}
	script = strings.ReplaceAll(script, "/usr/bin/nurproxy-agent", "$STUB_BIN/nurproxy-agent")

	fail := `case "$*" in *"${STUB_FAIL_ON:-no such text}"*) echo "stub ${0##*/} fails" >&2; exit 1 ;; esac` + "\n"
	stubs := `
stub() { cat >"$STUB_BIN/$1"; chmod 0755 "$STUB_BIN/$1"; }
stub install <<'STUB'
#!/bin/sh
` + fail + `for dir in "$@"; do :; done
mkdir -p "$dir"
STUB
stub chown <<'STUB'
#!/bin/sh
` + fail + `STUB
stub mv <<'STUB'
#!/bin/sh
` + fail + `exec ` + mv + ` "$@"
STUB
stub stat <<'STUB'
#!/bin/sh
for owner in $STUB_OWNERS; do
  if [ "${owner%=*}" = "${3##*/}" ]; then
    if [ "$2" = %U ]; then echo "user${owner##*=}"; else echo "${owner##*=}"; fi
    exit 0
  fi
done
echo 0
STUB
stub id <<'STUB'
#!/bin/sh
echo 990
STUB
for name in getent groupadd useradd systemd-tmpfiles; do
  printf '#!/bin/sh\nexit 0\n' | stub "$name"
done
`
	h.t.Setenv("STUB_OWNERS", r.owners)
	h.t.Setenv("STUB_FAIL_ON", r.failOn)
	h.t.Setenv("STUB_EXEC_START", r.execStart)
	return runStubbed(h.t, stubs+script, r.stubRun, "configure", "0.7.0")
}

const (
	oldAgentData = "agent-id agent.yaml cert.key dryrun-disk-certs errorpages-caddy logs nurproxy-agent.err.log nurproxy-agent.log recovery runtime.json self-update token"
	newExecStart = "{ path=/usr/bin/nurproxy-agent ; argv[]=/usr/bin/nurproxy-agent --data-dir DATA/state ; }"
	oldExecStart = "{ path=/usr/bin/nurproxy-agent ; argv[]=/usr/bin/nurproxy-agent --data-dir DATA ; }"
)

func (h *postinstallHost) exec(line string) string { return strings.ReplaceAll(line, "DATA", h.data) }

func (h *postinstallHost) writeOldAgent() {
	h.write("agent-id", "agent.yaml", "cert.key", "runtime.json", "token", "nurproxy-agent.log", "nurproxy-agent.err.log",
		"dryrun-disk-certs/a.pem", "errorpages-caddy/x.html", "logs/nurproxy-agent.log", "recovery/breaker.json", "self-update/request.json",
		"certs/a.crt")
}

func TestAgentPostinstallMigratesOldDefaultLayout(t *testing.T) {
	h := newPostinstallHost(t)
	h.writeOldAgent()
	// The agent may have run as its own user (install --user).
	run := postinstallRun{stubRun: stubRun{active: "nurproxy-agent.service"}, owners: "agent-id=1500 token=1500 logs=1500 recovery=990"}
	for i := range 2 {
		code, out, calls := h.run(run)
		if code != 0 || strings.Contains(out, "alone") {
			t.Fatalf("run %d: exit %d, output:\n%s", i+1, code, out)
		}
		if got := h.entries("state"); got != oldAgentData {
			t.Errorf("run %d: state/ holds\n%s\nwant\n%s", i+1, got, oldAgentData)
		}
		if got, want := h.entries("."), "certs helper helper-staging state"; got != want {
			t.Errorf("run %d: data dir holds %q, want %q", i+1, got, want)
		}
		assertCallOrder(t, calls, "stop nurproxy-agent.service", "agent helper-refresh-build", "daemon-reload", "start nurproxy-agent.service")
	}
}

// v0.6.0 and v0.7.0-rc.2 already keep the data in state/; next to it are only
// the root helper's directories and the self-update's root-owned side.
func TestAgentPostinstallKeepsCurrentLayout(t *testing.T) {
	h := newPostinstallHost(t)
	h.write("state/agent-id", "state/token", "state/self-update/", "state.selfupdate/result.json", "helper/journal", "helper-staging/", "certs/a.crt", "auth/a", "errorpages/a.html")
	before := h.entries("state")
	for range 2 {
		code, out, _ := h.run(postinstallRun{})
		if code != 0 || strings.Contains(out, "alone") {
			t.Fatalf("exit %d, output:\n%s", code, out)
		}
	}
	if got := h.entries("state"); got != before {
		t.Errorf("state/ changed from %q to %q", before, got)
	}
	if got, want := h.entries("."), "auth certs errorpages helper helper-staging state state.selfupdate"; got != want {
		t.Errorf("data dir holds %q, want %q", got, want)
	}
}

func TestAgentPostinstallLeavesForeignEntriesAlone(t *testing.T) {
	h := newPostinstallHost(t)
	h.write("agent-id", "token",
		"work/agent-id", "work/token", "work/certs/a.crt", // a second agent set up by hand
		"recovery/token", // one whose directory has a name the default agent uses
		"logs/x",         // another user's
		"notes.txt", ".hidden/x")
	if err := os.Symlink(t.TempDir(), filepath.Join(h.data, "link")); err != nil {
		t.Fatal(err)
	}
	// A copy an earlier package version moved must not be a collision.
	h.write("state/work/agent-id")
	for i := range 2 {
		code, out, _ := h.run(postinstallRun{owners: "logs=1500"})
		if code != 0 {
			t.Fatalf("run %d: exit %d, output:\n%s", i+1, code, out)
		}
		for name, reason := range map[string]string{
			"work":      "it looks like another agent's data directory",
			"recovery":  "it looks like another agent's data directory",
			"logs":      "it belongs to another user (user1500)",
			"notes.txt": "it is not part of the default agent's data",
			".hidden":   "it is not part of the default agent's data",
			"link":      "it is not part of the default agent's data",
		} {
			if want := "NurProxy leaves " + filepath.Join(h.data, name) + " alone: " + reason + "."; !strings.Contains(out, want) {
				t.Errorf("run %d: output lacks %q:\n%s", i+1, want, out)
			}
		}
		if got, want := h.entries("state"), "agent-id token work"; got != want {
			t.Errorf("run %d: state/ holds %q, want %q", i+1, got, want)
		}
		if _, err := os.Stat(filepath.Join(h.data, "work/certs/a.crt")); err != nil {
			t.Errorf("run %d: %v", i+1, err)
		}
	}
}

// A unit that does not stop ends the upgrade. Everything that was running
// comes back, also the unit that is still stopping.
func TestAgentPostinstallRestartsUnitsWhenOneDoesNotStop(t *testing.T) {
	h := newPostinstallHost(t)
	h.write("state/agent-id", "state/token")
	code, out, calls := h.run(postinstallRun{execStart: h.exec(newExecStart), stubRun: stubRun{
		units:  stubInstanceUnits,
		active: "nurproxy-agent.service nurproxy-agent-helper.socket nurproxy-agent@work.service nurproxy-agent@edge-2.service nurproxy-agent-helper@work.socket",
		stuck:  "nurproxy-agent@work.service",
	}})
	if code != 1 || !strings.Contains(out, "cannot stop nurproxy-agent@work.service") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	assertCallOrder(t, calls,
		"stop nurproxy-agent-helper@work.service",
		"agent helper-refresh-build",
		"start nurproxy-agent-helper.socket",
		"start nurproxy-agent-helper@work.socket",
		"start nurproxy-agent.service",
		"start --no-block nurproxy-agent@work.service",
		"start nurproxy-agent@edge-2.service",
	)
	assertNoCall(t, calls, "start nurproxy-agent@idle")
	assertNoCall(t, calls, "start nurproxy-agent-helper@idle")
	assertNoCall(t, calls, "daemon-reload")
	if got, _ := os.ReadDir(filepath.Join(h.root, "run")); len(got) != 0 {
		t.Errorf("pending units left although all were started: %v", got)
	}
}

// A unit the aborted run could not start again is not running in the next
// run, which has to start it all the same.
func TestAgentPostinstallNextRunStartsUnitsLeftStopped(t *testing.T) {
	h := newPostinstallHost(t)
	h.write("state/agent-id", "state/token")
	code, out, _ := h.run(postinstallRun{failOn: "/helper-staging", execStart: h.exec(newExecStart), stubRun: stubRun{
		units:     stubInstanceUnits,
		active:    "nurproxy-agent.service nurproxy-agent@work.service nurproxy-agent-helper@work.socket",
		failStart: "nurproxy-agent.service nurproxy-agent@work.service nurproxy-agent-helper@work.socket",
	}})
	if code != 1 || !strings.Contains(out, "did not start: nurproxy-agent-helper@work.socket nurproxy-agent.service nurproxy-agent@work.service") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	code, out, calls := h.run(postinstallRun{})
	if code != 0 {
		t.Fatalf("second run: exit %d, output:\n%s", code, out)
	}
	assertCallOrder(t, calls, "start nurproxy-agent-helper@work.socket", "start nurproxy-agent.service", "start nurproxy-agent@work.service")
	if _, _, calls = h.run(postinstallRun{}); strings.Contains(strings.Join(calls, "\n"), "\nstart ") {
		t.Errorf("third run started units nobody asked for: %v", calls)
	}
}

// With part of the data moved, the default agent would register as a new
// agent. It stays down until a run finishes the move; named instances do not
// depend on it.
func TestAgentPostinstallKeepsAgentStoppedWithHalfMovedState(t *testing.T) {
	h := newPostinstallHost(t)
	h.writeOldAgent()
	run := postinstallRun{failOn: "/cert.key", execStart: h.exec(oldExecStart), stubRun: stubRun{
		units: stubInstanceUnits, active: "nurproxy-agent.service nurproxy-agent@work.service",
	}}
	code, out, calls := h.run(run)
	if code != 1 || !strings.Contains(out, "keeps nurproxy-agent.service stopped") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	assertCallOrder(t, calls, "start nurproxy-agent@work.service")
	assertNoCall(t, calls, "start nurproxy-agent.service")

	code, out, calls = h.run(postinstallRun{stubRun: stubRun{units: stubInstanceUnits, active: "nurproxy-agent@work.service"}})
	if code != 0 {
		t.Fatalf("second run: exit %d, output:\n%s", code, out)
	}
	if got := h.entries("state"); got != oldAgentData {
		t.Errorf("state/ holds\n%s\nwant\n%s", got, oldAgentData)
	}
	assertCallOrder(t, calls, "start nurproxy-agent.service", "start nurproxy-agent@work.service")
}

// The first run stops in the middle of the move, the second one before it moves
// anything. The second must not take the split data for an untouched layout.
func TestAgentPostinstallKeepsAgentStoppedWhenNextRunAlsoAborts(t *testing.T) {
	for _, first := range []struct {
		failOn    string
		collision bool // the failed move left a partial copy behind
	}{{"/cert.key", false}, {"/logs", true}} {
		for unit, execStart := range map[string]string{"old": oldExecStart, "new": newExecStart} {
			t.Run(first.failOn[1:]+", "+unit+" unit loaded", func(t *testing.T) {
				h := newPostinstallHost(t)
				h.writeOldAgent()
				code, out, _ := h.run(postinstallRun{failOn: first.failOn, execStart: h.exec(oldExecStart), stubRun: stubRun{active: "nurproxy-agent.service"}})
				if code != 1 || h.pending() != "nurproxy-agent.service" {
					t.Fatalf("first run: exit %d, pending %q, output:\n%s", code, h.pending(), out)
				}

				second := postinstallRun{execStart: h.exec(execStart), stubRun: stubRun{units: stubInstanceUnits, active: "nurproxy-agent@work.service"}}
				want := "migration collision: logs"
				if first.collision {
					h.write("state/logs/partial")
				} else {
					second.stuck = "nurproxy-agent@work.service"
					want = "cannot stop nurproxy-agent@work.service"
				}
				code, out, calls := h.run(second)
				if code != 1 || !strings.Contains(out, want) || !strings.Contains(out, "keeps nurproxy-agent.service stopped") {
					t.Fatalf("second run: exit %d, output:\n%s", code, out)
				}
				assertNoCall(t, calls, "start nurproxy-agent.service")
				if got := h.pending(); got != "nurproxy-agent.service" {
					t.Errorf("pending units %q, want nurproxy-agent.service", got)
				}

				if first.collision {
					if err := os.RemoveAll(filepath.Join(h.data, "state/logs")); err != nil {
						t.Fatal(err)
					}
				}
				code, out, calls = h.run(postinstallRun{execStart: h.exec(execStart)})
				if code != 0 || h.pending() != "" {
					t.Fatalf("third run: exit %d, pending %q, output:\n%s", code, h.pending(), out)
				}
				if got := h.entries("state"); got != oldAgentData {
					t.Errorf("state/ holds\n%s\nwant\n%s", got, oldAgentData)
				}
				assertCallOrder(t, calls, "start nurproxy-agent.service")
			})
		}
	}
}

// An aborted upgrade must not keep an agent down whose data is where its unit
// reads it, whatever else is on the disk.
func TestAgentPostinstallAbortRestartsAgentWithCompleteData(t *testing.T) {
	for name, tt := range map[string]struct {
		execStart string
		files     []string
	}{
		"old unit, nothing moved":     {oldExecStart, []string{"agent-id", "token", "cert.key"}},
		"new unit, all moved":         {newExecStart, []string{"state/agent-id", "state/token", "state/cert.key"}},
		"new unit, foreign directory": {newExecStart, []string{"state/agent-id", "state/token", "recovery/token"}},
		"operator's own directory":    {"{ argv[]=/usr/bin/nurproxy-agent --data-dir /srv/agent ; }", []string{"state/agent-id", "state/token"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newPostinstallHost(t)
			h.write(tt.files...)
			code, out, calls := h.run(postinstallRun{execStart: h.exec(tt.execStart), stubRun: stubRun{
				units: stubInstanceUnits, active: "nurproxy-agent.service", stuck: "nurproxy-agent@work.service",
			}})
			if code != 1 {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			assertCallOrder(t, calls, "stop nurproxy-agent.service", "start nurproxy-agent.service")
		})
	}
}

// A unit left stopped by a failed upgrade is dropped once the operator has
// disabled it or removed its instance; otherwise every later upgrade would
// fail on it or start it unasked.
func TestAgentPostinstallDropsPendingUnitsNoLongerWanted(t *testing.T) {
	const agent, socket = "nurproxy-agent@work.service", "nurproxy-agent-helper@work.socket"
	for name, tt := range map[string]struct {
		removeEnv bool
		disabled  string
		dropped   []string
		started   []string
	}{
		"still wanted":         {started: []string{socket, "nurproxy-agent.service", agent}},
		"instance disabled":    {disabled: agent + " " + socket, dropped: []string{agent, socket}, started: []string{"nurproxy-agent.service"}},
		"instance removed":     {removeEnv: true, dropped: []string{agent, socket}, started: []string{"nurproxy-agent.service"}},
		"default one disabled": {disabled: "nurproxy-agent.service", dropped: []string{"nurproxy-agent.service"}, started: []string{socket, agent}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newPostinstallHost(t)
			h.write("state/agent-id", "state/token")
			all := agent + " " + socket + " nurproxy-agent.service"
			code, out, _ := h.run(postinstallRun{execStart: h.exec(newExecStart), stubRun: stubRun{units: stubInstanceUnits, active: all, failStart: all}})
			if code != 1 || h.pending() == "" {
				t.Fatalf("first run: exit %d, pending %q, output:\n%s", code, h.pending(), out)
			}
			if tt.removeEnv {
				if err := os.RemoveAll(filepath.Dir(h.instanceEnv("work"))); err != nil {
					t.Fatal(err)
				}
			}
			code, out, calls := h.run(postinstallRun{execStart: h.exec(newExecStart), stubRun: stubRun{disabled: tt.disabled, failStart: strings.Join(tt.dropped, " ")}})
			if code != 0 || h.pending() != "" {
				t.Fatalf("second run: exit %d, pending %q, output:\n%s", code, h.pending(), out)
			}
			assertCallOrder(t, calls, append([]string{"daemon-reload"}, prefixed("start ", tt.started)...)...)
			for _, unit := range tt.dropped {
				assertNoCall(t, calls, "start "+unit)
				if !strings.Contains(out, "no longer starts "+unit) {
					t.Errorf("output does not name %s:\n%s", unit, out)
				}
			}
		})
	}
}

func prefixed(prefix string, words []string) []string {
	var out []string
	for _, word := range words {
		out = append(out, prefix+word)
	}
	return out
}

// A collision is found before anything moves. The old unit then still finds
// its data; the new one would not.
func TestAgentPostinstallCollisionMovesNothing(t *testing.T) {
	for name, tt := range map[string]struct {
		execStart string
		restarted bool
	}{
		"old unit loaded": {oldExecStart, true},
		"new unit loaded": {newExecStart, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newPostinstallHost(t)
			h.write("agent-id", "token", "runtime.json", "state/runtime.json")
			code, out, calls := h.run(postinstallRun{execStart: h.exec(tt.execStart), stubRun: stubRun{active: "nurproxy-agent.service"}})
			if code != 1 || !strings.Contains(out, "state migration collision: runtime.json") {
				t.Fatalf("exit %d, output:\n%s", code, out)
			}
			if got, want := h.entries("state"), "runtime.json"; got != want {
				t.Errorf("state/ holds %q, want %q", got, want)
			}
			if tt.restarted {
				assertCallOrder(t, calls, "stop nurproxy-agent.service", "start nurproxy-agent.service")
			} else {
				assertNoCall(t, calls, "start nurproxy-agent.service")
			}
		})
	}
}

// A failure after the migration restarts the agent with its new unit.
func TestAgentPostinstallReloadsUnitsWhenAbortedAfterMigration(t *testing.T) {
	h := newPostinstallHost(t)
	h.writeOldAgent()
	code, out, calls := h.run(postinstallRun{failOn: "/etc/nurproxy-agent", execStart: h.exec(oldExecStart), stubRun: stubRun{active: "nurproxy-agent.service"}})
	if code != 1 {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	assertCallOrder(t, calls, "stop nurproxy-agent.service", "daemon-reload", "start nurproxy-agent.service")
}

// oldPostinstallMove is the part of the v0.6.0 and v0.7.0-rc.2 postinstall
// that moves the data directory's entries, unchanged except for DATA.
const oldPostinstallMove = `
mkdir -p DATA/state
for entry in DATA/* DATA/.[!.]* DATA/..?*; do
  if [ ! -e "$entry" ] && [ ! -L "$entry" ]; then
    continue
  fi
  name=${entry##*/}
  case "$name" in
    state|helper|helper-staging|certs|auth) continue ;;
  esac
  if [ -e "DATA/state/$name" ] || [ -L "DATA/state/$name" ]; then
    echo "NurProxy agent state migration collision: $name" >&2
    exit 1
  fi
  mv -- "$entry" DATA/state/
done
`

func (h *postinstallHost) downgrade() {
	h.t.Helper()
	if code, out, _ := runStubbed(h.t, h.exec(oldPostinstallMove), stubRun{}); code != 0 {
		h.t.Fatalf("downgrade: exit %d, output:\n%s", code, out)
	}
}

// setAside returns every file below the directories downgrade leftovers go to.
func (h *postinstallHost) setAside() []string {
	h.t.Helper()
	base := filepath.Join(h.root, "var/backups/nurproxy-agent")
	dirs, err := filepath.Glob(filepath.Join(base, "downgrade.*"))
	if err != nil {
		h.t.Fatal(err)
	}
	var files []string
	for _, dir := range dirs {
		if info, err := os.Lstat(dir); err != nil || info.Mode().Perm() != 0o700 {
			h.t.Errorf("%s must be open only to root: %v %v", dir, info, err)
		}
		err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				rel, _ := filepath.Rel(dir, path)
				files = append(files, rel)
			}
			return err
		})
		if err != nil {
			h.t.Fatal(err)
		}
	}
	sort.Strings(files)
	return files
}

// Without named instances a tester can go back and forth between the old and
// the new package. The second downgrade used to end with a collision, and the
// agent stayed stopped.
func TestAgentPostinstallSurvivesRepeatedDowngrades(t *testing.T) {
	for name, setup := range map[string][]string{
		"no instance":                   nil,
		"empty instances of a nightly":  {"instances/"},
		"error pages of the new helper": {"errorpages/a.html"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newPostinstallHost(t)
			h.write("state/agent-id", "state/token")
			for i := range 3 {
				h.write(setup...)
				if code, out, _ := h.run(postinstallRun{}); code != 0 {
					t.Fatalf("upgrade %d: exit %d, output:\n%s", i+1, code, out)
				}
				if got, want := h.entries("state"), "agent-id token"; got != want {
					t.Fatalf("upgrade %d: state/ holds %q, want %q", i+1, got, want)
				}
				h.downgrade()
			}
		})
	}
}

// A downgrade gives a named instance's identity to the default agent's user.
// The next upgrade takes it out of state/ and says where it is. It must not
// put it back: the default agent could have changed the root helper's files.
func TestAgentPostinstallSetsDowngradedInstancesAside(t *testing.T) {
	h := newPostinstallHost(t)
	h.write("state/agent-id", "state/token", "instances/work/state/token", "instances/work/helper/journal", "errorpages/a.html", "state.selfupdate/result.json")
	h.downgrade()
	if got, want := h.entries("state"), "agent-id errorpages instances state.selfupdate token"; got != want {
		t.Fatalf("after the downgrade state/ holds %q, want %q", got, want)
	}
	code, out, calls := h.run(postinstallRun{stubRun: stubRun{active: "nurproxy-agent.service"}})
	if code != 0 {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	assertCallOrder(t, calls, "stop nurproxy-agent.service", "start nurproxy-agent.service")
	if got, want := h.entries("state"), "agent-id token"; got != want {
		t.Errorf("state/ holds %q, want %q", got, want)
	}
	if got, want := h.entries("."), "certs helper helper-staging state"; got != want {
		t.Errorf("data dir holds %q, want %q", got, want)
	}
	want := "errorpages/a.html instances/work/helper/journal instances/work/state/token state.selfupdate/result.json"
	if got := strings.Join(h.setAside(), " "); got != want {
		t.Errorf("set aside %q, want %q", got, want)
	}
	for _, text := range []string{"moved " + filepath.Join(h.data, "state/instances") + " to ", "could read their tokens"} {
		if !strings.Contains(out, text) {
			t.Errorf("output lacks %q:\n%s", text, out)
		}
	}
	// A second round must not collide with the first one's directory.
	h.write("instances/work/state/token")
	h.downgrade()
	if code, out, _ := h.run(postinstallRun{}); code != 0 || len(h.setAside()) != 5 {
		t.Errorf("second round: exit %d, set aside %v, output:\n%s", code, h.setAside(), out)
	}
}

// state/ belongs to the agent, so an entry in it can be a link. The link
// itself is moved; nothing behind it changes owner or place.
func TestAgentPostinstallSetsAsideLinkNotItsTarget(t *testing.T) {
	h := newPostinstallHost(t)
	h.write("state/agent-id")
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, "keep"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(h.data, "state/instances")); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := h.run(postinstallRun{failOn: target}); code != 0 {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(target, "keep")); err != nil {
		t.Error(err)
	}
	if got := strings.Join(h.setAside(), " "); got != "instances" {
		t.Errorf("set aside %q, want the link", got)
	}
}

// When the leftovers cannot be moved, the upgrade ends before it splits the
// default agent's data, so that agent comes back.
func TestAgentPostinstallRestartsAgentWhenLeftoversStay(t *testing.T) {
	h := newPostinstallHost(t)
	h.writeOldAgent()
	h.write("state/instances/work/state/token")
	code, out, calls := h.run(postinstallRun{failOn: "/state/instances", execStart: h.exec(oldExecStart), stubRun: stubRun{active: "nurproxy-agent.service"}})
	if code == 0 {
		t.Fatalf("upgrade hid the failed move:\n%s", out)
	}
	assertCallOrder(t, calls, "stop nurproxy-agent.service", "start nurproxy-agent.service")
	if _, err := os.Stat(filepath.Join(h.data, "token")); err != nil {
		t.Errorf("identity moved although the upgrade ended: %v", err)
	}
}

// Existing instances stay where they are.
func TestAgentPostinstallKeepsInstances(t *testing.T) {
	h := newPostinstallHost(t)
	h.write("state/agent-id", "instances/work/state/token")
	if code, out, _ := h.run(postinstallRun{}); code != 0 {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(h.data, "instances/work/state/token")); err != nil {
		t.Error(err)
	}
}
