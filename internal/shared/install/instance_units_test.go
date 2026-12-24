package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
)

var instanceTemplateUnits = map[string]func() string{
	"nurproxy-agent@.service":        func() string { return RenderUnit(AgentTemplateService("/usr/bin/nurproxy-agent")) },
	"nurproxy-agent-helper@.service": func() string { return RenderRootHelperTemplateUnit("/usr/bin/nurproxy-agent") },
	"nurproxy-agent-helper@.socket":  RenderRootHelperTemplateSocket,
}

func TestPackagedInstanceTemplateUnitsMatchRenderers(t *testing.T) {
	root := filepath.Join("..", "..", "..", "deploy", "packaging")
	for name, render := range instanceTemplateUnits {
		got, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("reading packaged %s: %v", name, err)
		}
		if want := render(); string(got) != want {
			t.Errorf("packaged %s drifted from its renderer\n--- packaged ---\n%s\n--- rendered ---\n%s", name, got, want)
		}
	}
}

// TestSystemdInstanceTemplatesUseInstancePaths instantiates the template units
// the way systemd does (%i = the instance name) and checks every path, unit
// and user against instance.For, which the agent and the root helper use.
func TestSystemdInstanceTemplatesUseInstancePaths(t *testing.T) {
	const name = "edge-2"
	paths := instance.For(name)
	instantiate := func(unit string) string { return strings.ReplaceAll(unit, "%i", name) }

	agent := instantiate(instanceTemplateUnits["nurproxy-agent@.service"]())
	helperUnit := instantiate(instanceTemplateUnits["nurproxy-agent-helper@.service"]())
	socket := instantiate(instanceTemplateUnits["nurproxy-agent-helper@.socket"]())

	expect := func(unit, label string, lines ...string) {
		t.Helper()
		have := map[string]bool{}
		for _, line := range strings.Split(unit, "\n") {
			have[line] = true
		}
		for _, line := range lines {
			if !have[line] {
				t.Errorf("%s lacks the line %q:\n%s", label, line, unit)
			}
		}
	}
	expect(agent, paths.AgentUnit,
		"User=nurproxy-"+name,
		"Group=nurproxy-"+name,
		"SupplementaryGroups="+AgentLockGroup,
		"EnvironmentFile="+paths.EnvFile,
		"Environment=NP_INSTANCE="+name,
		"ExecStart=/usr/bin/nurproxy-agent --instance "+name+" --data-dir "+paths.DataDir,
		"ReadWritePaths="+paths.DataDir,
		"ReadWritePaths=-"+paths.HelperStagingDir+" -"+AgentLockDir,
		"After=network-online.target "+paths.HelperSocketUnit,
		"Wants=network-online.target "+paths.HelperSocketUnit,
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
	)
	expect(helperUnit, paths.HelperServiceUnit,
		"ExecStart=/usr/bin/nurproxy-agent root-helper --instance "+name,
		"Requires="+paths.HelperSocketUnit,
		"After="+paths.HelperSocketUnit,
		"User=root",
		"NoNewPrivileges=true",
	)
	expect(socket, paths.HelperSocketUnit,
		"ListenSequentialPacket="+paths.HelperSocket,
		"FileDescriptorName=nurproxy-agent-helper-"+name,
		"SocketUser=nurproxy-"+name,
		"SocketGroup=nurproxy-"+name,
		"SocketMode=0660",
		"Service="+paths.HelperServiceUnit,
		"Before="+paths.AgentUnit,
	)
	for _, unit := range []string{agent, helperUnit, socket} {
		for _, defaultPath := range []string{"/var/lib/nurproxy-agent/state", "/var/lib/nurproxy-agent/helper-staging", "helper.sock", "/etc/nurproxy-agent/agent.env", "User=nurproxy\n"} {
			if strings.Contains(unit, defaultPath) {
				t.Errorf("instance unit refers to the default instance's %q:\n%s", defaultPath, unit)
			}
		}
	}
}

// TestSystemdAgentUnitHardeningMatchesTemplate keeps the template agent unit
// as hardened as the default one: the two may differ only in lines that
// carry the instance.
func TestSystemdAgentUnitHardeningMatchesTemplate(t *testing.T) {
	read := func(name string) []string {
		payload, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "packaging", name))
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, line := range strings.Split(string(payload), "\n") {
			if !strings.Contains(line, "%i") && !strings.Contains(line, "nurproxy-agent-helper") &&
				!strings.HasPrefix(line, "User=") && !strings.HasPrefix(line, "Group=") &&
				!strings.HasPrefix(line, "EnvironmentFile=") && !strings.HasPrefix(line, "ExecStart=") &&
				!strings.HasPrefix(line, "Description=") && !strings.HasPrefix(line, "ReadWritePaths=") {
				lines = append(lines, line)
			}
		}
		return lines
	}
	def, tmpl := read("nurproxy-agent.service"), read("nurproxy-agent@.service")
	if strings.Join(def, "\n") != strings.Join(tmpl, "\n") {
		t.Errorf("template agent unit hardening differs from the default unit\n--- default ---\n%s\n--- template ---\n%s", strings.Join(def, "\n"), strings.Join(tmpl, "\n"))
	}
}

func TestPackagedInstanceTemplateUnitsShipInEveryPackage(t *testing.T) {
	payload, err := os.ReadFile(filepath.Join("..", "..", "..", ".goreleaser.yml"))
	if err != nil {
		t.Fatal(err)
	}
	config := string(payload)
	for name := range instanceTemplateUnits {
		for _, want := range []string{
			// release archive
			"      - src: deploy/packaging/" + name + "\n        strip_parent: true\n",
			// deb and rpm
			"      - src: deploy/packaging/" + name + "\n        dst: /usr/lib/systemd/system/" + name + "\n",
			// AUR
			`install -Dm644 "./` + name + `" "${pkgdir}/usr/lib/systemd/system/` + name + `"`,
		} {
			if !strings.Contains(config, want) {
				t.Errorf(".goreleaser.yml does not ship %s: missing\n%s", name, want)
			}
		}
	}
}

// stubSystemd puts a fake systemctl and a fake agent binary in front of PATH.
// systemctl logs each call to the returned log file and answers:
//   - list-units / list-unit-files: the lines in STUB_UNITS whose unit name
//     matches one of the glob arguments (and, with --state=active, is listed
//     in STUB_ACTIVE);
//   - show -p ActiveState --value UNIT: active when UNIT is in STUB_ACTIVE,
//     activating when in STUB_RESTARTING, inactive once it was stopped, and
//     deactivating for good when in STUB_STUCK;
//   - show -p ExecStart --value UNIT: STUB_EXEC_START;
//   - is-enabled --quiet UNIT: 1 when UNIT is in STUB_DISABLED;
//   - start UNIT: 1 when UNIT is in STUB_FAIL_START;
//   - everything else: 0.
//
// The agent binary exits with STUB_REFRESH_RC.
func stubSystemd(t *testing.T) (bin, log string) {
	t.Helper()
	dir := t.TempDir()
	bin = filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	log = filepath.Join(dir, "systemctl.log")
	systemctl := `#!/bin/sh
printf '%s\n' "$*" >> "$STUB_LOG"
in_list() { case " $2 " in *" $1 "*) return 0 ;; esac; return 1; }
case "$1" in
  list-units|list-unit-files)
    for unit in $STUB_UNITS; do
      for arg in "$@"; do
        case "$arg" in -*|list-units|list-unit-files) continue ;; esac
        # shellcheck disable=SC2254
        case "$unit" in
          $arg)
            printf '%s loaded stub stub stub\n' "$unit"
            ;;
        esac
      done
    done
    ;;
  show)
    if [ "$3" = ExecStart ]; then echo "$STUB_EXEC_START"; exit 0; fi
    state=inactive
    if in_list "$5" "$STUB_ACTIVE"; then state=active; fi
    if in_list "$5" "$STUB_RESTARTING"; then state=activating; fi
    if grep -qx "stop $5" "$STUB_LOG"; then state=inactive; fi
    if in_list "$5" "$STUB_STUCK"; then state=deactivating; fi
    echo "$state"
    ;;
  is-enabled)
    if in_list "$3" "$STUB_DISABLED"; then exit 1; fi
    ;;
  start)
    if in_list "$2" "$STUB_FAIL_START"; then exit 1; fi
    ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(systemctl), 0o755); err != nil {
		t.Fatal(err)
	}
	agent := "#!/bin/sh\nprintf 'agent %s\\n' \"$*\" >> \"$STUB_LOG\"\nexit \"${STUB_REFRESH_RC:-0}\"\n"
	if err := os.WriteFile(filepath.Join(bin, "nurproxy-agent"), []byte(agent), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, log
}

type stubRun struct {
	units, active, failStart string
	restarting, stuck        string
	disabled                 string
	refreshRC                string
}

// runStubbed runs script under sh -e with the systemd stubs and returns its
// exit code, its output and the logged calls.
func runStubbed(t *testing.T, script string, stub stubRun, args ...string) (int, string, []string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin, log := stubSystemd(t)
	cmd := exec.Command(sh, append([]string{"-ec", script, "maintscript"}, args...)...)
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_LOG="+log,
		"STUB_UNITS="+stub.units,
		"STUB_ACTIVE="+stub.active,
		"STUB_FAIL_START="+stub.failStart,
		"STUB_RESTARTING="+stub.restarting,
		"STUB_STUCK="+stub.stuck,
		"STUB_DISABLED="+stub.disabled,
		"STUB_REFRESH_RC="+stub.refreshRC,
		"STUB_BIN="+bin,
	)
	out, err := cmd.CombinedOutput()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	payload, readErr := os.ReadFile(log)
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	var calls []string
	for _, line := range strings.Split(strings.TrimSpace(string(payload)), "\n") {
		if line != "" {
			calls = append(calls, line)
		}
	}
	return code, string(out), calls
}

// assertCallOrder checks that each wanted call appears in calls, in order.
func assertCallOrder(t *testing.T, calls []string, want ...string) {
	t.Helper()
	next := 0
	for _, call := range calls {
		if next < len(want) && call == want[next] {
			next++
		}
	}
	if next < len(want) {
		t.Errorf("call %q missing or out of order; calls:\n%s", want[next], strings.Join(calls, "\n"))
	}
}

func assertNoCall(t *testing.T, calls []string, unwanted string) {
	t.Helper()
	for _, call := range calls {
		if strings.Contains(call, unwanted) {
			t.Errorf("unexpected call %q; calls:\n%s", call, strings.Join(calls, "\n"))
		}
	}
}

var agentUnitFunctions = []string{
	"is_instance_unit", "loaded_instance_units", "unit_up", "in_list", "save_pending_units", "still_wanted",
	"stop_agent_units", "start_unit", "refresh_and_start_units",
}

const postinstallUnitsDriver = `agent_binary=$STUB_BIN/nurproxy-agent
pending_units_file=$STUB_BIN/pending
stop_agent_units
echo "between"
refresh_and_start_units
echo "units_failed=$units_failed"
`

const stubInstanceUnits = "nurproxy-agent.service nurproxy-agent-helper.service nurproxy-agent-helper.socket " +
	"nurproxy-agent@work.service nurproxy-agent@edge-2.service nurproxy-agent@idle.service " +
	"nurproxy-agent-helper@work.socket nurproxy-agent-helper@work.service nurproxy-agent-helper@idle.socket"

func TestAgentPostinstallRestartsRememberedInstanceUnits(t *testing.T) {
	defs := shellFunctions(t, "postinstall-agent.sh", agentUnitFunctions...)
	code, out, calls := runStubbed(t, defs+postinstallUnitsDriver, stubRun{
		units:  stubInstanceUnits,
		active: "nurproxy-agent.service nurproxy-agent-helper.socket nurproxy-agent@work.service nurproxy-agent@edge-2.service nurproxy-agent-helper@work.socket nurproxy-agent-helper@work.service",
	})
	if code != 0 || !strings.Contains(out, "units_failed=0") {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	assertCallOrder(t, calls,
		"stop nurproxy-agent.service",
		"stop nurproxy-agent@work.service",
		"stop nurproxy-agent@edge-2.service",
		"stop nurproxy-agent-helper.socket",
		"stop nurproxy-agent-helper@work.socket",
		"stop nurproxy-agent-helper.service",
		"stop nurproxy-agent-helper@work.service",
		"agent helper-refresh-build",
		"daemon-reload",
		"reset-failed nurproxy-agent-helper@*.service nurproxy-agent-helper@*.socket nurproxy-agent@*.service",
		"enable --now nurproxy-agent-helper.socket",
		"start nurproxy-agent-helper@work.socket",
		"start nurproxy-agent.service",
		"start nurproxy-agent@work.service",
		"start nurproxy-agent@edge-2.service",
	)
	assertNoCall(t, calls, "start nurproxy-agent@idle")
	assertNoCall(t, calls, "start nurproxy-agent-helper@idle")
	assertNoCall(t, calls, "start nurproxy-agent-helper@work.service")
}

// An agent that waits for its automatic restart is not "active", but would
// come back in the middle of the upgrade: it is stopped and started again.
func TestAgentPostinstallStopsRestartingUnits(t *testing.T) {
	defs := shellFunctions(t, "postinstall-agent.sh", agentUnitFunctions...)
	code, out, calls := runStubbed(t, defs+postinstallUnitsDriver, stubRun{
		units:      stubInstanceUnits,
		restarting: "nurproxy-agent.service nurproxy-agent@work.service",
	})
	if code != 0 {
		t.Fatalf("exit %d, output:\n%s", code, out)
	}
	assertCallOrder(t, calls,
		"stop nurproxy-agent.service", "stop nurproxy-agent@work.service", "agent helper-refresh-build",
		"start nurproxy-agent.service", "start nurproxy-agent@work.service")
}

func TestAgentPostinstallEndsWhenAUnitStaysUp(t *testing.T) {
	defs := shellFunctions(t, "postinstall-agent.sh", agentUnitFunctions...)
	code, out, calls := runStubbed(t, defs+postinstallUnitsDriver, stubRun{
		units: stubInstanceUnits, active: "nurproxy-agent.service", stuck: "nurproxy-agent@work.service",
	})
	if code != 1 || !strings.Contains(out, "cannot stop nurproxy-agent@work.service") || strings.Contains(out, "between") {
		t.Fatalf("exit %d, want 1 before anything else runs; output:\n%s", code, out)
	}
	assertNoCall(t, calls, "agent helper-refresh-build")
}

// TestAgentPostinstallRefreshFailureStillStartsUnits covers KN-6120: one
// broken instance makes helper-refresh-build exit non-zero, which must not
// leave the default agent or the other instances stopped.
func TestAgentPostinstallRefreshFailureStillStartsUnits(t *testing.T) {
	defs := shellFunctions(t, "postinstall-agent.sh", agentUnitFunctions...)
	code, out, calls := runStubbed(t, defs+postinstallUnitsDriver, stubRun{
		units:     stubInstanceUnits,
		active:    "nurproxy-agent.service nurproxy-agent@work.service nurproxy-agent@edge-2.service",
		failStart: "nurproxy-agent@edge-2.service",
		refreshRC: "1",
	})
	if code != 0 || !strings.Contains(out, "units_failed=1") {
		t.Fatalf("refresh failure must be recorded, not abort: exit %d, output:\n%s", code, out)
	}
	assertCallOrder(t, calls,
		"agent helper-refresh-build",
		"daemon-reload",
		"enable --now nurproxy-agent-helper.socket",
		"start nurproxy-agent.service",
		"start nurproxy-agent@work.service",
		"start nurproxy-agent@edge-2.service",
	)
}

func TestAgentPostinstallIgnoresForeignUnitNames(t *testing.T) {
	defs := shellFunctions(t, "postinstall-agent.sh", "is_instance_unit", "loaded_instance_units")
	_, out, _ := runStubbed(t, defs+`loaded_instance_units 'nurproxy-agent@*.service'`, stubRun{
		units:  "nurproxy-agent@good.service nurproxy-agent@Bad.service nurproxy-agent@a.b.service nurproxy-agent@.service",
		active: "nurproxy-agent@good.service nurproxy-agent@Bad.service nurproxy-agent@a.b.service nurproxy-agent@.service",
	})
	if strings.TrimSpace(out) != "nurproxy-agent@good.service" {
		t.Errorf("loaded_instance_units printed\n%s\nwant only nurproxy-agent@good.service", out)
	}
}

func TestAgentPostinstallExitsNonZeroAfterStartingOnUnitFailure(t *testing.T) {
	payload, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "packaging", "postinstall-agent.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(payload)
	refresh := strings.Index(script, "\n  refresh_and_start_units\nfi\n")
	message := strings.Index(script, "\nprint_completion_message /etc/nurproxy-agent/agent.env")
	failure := strings.Index(script, "\nif [ \"$units_failed\" -eq 1 ]; then\n")
	if refresh < 0 || message < 0 || failure < 0 || refresh > message || message > failure ||
		!strings.Contains(script[failure:], "exit 1") {
		t.Fatalf("postinstall must start the units, print its message and only then exit non-zero on a failure:\n%s", script)
	}
	if strings.Contains(script, "\n  /usr/bin/nurproxy-agent helper-refresh-build\n") {
		t.Error("postinstall runs helper-refresh-build under set -e (KN-6120)")
	}
}

// TestAgentPostinstallSecuresInstanceRoots covers KN-6118: instances/NAME
// must end up owned by root and not group- or world-writable, so the agent
// cannot swap the root helper's directories in it. The group is kept, so a
// root:nurproxy-NAME 0710 layout still lets the agent reach state/.
func TestAgentPostinstallSecuresInstanceRoots(t *testing.T) {
	defs := shellFunctions(t, "postinstall-agent.sh", "secure_instance_roots")
	base := filepath.Join(t.TempDir(), "instances")
	for _, dir := range []string{"work", "open", "grp"} {
		if err := os.MkdirAll(filepath.Join(base, dir, "state"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(base, "open"), 0o777); err != nil {
		t.Fatal(err)
	}
	// A group-only traverse layout loses group write but keeps traverse.
	if err := os.Chmod(filepath.Join(base, "grp"), 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(base, "open", "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o777); err != nil {
		t.Fatal(err)
	}

	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin := t.TempDir()
	chownLog := filepath.Join(t.TempDir(), "chown.log")
	if err := os.WriteFile(filepath.Join(bin, "chown"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \""+chownLog+"\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, "-ec", defs+`secure_instance_roots "$1"`, "postinst", base)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("secure_instance_roots: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "non-directory instance entry alone: "+filepath.Join(base, "link")) {
		t.Errorf("symlinked instance entry not reported:\n%s", out)
	}

	chowned, err := os.ReadFile(chownLog)
	if err != nil {
		t.Fatal(err)
	}
	wantChown := "-h root " + filepath.Join(base, "grp") + "\n-h root " + filepath.Join(base, "open") + "\n-h root " + filepath.Join(base, "work") + "\n"
	if string(chowned) != wantChown {
		t.Errorf("chown calls:\n%s\nwant:\n%s", chowned, wantChown)
	}
	for dir, want := range map[string]os.FileMode{"open": 0o755, "work": 0o755, "grp": 0o750, "open/state": 0o700} {
		info, err := os.Stat(filepath.Join(base, dir))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s has mode %o, want %o", dir, info.Mode().Perm(), want)
		}
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o777 {
		t.Errorf("symlink target was changed: %v %v", info.Mode(), err)
	}
}

func TestAgentPreremoveDisablesInstanceUnits(t *testing.T) {
	payload, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "packaging", "preremove-agent.sh"))
	if err != nil {
		t.Fatal(err)
	}
	stub := stubRun{units: stubInstanceUnits + " nurproxy-agent@.service nurproxy-agent@Evil.service"}
	for _, arg := range []string{"remove", "0"} {
		code, out, calls := runStubbed(t, string(payload), stub, arg)
		if code != 0 {
			t.Fatalf("preremove %s: exit %d\n%s", arg, code, out)
		}
		assertCallOrder(t, calls,
			"--no-reload disable --now nurproxy-agent.service",
			"--no-reload disable --now nurproxy-agent-helper.socket",
			"--no-reload stop nurproxy-agent-helper.service",
			"--no-reload disable --now nurproxy-agent@edge-2.service",
			"--no-reload disable --now nurproxy-agent@idle.service",
			"--no-reload disable --now nurproxy-agent@work.service",
			"--no-reload disable --now nurproxy-agent-helper@idle.socket",
			"--no-reload disable --now nurproxy-agent-helper@work.socket",
			"--no-reload stop nurproxy-agent-helper@work.service",
		)
		assertNoCall(t, calls, "nurproxy-agent@.service")
		assertNoCall(t, calls, "Evil")
	}
	for _, arg := range []string{"upgrade", "1"} {
		code, out, calls := runStubbed(t, string(payload), stub, arg)
		if code != 0 || len(calls) != 0 {
			t.Errorf("preremove %s must leave units alone: exit %d, calls %v\n%s", arg, code, calls, out)
		}
	}
}

// Old layouts let the agent user own /var/lib/nurproxy-agent. A link it left
// there must stop the upgrade before root changes anything behind it.
func TestAgentPostinstallRefusesLinkedDirectories(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	defs := shellFunctions(t, "postinstall-agent.sh", "refuse_linked_dirs", "secure_instance_roots")
	run := func(snippet, dir string) (string, error) {
		out, err := exec.Command(sh, "-ec", defs+snippet, "postinst", dir).CombinedOutput()
		return string(out), err
	}
	names := []string{"state", "helper", "helper-staging", "certs", "auth", "errorpages", "instances"}

	clean := t.TempDir()
	if out, err := run(`refuse_linked_dirs "$1"`, clean); err != nil {
		t.Fatalf("empty directory refused: %v\n%s", err, out)
	}
	for _, name := range names {
		if err := os.Mkdir(filepath.Join(clean, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := run(`refuse_linked_dirs "$1"`, clean); err != nil {
		t.Fatalf("real directories refused: %v\n%s", err, out)
	}

	for _, name := range names {
		for kind, plant := range map[string]func(path string) error{
			"link":          func(path string) error { return os.Symlink(t.TempDir(), path) },
			"dangling link": func(path string) error { return os.Symlink("/nonexistent/target", path) },
			"file":          func(path string) error { return os.WriteFile(path, nil, 0o644) },
		} {
			dir := t.TempDir()
			if err := plant(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			if out, err := run(`refuse_linked_dirs "$1"`, dir); err == nil || !strings.Contains(out, filepath.Join(dir, name)) {
				t.Errorf("%s as %s: err = %v, output %q; want a refusal naming it", name, kind, err, out)
			}
		}
	}

	link := filepath.Join(t.TempDir(), "instances")
	if err := os.Symlink(clean, link); err != nil {
		t.Fatal(err)
	}
	if out, err := run(`secure_instance_roots "$1"`, link); err == nil {
		t.Errorf("secure_instance_roots followed a link: %s", out)
	}

	script, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "packaging", "postinstall-agent.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// Own and check before the units stop (a refusal keeps the agent running)
	// and again before anything below the directory is touched.
	rest := string(script)
	for _, step := range []string{
		"\ninstall -d -o root -g root -m 0755 /var/lib/nurproxy-agent\n",
		"refuse_linked_dirs /var/lib/nurproxy-agent\n",
		"\n  stop_agent_units\n",
		"\ninstall -d -o root -g root -m 0755 /var/lib/nurproxy-agent\n",
		"refuse_linked_dirs /var/lib/nurproxy-agent\n",
		"\ninstall -d -o nurproxy -g nurproxy -m 0700 /var/lib/nurproxy-agent/state\n",
	} {
		at := strings.Index(rest, step)
		if at < 0 {
			t.Fatalf("postinstall step %q missing or out of order", step)
		}
		rest = rest[at+len(step):]
	}
}

// AgentLockGroup is a supplementary group of every agent unit. An instance
// whose own user or group (nurproxy-%i) were that group would hand every
// agent its helper-staging, include dirs and helper socket, so no valid
// instance name may map onto it.
func TestNoInstanceMapsToTheLockGroup(t *testing.T) {
	unit := AgentTemplateService("/usr/bin/nurproxy-agent")
	for _, pattern := range []string{unit.User, unit.Group} {
		prefix, suffix, ok := strings.Cut(pattern, "%i")
		if !ok {
			t.Fatalf("template user/group %q has no %%i", pattern)
		}
		if !strings.HasPrefix(AgentLockGroup, prefix) || !strings.HasSuffix(AgentLockGroup, suffix) {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(AgentLockGroup, prefix), suffix)
		if instance.Validate(name) == nil && !instance.IsDefault(name) {
			t.Errorf("instance %q is valid and its unit would run as %s, the lock group", name, AgentLockGroup)
		}
	}
}
