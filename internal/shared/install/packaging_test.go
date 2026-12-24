package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The .deb/.rpm packages ship a static systemd unit (deploy/packaging/*.service)
// because nfpm can't run the binary's install subcommand at package-build time.
// These tests pin those files to RenderUnit's output so they can never drift.

func TestPackagedOrchestratorUnitMatchesRenderUnit(t *testing.T) {
	svc := Service{
		Name: "nurproxy", Description: "NurProxy orchestrator",
		BinaryPath: "/usr/bin/nurproxy", User: "root",
		DataDir: "/var/lib/nurproxy", EnvFile: "/etc/nurproxy/nurproxy.env", PrivateData: true,
	}
	assertPackagedUnit(t, "nurproxy.service", svc)
}

func TestOrchestratorPostinstallHardensBeforeStarting(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "packaging", "postinstall-orchestrator.sh")
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	script := string(got)
	command := "/usr/bin/nurproxy permissions --data-dir /var/lib/nurproxy --environment-file /etc/nurproxy/nurproxy.env --systemd-drop-in /etc/systemd/system/nurproxy.service.d/data-dir.conf"
	harden := strings.Index(script, command)
	start := strings.Index(script, "systemctl enable --now nurproxy.service")
	if harden < 0 || start < 0 || harden > start {
		t.Fatalf("postinstall must harden data before service start/restart:\n%s", script)
	}
	lineEnd := strings.IndexByte(script[harden:], '\n')
	if lineEnd < 0 {
		lineEnd = len(script) - harden
	}
	if strings.Contains(script[harden:harden+lineEnd], "|| true") {
		t.Fatal("permission migration failure must propagate")
	}
	if !strings.Contains(script, "--environment-file /etc/nurproxy/nurproxy.env") {
		t.Fatal("postinstall must delegate configured NP_DATA_DIR parsing")
	}
	for _, unsafe := range []string{"sed ", "source ", ". /etc/nurproxy", "eval "} {
		if strings.Contains(script, unsafe) {
			t.Errorf("postinstall parses EnvironmentFile unsafely with %q", unsafe)
		}
	}
	for _, command := range []string{"systemctl daemon-reload || true", "systemctl enable --now nurproxy.service || true", "systemctl try-restart nurproxy.service || true"} {
		if strings.Contains(script, command) {
			t.Errorf("postinstall swallows failure: %s", command)
		}
	}
}

func TestPackagedAgentUnitMatchesRenderUnit(t *testing.T) {
	svc := Service{
		Name: "nurproxy-agent", Description: "NurProxy agent",
		BinaryPath: "/usr/bin/nurproxy-agent", Args: []string{"--data-dir", "/var/lib/nurproxy-agent/state"},
		User: "nurproxy", Group: "nurproxy", SupplementaryGroups: []string{AgentLockGroup}, DataDir: "/var/lib/nurproxy-agent/state", EnvFile: "/etc/nurproxy-agent/agent.env",
		AfterUnits:   []string{"nurproxy-agent-helper.socket"},
		WantsUnits:   []string{"nurproxy-agent-helper.socket"},
		WritePaths:   []string{"/var/lib/nurproxy-agent/helper-staging", "-" + AgentLockDir},
		Capabilities: AgentCapabilities,
	}
	assertPackagedUnit(t, "nurproxy-agent.service", svc)
}

func TestPackagedRootHelperUnitsMatchTrustedRenderers(t *testing.T) {
	root := filepath.Join("..", "..", "..", "deploy", "packaging")
	checks := map[string]string{
		"nurproxy-agent-helper.service": RenderRootHelperUnit("/usr/bin/nurproxy-agent"),
		"nurproxy-agent-helper.socket":  RenderRootHelperSocket(),
	}
	for name, want := range checks {
		got, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("reading packaged %s: %v", name, err)
		}
		if string(got) != want {
			t.Errorf("packaged %s drifted from its renderer\n--- packaged ---\n%s\n--- rendered ---\n%s", name, got, want)
		}
	}
}

func TestAgentPostinstallCreatesUnprivilegedBoundaryBeforeRestart(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "packaging", "postinstall-agent.sh")
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	script := string(payload)
	// The systemctl calls live in shell functions defined at the top
	// (instance_units_test.go runs them); the main flow calls them in order.
	ordered := []string{
		"\n  stop_agent_units\nfi\n",
		"useradd --system",
		"disable_legacy_dropin /etc/systemd/system/nurproxy-agent.service.d/10-cap-chown.conf 71c1b1e52be6db3695cae1bdd93d4099b5f6ef47ef8334e4d1b333729ff2e9e7",
		"install -d -o root -g nurproxy -m 0770 /var/lib/nurproxy-agent/helper-staging",
		"install -d -o root -g root -m 0700 /var/lib/nurproxy-agent/helper",
		"  install -d -o root -g root -m 0755 /var/lib/nurproxy-agent/instances\n  secure_instance_roots /var/lib/nurproxy-agent/instances\n",
		"\n  refresh_and_start_units\nfi\n",
	}
	last := -1
	for _, needle := range ordered {
		index := strings.Index(script, needle)
		if index < 0 || index <= last {
			t.Fatalf("postinstall missing ordered boundary step %q:\n%s", needle, script)
		}
		last = index
	}
	for _, forbidden := range []string{"chown -R", "chmod -R", "systemctl enable --now nurproxy-agent-helper.socket || true"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("postinstall contains unsafe or swallowed boundary step %q", forbidden)
		}
	}
	for _, expected := range []string{
		"actual_digest=$(sha256sum \"$legacy_path\" | awk '{print $1}')",
		"NurProxy refuses modified operator drop-in",
		"mv -- \"$legacy_path\" \"$backup_path\"",
	} {
		if !strings.Contains(script, expected) {
			t.Errorf("postinstall does not preserve the legacy drop-in trust boundary %q", expected)
		}
	}
	if strings.Contains(script, "rm -f /etc/systemd/system/nurproxy-agent.service.d") || strings.Contains(script, "rm -rf /etc/systemd/system/nurproxy-agent.service.d") {
		t.Fatal("postinstall must not broadly delete operator drop-ins")
	}
}

func assertPackagedUnit(t *testing.T, file string, svc Service) {
	t.Helper()
	path := filepath.Join("..", "..", "..", "deploy", "packaging", file)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading packaged unit %s: %v", path, err)
	}
	if want := RenderUnit(svc); string(got) != want {
		t.Errorf("packaged %s drifted from RenderUnit — regenerate it.\n--- packaged ---\n%s\n--- RenderUnit ---\n%s", file, got, want)
	}
}

// The agents lock the config dir they manage in AgentLockDir; every package
// must create it (root:nurproxy-locks, setgid + sticky) and the postinstall
// must create it right away, after the group exists.
func TestAgentLockDirShipsInEveryPackage(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	tmpfiles, err := os.ReadFile(filepath.Join(root, "deploy", "packaging", "nurproxy-agent.tmpfiles"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tmpfiles), "\nd "+AgentLockDir+" 3770 root "+AgentLockGroup+" -\n") {
		t.Errorf("tmpfiles entry does not create %s as root:%s 3770:\n%s", AgentLockDir, AgentLockGroup, tmpfiles)
	}
	goreleaser, err := os.ReadFile(filepath.Join(root, ".goreleaser.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"      - src: deploy/packaging/nurproxy-agent.tmpfiles\n        strip_parent: true\n",
		"      - src: deploy/packaging/nurproxy-agent.tmpfiles\n        dst: /usr/lib/tmpfiles.d/nurproxy-agent.conf\n",
		`install -Dm644 "./nurproxy-agent.tmpfiles" "${pkgdir}/usr/lib/tmpfiles.d/nurproxy-agent.conf"`,
	} {
		if !strings.Contains(string(goreleaser), want) {
			t.Errorf(".goreleaser.yml does not ship the tmpfiles entry: %q", want)
		}
	}
	// The units do not start without the group, and only the deb/rpm
	// postinstall runs groupadd: sysusers.d creates it everywhere else.
	sysusers, err := os.ReadFile(filepath.Join(root, "deploy", "packaging", "nurproxy-agent.sysusers"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sysusers), "\ng "+AgentLockGroup+" - -\n") {
		t.Errorf("sysusers entry does not create the group %s:\n%s", AgentLockGroup, sysusers)
	}
	for _, want := range []string{
		"      - src: deploy/packaging/nurproxy-agent.sysusers\n        strip_parent: true\n",
		"      - src: deploy/packaging/nurproxy-agent.sysusers\n        dst: /usr/lib/sysusers.d/nurproxy-agent.conf\n",
		`install -Dm644 "./nurproxy-agent.sysusers" "${pkgdir}/usr/lib/sysusers.d/nurproxy-agent.conf"`,
	} {
		if !strings.Contains(string(goreleaser), want) {
			t.Errorf(".goreleaser.yml does not ship the sysusers entry: %q", want)
		}
	}
	post, err := os.ReadFile(filepath.Join(root, "deploy", "packaging", "postinstall-agent.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(post)
	group := strings.Index(script, "groupadd --system "+AgentLockGroup+"\n")
	create := strings.Index(script, "systemd-tmpfiles --create /usr/lib/tmpfiles.d/nurproxy-agent.conf ||")
	restart := strings.Index(script, "\n  refresh_and_start_units\nfi\n")
	if group < 0 || create < group || restart < create {
		t.Error("postinstall must create the group " + AgentLockGroup + ", then the lock dir, before any agent unit starts, and must not abort when tmpfiles fails")
	}
	for _, unit := range []string{"nurproxy-agent.service", "nurproxy-agent@.service"} {
		payload, err := os.ReadFile(filepath.Join(root, "deploy", "packaging", unit))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(payload), " -"+AgentLockDir+"\n") {
			t.Errorf("%s does not make %s writable", unit, AgentLockDir)
		}
	}
}

// The group nurproxy opens the default agent's root helper socket, agent.env
// and helper-staging. No named instance unit, packaged or rendered, may hand
// it to an instance, neither as Group= nor as a supplementary group; the
// agent units get the lock dir through AgentLockGroup instead.
func TestNoInstanceUnitGetsTheDefaultAgentGroup(t *testing.T) {
	root := filepath.Join("..", "..", "..", "deploy", "packaging")
	units := map[string]string{}
	for name, render := range instanceTemplateUnits {
		units["rendered "+name] = render()
		payload, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		units["packaged "+name] = string(payload)
	}
	for label, unit := range units {
		for _, line := range strings.Split(unit, "\n") {
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch key {
			case "Group", "SupplementaryGroups", "SocketGroup":
				for _, group := range strings.Fields(value) {
					if group == "nurproxy" {
						t.Errorf("%s gives the instance the group nurproxy: %q", label, line)
					}
				}
			}
		}
	}
	for _, name := range []string{"nurproxy-agent.service", "nurproxy-agent@.service"} {
		payload, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(payload), "\nSupplementaryGroups="+AgentLockGroup+"\n") {
			t.Errorf("%s lacks SupplementaryGroups=%s", name, AgentLockGroup)
		}
	}
}
