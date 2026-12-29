package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// shellFunctions cuts the named function definitions out of a packaged
// maintainer script, so their logic runs without the root-only setup around
// them.
func shellFunctions(t *testing.T, script string, names ...string) string {
	t.Helper()
	return scriptFunctions(t, filepath.Join("..", "..", "..", "deploy", "packaging", script), names...)
}

// scriptFunctions cuts the named function definitions out of the shell
// script at path. Each must start with "name() {" and end with "}" alone on a
// line.
func scriptFunctions(t *testing.T, path string, names ...string) string {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(payload)
	var defs strings.Builder
	for _, name := range names {
		start := strings.Index(text, "\n"+name+"() {\n")
		if start < 0 {
			t.Fatalf("%s has no function %s", path, name)
		}
		end := strings.Index(text[start:], "\n}\n")
		if end < 0 {
			t.Fatalf("%s: function %s is not closed", path, name)
		}
		defs.WriteString(text[start : start+end+3])
	}
	return defs.String()
}

func runShell(t *testing.T, script string, args ...string) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	cmdArgs := append([]string{"-ec", script, "postinst"}, args...)
	out, err := exec.Command(sh, cmdArgs...).CombinedOutput()
	if err != nil {
		t.Fatalf("sh failed: %v\n%s", err, out)
	}
	return string(out)
}

const (
	agentSetupHint      = "Finish setup with:"
	agentUpgradeLine    = "nurproxy-agent upgraded to 0.7.0-rc.2, service restarted."
	configuredAgentEnv  = "NP_FQDN=edge1.example.com\nNP_ORCHESTRATOR=https://np.example.com\n"
	placeholderAgentEnv = "NP_ORCHESTRATOR=https://your-dashboard-url\nNP_FQDN=edge1.example.com\n"
)

func TestAgentPostinstallMessage(t *testing.T) {
	defs := shellFunctions(t, "postinstall-agent.sh", "package_upgrade", "agent_configured", "print_completion_message")
	tests := []struct {
		name      string
		env       string // agent.env content; empty = no file
		version   string
		wasActive string
		args      []string // postinst arguments as dpkg or rpm pass them
		want      string
		notWant   string
	}{
		{name: "deb fresh install", env: placeholderAgentEnv, version: "0.7.0-rc.2", wasActive: "0", args: []string{"configure", ""}, want: agentSetupHint, notWant: "upgraded"},
		{name: "deb fresh install without old-version argument", env: placeholderAgentEnv, version: "0.7.0-rc.2", wasActive: "0", args: []string{"configure"}, want: agentSetupHint},
		{name: "deb upgrade of a configured agent", env: configuredAgentEnv, version: "0.7.0-rc.2", wasActive: "1", args: []string{"configure", "0.7.0~rc.1"}, want: agentUpgradeLine, notWant: agentSetupHint},
		{name: "rpm fresh install", env: placeholderAgentEnv, version: "0.7.0-rc.2", wasActive: "0", args: []string{"1"}, want: agentSetupHint, notWant: "upgraded"},
		{name: "rpm upgrade of a configured agent", env: configuredAgentEnv, version: "0.7.0-rc.2", wasActive: "1", args: []string{"2"}, want: agentUpgradeLine, notWant: agentSetupHint},
		{name: "upgrade never set up keeps the setup hint", env: placeholderAgentEnv, version: "0.7.0-rc.2", wasActive: "0", args: []string{"configure", "0.6.0"}, want: agentSetupHint, notWant: "upgraded"},
		{name: "upgrade without env file keeps the setup hint", version: "0.7.0-rc.2", wasActive: "0", args: []string{"2"}, want: agentSetupHint},
		{name: "upgrade with quoted orchestrator", env: "NP_ORCHESTRATOR=\"https://np.example.com\"\n", version: "0.7.0-rc.2", wasActive: "1", args: []string{"2"}, want: agentUpgradeLine},
		{name: "upgrade with empty orchestrator", env: "NP_ORCHESTRATOR=\n", version: "0.7.0-rc.2", wasActive: "1", args: []string{"2"}, want: agentSetupHint},
		{name: "upgrade of a stopped agent says so", env: configuredAgentEnv, version: "0.7.0-rc.2", wasActive: "0", args: []string{"configure", "0.7.0~rc.1"}, want: "The service was not running", notWant: "restarted"},
		{name: "upgrade with unknown version", env: configuredAgentEnv, wasActive: "1", args: []string{"2"}, want: "nurproxy-agent upgraded, service restarted."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envFile := filepath.Join(t.TempDir(), "agent.env")
			if tt.env != "" {
				if err := os.WriteFile(envFile, []byte(tt.env), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			script := defs + `env_path=$1; version=$2; active=$3; shift 3
print_completion_message "$env_path" "$version" "$active" "$@"
`
			out := runShell(t, script, append([]string{envFile, tt.version, tt.wasActive}, tt.args...)...)
			if !strings.Contains(out, tt.want) {
				t.Errorf("output lacks %q:\n%s", tt.want, out)
			}
			if tt.notWant != "" && strings.Contains(out, tt.notWant) {
				t.Errorf("output contains %q:\n%s", tt.notWant, out)
			}
		})
	}
}

func TestOrchestratorPostinstallMessage(t *testing.T) {
	defs := shellFunctions(t, "postinstall-orchestrator.sh", "package_upgrade", "print_completion_message")
	const started = "nurproxy started. Open the dashboard"
	tests := []struct {
		name       string
		version    string
		hasSystemd string
		args       []string
		want       string // empty = no output at all
	}{
		{name: "deb fresh install", version: "0.7.0-rc.2", hasSystemd: "1", args: []string{"configure", ""}, want: started},
		{name: "deb upgrade", version: "0.7.0-rc.2", hasSystemd: "1", args: []string{"configure", "0.7.0~rc.1"}, want: "nurproxy upgraded to 0.7.0-rc.2, service restarted."},
		{name: "rpm fresh install", version: "0.7.0-rc.2", hasSystemd: "1", args: []string{"1"}, want: started},
		{name: "rpm upgrade", version: "0.7.0-rc.2", hasSystemd: "1", args: []string{"2"}, want: "nurproxy upgraded to 0.7.0-rc.2, service restarted."},
		{name: "no systemd prints nothing", version: "0.7.0-rc.2", hasSystemd: "0", args: []string{"2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := defs + `version=$1; systemd=$2; shift 2
print_completion_message "$version" "$systemd" "$@"
`
			out := runShell(t, script, append([]string{tt.version, tt.hasSystemd}, tt.args...)...)
			if tt.want == "" {
				if out != "" {
					t.Errorf("unexpected output:\n%s", out)
				}
				return
			}
			if !strings.Contains(out, tt.want) {
				t.Errorf("output lacks %q:\n%s", tt.want, out)
			}
			if strings.Contains(out, "upgraded") == strings.Contains(out, started) {
				t.Errorf("output must be either the upgrade or the first-start text:\n%s", out)
			}
		})
	}
}
