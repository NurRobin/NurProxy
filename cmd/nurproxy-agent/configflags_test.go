package main

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
)

// clearAgentEnv blanks every NP_* variable Load reads, so the host
// environment cannot leak into a case.
func clearAgentEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"NP_ORCHESTRATOR", "NP_FQDN", "NP_INSTANCE", "NP_DATA_DIR", "NP_API_PORT", "NP_API_BIND",
		"NP_CADDY_ADMIN_PORT", "NP_CADDY_HTTP_PORT", "NP_CADDY_HTTPS_PORT", "NP_CADDY_LISTEN_HOST", "NP_CADDY_BINARY",
		"NP_PROXY_MODE", "NP_PROXY_TYPE", "NP_PROXY_BINARY", "NP_PROXY_CONFIG_DIR",
		"NP_PROXY_RELOAD_CMD", "NP_PROXY_TEST_CMD", "NP_PROXY_LOG_PATHS", "NP_PROXY_SERVICE",
		"NP_CLOUDFLARED_BINARY", "NP_DRY_RUN",
	} {
		t.Setenv(key, "")
	}
}

// loadWithArgs runs the daemon's real flag definitions over args and resolves
// the configuration the way main does.
func loadWithArgs(t *testing.T, args ...string) *agentconfig.Config {
	t.Helper()
	fs := flag.NewFlagSet("nurproxy-agent", flag.ContinueOnError)
	registerAgentFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("parse %v: %v", args, err)
	}
	cfg, err := agentconfig.Load(configFlags(fs))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return cfg
}

// TestFlagDefaultsDoNotOverrideEnvOrFile is the regression for KN-5829: a flag
// with a non-zero default (api-port 8780, caddy-admin-port 2019, data-dir) used
// to win over NP_* env and agent.yaml even when nobody passed it.
func TestFlagDefaultsDoNotOverrideEnvOrFile(t *testing.T) {
	type source int
	const (
		fromEnv source = iota
		fromFile
	)
	for _, tc := range []struct {
		name    string
		env     string // NP_* key
		yaml    string // agent.yaml line
		value   string
		flag    string // flag with a default, not passed in the first run
		flagVal string
		get     func(*agentconfig.Config) any
		want    any
		flagged any
	}{
		{name: "api port", env: "NP_API_PORT", yaml: "api_port: 8781", value: "8781", flag: "api-port", flagVal: "8782",
			get: func(c *agentconfig.Config) any { return c.APIPort }, want: 8781, flagged: 8782},
		{name: "caddy admin port", env: "NP_CADDY_ADMIN_PORT", yaml: "caddy_admin_port: 2020", value: "2020", flag: "caddy-admin-port", flagVal: "2021",
			get: func(c *agentconfig.Config) any { return c.CaddyAdminPort }, want: 2020, flagged: 2021},
		{name: "api bind", env: "NP_API_BIND", yaml: "api_bind: 127.0.0.2", value: "127.0.0.2", flag: "api-bind", flagVal: "127.0.0.3",
			get: func(c *agentconfig.Config) any { return c.APIBind }, want: "127.0.0.2", flagged: "127.0.0.3"},
		{name: "caddy http port", env: "NP_CADDY_HTTP_PORT", yaml: "caddy_http_port: 18080", value: "18080", flag: "caddy-http-port", flagVal: "18081",
			get: func(c *agentconfig.Config) any { return c.CaddyHTTPPort }, want: 18080, flagged: 18081},
		{name: "proxy config dir", env: "NP_PROXY_CONFIG_DIR", yaml: "proxy_config_dir: /etc/nginx/a", value: "/etc/nginx/a", flag: "proxy-config-dir", flagVal: "/etc/nginx/b",
			get: func(c *agentconfig.Config) any { return c.ProxyConfigDir }, want: "/etc/nginx/a", flagged: "/etc/nginx/b"},
	} {
		for _, src := range []source{fromEnv, fromFile} {
			label := tc.name + "/env"
			if src == fromFile {
				label = tc.name + "/agent.yaml"
			}
			t.Run(label, func(t *testing.T) {
				clearAgentEnv(t)
				dir := t.TempDir()
				base := []string{"-orchestrator", "http://orch:8080", "-fqdn", "edge.example.com", "-data-dir", dir}
				if src == fromEnv {
					t.Setenv(tc.env, tc.value)
				} else if err := os.WriteFile(filepath.Join(dir, "agent.yaml"), []byte(tc.yaml+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}

				if got := tc.get(loadWithArgs(t, base...)); !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("without -%s: got %v, want %v from %s", tc.flag, got, tc.want, label)
				}
				withFlag := append(append([]string(nil), base...), "-"+tc.flag, tc.flagVal)
				if got := tc.get(loadWithArgs(t, withFlag...)); !reflect.DeepEqual(got, tc.flagged) {
					t.Fatalf("with -%s: got %v, want the flag value %v", tc.flag, got, tc.flagged)
				}
			})
		}
	}
}

// TestDataDirFromEnvWithoutFlag: NP_DATA_DIR used to be dead because the
// -data-dir default always counted as set. The env dir must also be where
// agent.yaml is read from.
func TestDataDirFromEnvWithoutFlag(t *testing.T) {
	clearAgentEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent.yaml"), []byte("api_port: 9001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NP_DATA_DIR", dir)
	cfg := loadWithArgs(t, "-orchestrator", "http://orch:8080", "-fqdn", "edge.example.com")
	if cfg.DataDir != dir || cfg.APIPort != 9001 {
		t.Fatalf("DataDir=%q APIPort=%d, want %q and 9001 from its agent.yaml", cfg.DataDir, cfg.APIPort, dir)
	}
}

// TestDefaultsWithoutAnySource keeps the documented defaults when neither a
// flag, env nor agent.yaml says anything.
func TestDefaultsWithoutAnySource(t *testing.T) {
	clearAgentEnv(t)
	cfg := loadWithArgs(t, "-orchestrator", "http://orch:8080", "-fqdn", "edge.example.com", "-data-dir", t.TempDir())
	if cfg.APIPort != 8780 || cfg.CaddyAdminPort != 2019 || cfg.APIBind != "127.0.0.1" || cfg.ProxyMode != agentconfig.ProxyModeBuiltIn {
		t.Fatalf("defaults changed: api %d, caddy admin %d, bind %q, mode %q", cfg.APIPort, cfg.CaddyAdminPort, cfg.APIBind, cfg.ProxyMode)
	}
}

// TestConfigFlagsCoversEveryFlag fails when a new daemon flag is registered but
// not carried into agentconfig.Flags, which would make it a silent no-op.
func TestConfigFlagsCoversEveryFlag(t *testing.T) {
	probe := flag.NewFlagSet("probe", flag.ContinueOnError)
	registerAgentFlags(probe)
	probe.VisitAll(func(f *flag.Flag) {
		if f.Name == "version" {
			return
		}
		fs := flag.NewFlagSet("nurproxy-agent", flag.ContinueOnError)
		registerAgentFlags(fs)
		val := "x"
		switch f.Value.(flag.Getter).Get().(type) {
		case int:
			val = "4242"
		case bool:
			val = "true"
		}
		if err := fs.Set(f.Name, val); err != nil {
			t.Fatalf("set -%s: %v", f.Name, err)
		}
		if reflect.DeepEqual(configFlags(fs), agentconfig.Flags{}) {
			t.Errorf("flag -%s is not carried into agentconfig.Flags", f.Name)
		}
	})
	// A flag left alone must not show up at all.
	fs := flag.NewFlagSet("nurproxy-agent", flag.ContinueOnError)
	registerAgentFlags(fs)
	if got := configFlags(fs); !reflect.DeepEqual(got, agentconfig.Flags{}) {
		t.Fatalf("unset flags leaked defaults into Flags: %+v", got)
	}
}

func TestInvalidPortEnvIsAnError(t *testing.T) {
	clearAgentEnv(t)
	t.Setenv("NP_API_PORT", "eighty")
	_, err := agentconfig.Load(agentconfig.Flags{Orchestrator: "http://orch:8080", FQDN: "edge.example.com", DataDir: t.TempDir()})
	if err == nil {
		t.Fatal("NP_API_PORT=eighty was accepted; want an error instead of silently using the default")
	}
}

func TestIdentityLeftBehind(t *testing.T) {
	oldDir, newDir := t.TempDir(), t.TempDir()
	if msg := identityLeftBehind(newDir, oldDir, ""); msg != "" {
		t.Fatalf("no identity anywhere: %q", msg)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "agent-id"), []byte("id"), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg := identityLeftBehind(newDir, oldDir, ""); msg == "" {
		t.Fatal("identity only in the old default dir: want a warning")
	}
	// The old default is the default instance's; a named instance must not be
	// told to move there (Load refuses that dir for it).
	if msg := identityLeftBehind(newDir, oldDir, "dwl"); msg != "" {
		t.Fatalf("named instance pointed at the default's identity: %q", msg)
	}
	if msg := identityLeftBehind(oldDir, oldDir, ""); msg != "" {
		t.Fatalf("running from the old default dir: %q", msg)
	}
	if err := os.WriteFile(filepath.Join(newDir, "agent-id"), []byte("id"), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg := identityLeftBehind(newDir, oldDir, ""); msg != "" {
		t.Fatalf("identity in the dir in use: %q", msg)
	}
}
