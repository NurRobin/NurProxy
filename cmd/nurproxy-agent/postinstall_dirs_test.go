package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/agent/logtail"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/agent/selfupdate"
)

// postinstallKeptNames returns the names the package postinstall knows as the
// default agent's own under /var/lib/nurproxy-agent; every other entry it does
// not move into state/ is reported as foreign. The case line is parsed so the
// test follows the script.
func postinstallKeptNames(t *testing.T) map[string]bool {
	t.Helper()
	payload, err := os.ReadFile(filepath.Join("..", "..", "deploy", "packaging", "postinstall-agent.sh"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`case "\$name" in\s*\n\s*([^)\n]+)\)\s*continue\s*;;`).FindSubmatch(payload)
	if match == nil {
		t.Fatal("postinstall-agent.sh: no `case \"$name\" in ... ) continue ;;` line in report_foreign_entries")
	}
	kept := map[string]bool{}
	for _, name := range strings.Split(string(match[1]), "|") {
		kept[strings.TrimSpace(name)] = true
	}
	return kept
}

// TestPostinstallKeepsEveryRootHelperDirectory: a directory the root helper,
// the self-update or the instance layout owns directly under
// /var/lib/nurproxy-agent must be known to postinstall-agent.sh, or every
// upgrade reports it as foreign. None of them may be migrated into state/.
//
// The built-in Caddy's error pages (proxy.BuiltinErrorPageDirName) are not
// part of this: they live under cfg.DataDir, which on a packaged install is
// state/ already, so the migration never touches them.
func TestPostinstallKeepsEveryRootHelperDirectory(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(current.Uid, 10, 32)
	cfg, err := buildRootHelperConfig(helperBootstrapConfigInput{
		AgentID: "agent-1", AgentUser: current.Username, AgentUID: uint32(uid), BuildID: "dev-build",
		HelperInstanceID: "helper-1", AttestationKeyID: "attestation-1",
		Authority: recoverycontrol.AuthorityPin{
			KeyID: "orchestrator-1", PublicKeyText: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)),
		},
		ProxyKind: "nginx", ProxyBinary: "/usr/sbin/nginx", ProxyVersion: "1.24.0", DebianLayout: true,
	})
	if err != nil || cfg.ManagedApply == nil {
		t.Fatalf("buildRootHelperConfig: cfg=%+v err=%v", cfg, err)
	}

	paths := instance.For("")
	root := paths.Root
	dirs := []string{
		cfg.StoreDir,
		filepath.Dir(cfg.AttestationPrivateKeyFile),
		cfg.ManagedApply.StagingDir,
		cfg.ManagedApply.CertificateDir,
		cfg.ManagedApply.AuthDir(),
		cfg.ManagedApply.ErrorPageDir(),
		paths.DataDir,
		paths.HelperStoreDir,
		paths.HelperStagingDir,
		paths.CertDir,
		filepath.Dir(instance.For("edge").Root),
		string(selfupdate.RootStateDir(paths.DataDir)),
	}

	kept, migrated := postinstallKeptNames(t), postinstallMigratedNames(t)
	for _, dir := range dirs {
		if filepath.Dir(dir) != root {
			continue
		}
		if name := filepath.Base(dir); !kept[name] {
			t.Errorf("postinstall would report %s as foreign: add %q to the case line", dir, name)
		} else if migrated[name] {
			t.Errorf("postinstall would move %s into state/", dir)
		}
	}
}

// postinstallMigratedNames returns the names postinstall moves into state/.
func postinstallMigratedNames(t *testing.T) map[string]bool {
	t.Helper()
	payload, err := os.ReadFile(filepath.Join("..", "..", "deploy", "packaging", "postinstall-agent.sh"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^legacy_state_names="([^"]+)"$`).FindSubmatch(payload)
	if match == nil {
		t.Fatal("postinstall-agent.sh: no legacy_state_names line")
	}
	names := map[string]bool{}
	for _, name := range strings.Fields(string(match[1])) {
		names[name] = true
	}
	return names
}

// TestPostinstallMigratesEverythingInTheOldDataDir: an agent from install.sh
// still keeps its data directly in /var/lib/nurproxy-agent, so whatever the
// agent writes into its data dir must be on the package's migration list.
func TestPostinstallMigratesEverythingInTheOldDataDir(t *testing.T) {
	const dataDir = "/var/lib/nurproxy-agent"
	agentLog, _, err := logtail.OwnLogPaths(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	migrated := postinstallMigratedNames(t)
	for _, name := range []string{
		"agent-id", "token", "cert.key", "agent.yaml", "runtime.json", "recovery", "dryrun-disk-certs",
		"nurproxy-agent.log", "nurproxy-agent.err.log",
		filepath.Base(filepath.Dir(agentLog)),
		filepath.Base(string(selfupdate.StateDir(dataDir))),
		proxy.BuiltinErrorPageDirName,
	} {
		if !migrated[name] {
			t.Errorf("postinstall does not migrate %s/%s: add it to legacy_state_names", dataDir, name)
		}
	}
}
