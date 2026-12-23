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
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
)

// postinstallKeptNames returns the names the package postinstall leaves in
// place under /var/lib/nurproxy-agent; every other entry there is moved into
// state/. The case line is parsed so the test follows the script.
func postinstallKeptNames(t *testing.T) map[string]bool {
	t.Helper()
	payload, err := os.ReadFile(filepath.Join("..", "..", "deploy", "packaging", "postinstall-agent.sh"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`case "\$name" in\s*\n\s*([^)\n]+)\)\s*continue\s*;;`).FindSubmatch(payload)
	if match == nil {
		t.Fatal("postinstall-agent.sh: no `case \"$name\" in ... ) continue ;;` line in the state migration loop")
	}
	kept := map[string]bool{}
	for _, name := range strings.Split(string(match[1]), "|") {
		kept[strings.TrimSpace(name)] = true
	}
	return kept
}

// TestPostinstallKeepsEveryRootHelperDirectory guards the state migration in
// postinstall-agent.sh: an upgrade moves everything directly under
// /var/lib/nurproxy-agent into state/ except the listed names. A directory
// the root helper or the instance layout owns there must be listed, or the
// first upgrade moves it away and the next one aborts with a migration
// collision, leaving agent and helper stopped.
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
	}

	kept := postinstallKeptNames(t)
	for _, dir := range dirs {
		if filepath.Dir(dir) != root {
			continue
		}
		if name := filepath.Base(dir); !kept[name] {
			t.Errorf("postinstall would move %s into state/: add %q to the case line", dir, name)
		}
	}
}
