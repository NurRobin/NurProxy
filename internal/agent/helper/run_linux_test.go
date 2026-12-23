//go:build linux

package helper

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
)

func TestRunRootHelperRejectsMutableBuildIdentity(t *testing.T) {
	for _, buildID := range []string{"", " build", "build/escape"} {
		if err := RunRootHelper(context.Background(), buildID, ""); err == nil {
			t.Fatalf("RunRootHelper accepted build id %q", buildID)
		}
	}
}

func TestCompiledRootActionsExposeOnlyPinnedProxyServiceMutations(t *testing.T) {
	handler, host, journal := newProxyActionTest(t, helperprotocol.ActionStartProxy, false)
	actions, err := compiledRootActions("", RootConfig{AgentUser: "nobody", ProxyTarget: handler.target, PackageTarget: PackageTargetConfig{Manager: "/usr/bin/apt-get", Package: "nginx"}}, journal, host)
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []helperprotocol.Action{helperprotocol.ActionValidateReloadProxy, helperprotocol.ActionStartProxy, helperprotocol.ActionRestartProxy} {
		if actions[action] == nil {
			t.Fatalf("compiled action %s is missing", action)
		}
	}
	if actions[helperprotocol.ActionInstallSupportedPackage] == nil || actions[helperprotocol.ActionRepairAgentSandboxPaths] == nil ||
		actions[helperprotocol.ActionRepairManagedPathAccess] == nil || len(actions) != 6 {
		t.Fatalf("unexpected compiled actions: %v", actions)
	}
	if _, ok := actions[helperprotocol.ActionApplyManagedProxyState]; ok {
		t.Fatal("ordinary apply was exposed through the hard-action engine")
	}
}

func TestRunRootHelperRejectsInvalidInstance(t *testing.T) {
	for _, name := range []string{"../a", "Upper", "helper", "-a"} {
		err := RunRootHelper(context.Background(), "dev-build", name)
		if err == nil || !strings.Contains(err.Error(), "instance") {
			t.Fatalf("RunRootHelper accepted instance %q: %v", name, err)
		}
	}
}

func TestCompiledRootActionsNamedInstanceOmitsHostWideActions(t *testing.T) {
	handler, host, journal := newProxyActionTest(t, helperprotocol.ActionStartProxy, false)
	config := RootConfig{
		AgentUser: "nobody", ProxyTarget: handler.target,
		PackageTarget:  PackageTargetConfig{Manager: "/usr/bin/apt-get", Package: "nginx"},
		FirewallTarget: &FirewallTargetConfig{Backend: "ufw", Binary: "/usr/sbin/ufw"},
	}
	actions, err := compiledRootActions("dwl", config, journal, host)
	if err != nil {
		t.Fatal(err)
	}
	if actions[helperprotocol.ActionValidateReloadProxy] == nil || len(actions) != 1 {
		t.Fatalf("named helper compiled %v, want only %s", actions, helperprotocol.ActionValidateReloadProxy)
	}
	for _, action := range []helperprotocol.Action{
		helperprotocol.ActionStartProxy, helperprotocol.ActionRestartProxy, helperprotocol.ActionInstallSupportedPackage,
		helperprotocol.ActionOpenProxyFirewallPorts, helperprotocol.ActionRepairAgentSandboxPaths, helperprotocol.ActionRepairManagedPathAccess,
	} {
		if _, ok := actions[action]; ok {
			t.Fatalf("named helper registered host-wide action %s", action)
		}
	}
	if _, err := compiledRootActions("../x", config, journal, host); err == nil {
		t.Fatal("invalid instance compiled actions")
	}
}

func TestActivationFDNameIsBoundToInstance(t *testing.T) {
	pid := 4242
	env := func(fdName string) func(string) string {
		return func(key string) string {
			switch key {
			case "LISTEN_PID":
				return strconv.Itoa(pid)
			case "LISTEN_FDS":
				return "1"
			case "LISTEN_FDNAMES":
				return fdName
			default:
				return ""
			}
		}
	}
	for _, test := range []struct {
		instance, fdName string
		ok               bool
	}{
		{"", "nurproxy-agent-helper", true},
		{"default", "nurproxy-agent-helper", true},
		{"alpha", "nurproxy-agent-helper-alpha", true},
		{"alpha", "nurproxy-agent-helper", false},
		{"alpha", "nurproxy-agent-helper-beta", false},
		{"", "nurproxy-agent-helper-alpha", false},
		{"beta", "nurproxy-agent-helper-alpha", false},
		{"../alpha", "nurproxy-agent-helper-../alpha", false},
	} {
		fd, err := activationFD(env(test.fdName), pid, test.instance)
		if test.ok != (err == nil) || (test.ok && fd != 3) {
			t.Fatalf("activationFD(instance %q, LISTEN_FDNAMES %q) = %d, %v; want ok=%v", test.instance, test.fdName, fd, err, test.ok)
		}
	}
}
