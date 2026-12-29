package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	agentconfig "github.com/NurRobin/NurProxy/internal/agent/config"
	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/shared/install"
)

// On a host without the package nothing creates the user or helper-staging,
// so install and setup must bring the one and survive without the other.
func TestInstallAndSetupWorkWithoutThePackage(t *testing.T) {
	installed, err := agentService("/usr/local/bin/nurproxy-agent", "/var/lib/nurproxy-agent", agentconfig.Config{}, defaultAgentUser, nil)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := parseSetupFlags(nil, os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	set := setupService(opts, nil)
	for name, svc := range map[string]install.Service{"install": installed, "setup": set} {
		if !svc.CreateUser {
			t.Errorf("%s does not create the user %s", name, svc.User)
		}
		if !strings.Contains(install.RenderUnit(svc), "ReadWritePaths=-/var/lib/nurproxy-agent/helper-staging\n") {
			t.Errorf("%s: the unit does not start without helper-staging:\n%s", name, install.RenderUnit(svc))
		}
	}
	if set.RootDir != "/var/lib/nurproxy-agent" {
		t.Errorf("setup: RootDir = %q, want the directory above state/", set.RootDir)
	}
	if installed.RootDir != "" {
		t.Errorf("install: RootDir = %q, but its data dir is not below a root dir", installed.RootDir)
	}
	opts.user = "someone"
	if setupService(opts, nil).CreateUser {
		t.Error("a user given with --user must exist, not be created")
	}
}

func TestUninstallPurgeKeepsNamedInstances(t *testing.T) {
	data := t.TempDir()
	if err := os.MkdirAll(filepath.Join(data, "instances"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := uninstallService(data, false).DataEntries; !slices.Contains(got, "instances") {
		t.Errorf("an empty instances directory is not cleaned up: %v", got)
	}
	if err := os.MkdirAll(filepath.Join(data, "instances", "work", "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	svc := uninstallService(data, false)
	if svc.DataEntries == nil || slices.Contains(svc.DataEntries, "instances") {
		t.Fatalf("purge would remove the instance's data: %v", svc.DataEntries)
	}
	for _, own := range []string{"state", "token", "cert.key", "certs", "helper"} {
		if !slices.Contains(svc.DataEntries, own) {
			t.Errorf("purge leaves the default agent's %s", own)
		}
	}
	var out strings.Builder
	printInstancesStay(&out, namedInstances(filepath.Join(data, "instances"), filepath.Join(data, "missing")))
	if !strings.Contains(out.String(), "work") {
		t.Errorf("the prompt does not name the instance: %q", out.String())
	}
	if err := checkInstallDataDir(data, defaultAgentUser); err == nil || !strings.Contains(err.Error(), "work") {
		t.Errorf("install would hand the instances' parent to the agent: %v", err)
	}
	if err := checkInstallDataDir(data, "root"); err != nil {
		t.Errorf("an agent running as root gets nothing handed over: %v", err)
	}
}

func TestPurgeRefusesInstanceDataDir(t *testing.T) {
	for dir, ok := range map[string]bool{
		"/var/lib/nurproxy-agent":                     true,
		"/var/lib/nurproxy-agent/state":               true,
		"/srv/agent":                                  true,
		instance.For("work").DataDir:                  false,
		instance.For("work").Root + "/../work":        false,
		"/var/lib/nurproxy-agent/instances":           false,
		"/var/lib/nurproxy-agent/instances-elsewhere": true,
	} {
		if err := checkPurgeDataDir(dir); (err == nil) != ok {
			t.Errorf("checkPurgeDataDir(%s) = %v, want allowed = %v", dir, err, ok)
		}
	}
}

// Every name the package's postinstall migrates belongs to the default agent
// and has to go with it.
func TestAgentDataEntriesCoverPostinstallNames(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "deploy", "packaging", "postinstall-agent.sh"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(script), "\nlegacy_state_names=\"")
	names, _, ok2 := strings.Cut(rest, "\"")
	if !ok || !ok2 {
		t.Fatal("legacy_state_names not found in postinstall-agent.sh")
	}
	for _, name := range strings.Fields(names) {
		if !slices.Contains(agentDataEntries, name) {
			t.Errorf("agentDataEntries lacks %s", name)
		}
	}
}

// The package keeps root's directories next to state/. Whoever owns their
// parent can swap them.
func TestHelperDirsInFindsRootsDirectories(t *testing.T) {
	data, self := t.TempDir(), uint32(os.Getuid())
	for _, name := range []string{"state", "logs", "helper", "certs"} {
		if err := os.Mkdir(filepath.Join(data, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if got := helperDirsIn(data, self); !slices.Equal(got, []string{"helper", "certs"}) {
		t.Errorf("root's directory: %v, want helper and certs", got)
	}
	if got := helperDirsIn(data, self+1); got != nil {
		t.Errorf("a directory the agent owns already: %v, want none", got)
	}
}
