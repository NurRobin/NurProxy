package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
)

func TestDropHelperBootstrapPrivilegesRejectsRootIdentity(t *testing.T) {
	ops := helperBootstrapPrivilegeOps{}
	for _, identity := range [][2]uint32{{0, 1000}, {1000, 0}} {
		if err := dropHelperBootstrapPrivilegesWith(identity[0], identity[1], ops); err == nil {
			t.Fatalf("dropHelperBootstrapPrivilegesWith(%d, %d) succeeded", identity[0], identity[1])
		}
	}
}

func TestDropHelperBootstrapPrivilegesDropsGroupsBeforeUser(t *testing.T) {
	var calls []string
	ops := helperBootstrapPrivilegeOps{
		setGroups: func(groups []int) error {
			if !reflect.DeepEqual(groups, []int{987}) {
				t.Fatalf("groups = %v", groups)
			}
			calls = append(calls, "groups")
			return nil
		},
		setResGID: func(real, effective, saved int) error {
			if real != 987 || effective != 987 || saved != 987 {
				t.Fatalf("gid tuple = %d/%d/%d", real, effective, saved)
			}
			calls = append(calls, "gid")
			return nil
		},
		setResUID: func(real, effective, saved int) error {
			if real != 1234 || effective != 1234 || saved != 1234 {
				t.Fatalf("uid tuple = %d/%d/%d", real, effective, saved)
			}
			calls = append(calls, "uid")
			return nil
		},
		getUID:  func() int { return 1234 },
		getEUID: func() int { return 1234 },
		getGID:  func() int { return 987 },
		getEGID: func() int { return 987 },
	}
	if err := dropHelperBootstrapPrivilegesWith(1234, 987, ops); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls, []string{"groups", "gid", "uid"}) {
		t.Fatalf("calls = %v", calls)
	}
}

func TestDropHelperBootstrapPrivilegesFailsClosed(t *testing.T) {
	sentinel := errors.New("setgroups denied")
	ops := helperBootstrapPrivilegeOps{
		setGroups: func([]int) error { return sentinel },
		setResGID: func(int, int, int) error { t.Fatal("setresgid called after failure"); return nil },
		setResUID: func(int, int, int) error { t.Fatal("setresuid called after failure"); return nil },
		getUID:    func() int { return 0 },
		getEUID:   func() int { return 0 },
		getGID:    func() int { return 0 },
		getEGID:   func() int { return 0 },
	}
	if err := dropHelperBootstrapPrivilegesWith(1234, 987, ops); !errors.Is(err, sentinel) {
		t.Fatalf("error = %v", err)
	}
}

func TestDropHelperBootstrapPrivilegesVerifiesIdentity(t *testing.T) {
	ops := helperBootstrapPrivilegeOps{
		setGroups: func([]int) error { return nil },
		setResGID: func(int, int, int) error { return nil },
		setResUID: func(int, int, int) error { return nil },
		getUID:    func() int { return 0 },
		getEUID:   func() int { return 1234 },
		getGID:    func() int { return 987 },
		getEGID:   func() int { return 987 },
	}
	if err := dropHelperBootstrapPrivilegesWith(1234, 987, ops); err == nil {
		t.Fatal("identity verification unexpectedly succeeded")
	}
}

func TestBuildRootHelperConfigCompilesOnlyPinnedBackendLayouts(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(current.Uid, 10, 32)
	authority := recoverycontrol.AuthorityPin{
		KeyID: "orchestrator-1", PublicKeyText: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)),
	}
	for _, kind := range []string{"nginx", "apache"} {
		cfg, err := buildRootHelperConfig(helperBootstrapConfigInput{
			AgentID: "agent-1", AgentUser: current.Username, AgentUID: uint32(uid), BuildID: "dev-build",
			HelperInstanceID: "helper-1", AttestationKeyID: "attestation-1", Authority: authority,
			ProxyKind: kind, ProxyBinary: map[string]string{"nginx": "/usr/sbin/nginx", "apache": "/usr/sbin/apachectl"}[kind],
			ProxyVersion: "1.24.0", DebianLayout: true,
		})
		if err != nil || cfg.Validate() != nil || cfg.AgentUID != uint32(uid) || cfg.ManagedApply == nil {
			t.Fatalf("%s config = %+v, err=%v", kind, cfg, err)
		}
		if cfg.ManagedApply.StagingDir != "/var/lib/nurproxy-agent/helper-staging" || cfg.ManagedApply.CertificateDir != "/var/lib/nurproxy-agent/certs" {
			t.Fatalf("%s mutable roots escaped compiled layout: %+v", kind, cfg.ManagedApply)
		}
		// The default instance keeps exactly today's layout.
		wantAvailable := map[string]string{"nginx": "/etc/nginx/sites-available", "apache": "/etc/apache2/sites-available"}[kind]
		wantEnabled := map[string]string{"nginx": "/etc/nginx/sites-enabled", "apache": "/etc/apache2/sites-enabled"}[kind]
		if cfg.StoreDir != "/var/lib/nurproxy-agent/helper" || cfg.AttestationPrivateKeyFile != "/var/lib/nurproxy-agent/helper/attestation.key" ||
			cfg.ManagedApply.AvailableDir != wantAvailable || cfg.ManagedApply.EnabledDir != wantEnabled {
			t.Fatalf("%s default layout changed: store=%s key=%s managed=%+v", kind, cfg.StoreDir, cfg.AttestationPrivateKeyFile, cfg.ManagedApply)
		}
		for _, name := range []string{"", "default"} {
			explicit, err := buildRootHelperConfig(helperBootstrapConfigInput{
				AgentID: "agent-1", AgentUser: current.Username, AgentUID: uint32(uid), BuildID: "dev-build",
				HelperInstanceID: "helper-1", AttestationKeyID: "attestation-1", Authority: authority,
				ProxyKind: kind, ProxyBinary: cfg.ProxyTarget.Binary, ProxyVersion: "1.24.0", DebianLayout: true, Instance: name,
			})
			if err != nil || !reflect.DeepEqual(explicit, cfg) {
				t.Fatalf("%s instance %q differs from the default: %+v, err=%v", kind, name, explicit, err)
			}
		}
	}
	for _, unsafe := range []helperBootstrapConfigInput{
		{ProxyKind: "caddy"},
		{ProxyKind: "nginx", ProxyBinary: "/tmp/nginx"},
	} {
		unsafe.AgentID, unsafe.AgentUser, unsafe.AgentUID, unsafe.BuildID = "agent-1", current.Username, uint32(uid), "dev-build"
		unsafe.HelperInstanceID, unsafe.AttestationKeyID, unsafe.Authority = "helper-1", "attestation-1", authority
		if _, err := buildRootHelperConfig(unsafe); err == nil {
			t.Fatalf("unsafe bootstrap mapping accepted: %+v", unsafe)
		}
	}
}

func TestValidateHelperBootstrapInvocation(t *testing.T) {
	if err := validateHelperBootstrapInvocation(0, "dev-build", "https://proxy.example", "nginx"); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		uid              int
		build, url, kind string
	}{{1000, "dev-build", "https://proxy.example", "nginx"}, {0, "", "https://proxy.example", "nginx"}, {0, "dev-build", "", "nginx"}, {0, "dev-build", "https://proxy.example", "caddy"}} {
		if err := validateHelperBootstrapInvocation(test.uid, test.build, test.url, test.kind); err == nil {
			t.Fatalf("unsafe bootstrap invocation accepted: %+v", test)
		}
	}
}

// TestBuildRootHelperConfigForNamedInstance: a named instance's helper
// configuration names only that instance's paths, so it passes the
// instance-bound validation and fails the default instance's.
func TestBuildRootHelperConfigForNamedInstance(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(current.Uid, 10, 32)
	authority := recoverycontrol.AuthorityPin{
		KeyID: "orchestrator-1", PublicKeyText: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)),
	}
	root := "/var/lib/nurproxy-agent/instances/edge2"
	for _, tt := range []struct {
		kind      string
		debian    bool
		available string
	}{
		{"nginx", true, "/etc/nginx/nurproxy-edge2/conf.d"},
		{"nginx", false, "/etc/nginx/nurproxy-edge2/conf.d"},
		{"apache", true, "/etc/apache2/nurproxy-edge2"},
		{"apache", false, "/etc/httpd/nurproxy-edge2/conf.d"},
	} {
		cfg, err := buildRootHelperConfig(helperBootstrapConfigInput{
			AgentID: "agent-1", AgentUser: current.Username, AgentUID: uint32(uid), BuildID: "dev-build",
			HelperInstanceID: "helper-1", AttestationKeyID: "attestation-1", Authority: authority,
			ProxyKind: tt.kind, ProxyBinary: map[string]string{"nginx": "/usr/sbin/nginx", "apache": "/usr/sbin/apachectl"}[tt.kind],
			ProxyVersion: "1.24.0", DebianLayout: tt.debian, Instance: "edge2",
		})
		if err != nil {
			t.Fatalf("%s debian=%v: %v", tt.kind, tt.debian, err)
		}
		if err := cfg.ValidateFor("edge2"); err != nil {
			t.Fatalf("%s debian=%v: ValidateFor(edge2) = %v", tt.kind, tt.debian, err)
		}
		if cfg.Validate() == nil {
			t.Fatalf("%s debian=%v: a named instance's config passes the default instance's validation", tt.kind, tt.debian)
		}
		m := cfg.ManagedApply
		if cfg.StoreDir != root+"/helper" || cfg.AttestationPrivateKeyFile != root+"/helper/attestation.key" ||
			m == nil || m.StagingDir != root+"/helper-staging" || m.CertificateDir != root+"/certs" ||
			m.AvailableDir != tt.available || m.EnabledDir != "" {
			t.Fatalf("%s debian=%v: paths outside the instance: store=%s key=%s managed=%+v", tt.kind, tt.debian, cfg.StoreDir, cfg.AttestationPrivateKeyFile, m)
		}
		if cfg.FirewallTarget != nil {
			t.Fatalf("%s: a named instance's helper got the host firewall", tt.kind)
		}
	}
	if _, err := buildRootHelperConfig(helperBootstrapConfigInput{ProxyKind: "nginx", Instance: "../etc"}); err == nil {
		t.Fatal("invalid instance name accepted")
	}
}

func TestHelperBootstrapInstanceDefaults(t *testing.T) {
	for _, tt := range []struct {
		in, name, dataDir, user string
	}{
		{"", "", "/var/lib/nurproxy-agent/state", "nurproxy"},
		{"default", "", "/var/lib/nurproxy-agent/state", "nurproxy"},
		{"edge2", "edge2", "/var/lib/nurproxy-agent/instances/edge2/state", "nurproxy-edge2"},
	} {
		name, err := helperBootstrapInstance(tt.in)
		if err != nil || name != tt.name {
			t.Fatalf("helperBootstrapInstance(%q) = %q, %v", tt.in, name, err)
		}
		dataDir, agentUser := helperBootstrapDefaults(name, "", "")
		if dataDir != tt.dataDir || agentUser != tt.user {
			t.Fatalf("defaults for %q = %s, %s; want %s, %s", tt.in, dataDir, agentUser, tt.dataDir, tt.user)
		}
		if dataDir, agentUser := helperBootstrapDefaults(name, "/srv/state", "ops"); dataDir != "/srv/state" || agentUser != "ops" {
			t.Fatalf("explicit flags overridden for %q: %s, %s", tt.in, dataDir, agentUser)
		}
	}
	for _, bad := range []string{"Edge", "../x", "helper", "a b"} {
		if _, err := helperBootstrapInstance(bad); err == nil {
			t.Fatalf("helperBootstrapInstance(%q) accepted", bad)
		}
	}
}

func TestHelperSocketActivationFollowsInstance(t *testing.T) {
	want := map[string][][]string{
		"":      {{"reset-failed", "nurproxy-agent-helper.service"}, {"enable", "--now", "nurproxy-agent-helper.socket"}},
		"edge2": {{"reset-failed", "nurproxy-agent-helper@edge2.service"}, {"enable", "--now", "nurproxy-agent-helper@edge2.socket"}},
	}
	for name, calls := range want {
		if got := helperSocketActivation(instance.For(name)); !reflect.DeepEqual(got, calls) {
			t.Fatalf("activation for %q = %v, want %v", name, got, calls)
		}
	}
	if dirs := helperConfigDirs(""); dirs != nil {
		t.Fatalf("default instance config dirs = %v", dirs)
	}
	if dirs := helperConfigDirs("edge2"); !reflect.DeepEqual(dirs, []string{"/etc/nurproxy-agent/instances", "/etc/nurproxy-agent/instances/edge2"}) {
		t.Fatalf("edge2 config dirs = %v", dirs)
	}
}

// TestEnsureRootDirectoryRefusesUntrustedExisting: an existing directory is
// kept only when it is root-owned and no wider than the wanted mode.
func TestEnsureRootDirectoryRefusesUntrustedExisting(t *testing.T) {
	dir := t.TempDir()
	if os.Geteuid() == 0 {
		t.Skip("runs as root; ownership check would pass")
	}
	// Owned by the test user, not root: refused.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureRootDirectory(dir, 0o700, 0); err == nil {
		t.Fatal("non-root-owned directory accepted")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/", link); err != nil {
		t.Fatal(err)
	}
	if err := ensureRootDirectory(link, 0o755, 0); err == nil {
		t.Fatal("symlink accepted")
	}
}

// TestPrepareHelperBootstrapInstanceRootChecksRuntimeRoot guards the KN-6118
// call in bootstrap: an instance directory the trust check refuses stops it,
// after the config dirs are prepared and before anything else runs. The real
// check is wired in, and refuses an instance directory that does not exist.
func TestPrepareHelperBootstrapInstanceRootChecksRuntimeRoot(t *testing.T) {
	oldEnsure, oldValidate := ensureHelperConfigDir, validateHelperInstanceRuntimeRoot
	t.Cleanup(func() { ensureHelperConfigDir, validateHelperInstanceRuntimeRoot = oldEnsure, oldValidate })
	var ensured []string
	ensureHelperConfigDir = func(path string, _ os.FileMode, _ uint32) error {
		ensured = append(ensured, path)
		return nil
	}

	validateHelperInstanceRuntimeRoot = func(name string) error {
		if name != "edge2" {
			t.Fatalf("validated %q", name)
		}
		return errors.New("instance directory is not trusted: group-writable")
	}
	if err := prepareHelperBootstrapInstanceRoot("edge2"); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("err = %v, want the runtime root refusal", err)
	}
	if !reflect.DeepEqual(ensured, helperConfigDirs("edge2")) {
		t.Fatalf("config dirs prepared = %v", ensured)
	}

	validateHelperInstanceRuntimeRoot = oldValidate
	if err := prepareHelperBootstrapInstanceRoot("p25-seam-missing"); err == nil {
		t.Fatal("missing instance directory under /var/lib/nurproxy-agent accepted")
	}
}
