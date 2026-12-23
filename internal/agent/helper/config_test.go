package helper

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
)

func TestLoadRootConfigAcceptsOnlyTrustedStrictFile(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid64, err := strconv.ParseUint(current.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	ownerUID := uint32(uid64)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "helper.conf")
	publicKey := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	body := fmt.Sprintf(`{"agent_id":"agent-1","helper_instance_id":"helper-1","expected_build_id":"dev-010e5a7","agent_user":%q,"agent_uid":%d,"orchestrator_key_id":"orchestrator-1","orchestrator_public_key":%q,"attestation_key_id":"attestation-1","attestation_private_key_file":%q,"store_dir":%q,"proxy_target":{"kind":"nginx","binary":"/usr/sbin/nginx","unit":"nginx.service","systemctl_binary":"/usr/bin/systemctl","config_roots":["/etc/nginx"]},"package_target":{"manager":"/usr/bin/apt-get","package":"nginx"}}`,
		current.Username, ownerUID, publicKey, filepath.Join(dir, "attestation.key"), filepath.Join(dir, "store"))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadRootConfig(defaultRootConfigLocation(path), ownerUID, user.Lookup)
	if err != nil {
		t.Fatalf("valid root config rejected: %v", err)
	}
	if cfg.HelperInstanceID != "helper-1" || len(cfg.OrchestratorPublicKey()) != 32 {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	for name, mutate := range map[string]func(t *testing.T, file string){
		"group writable file": func(t *testing.T, file string) {
			if err := os.Chmod(file, 0o620); err != nil {
				t.Fatal(err)
			}
		},
		"wrong owner": func(t *testing.T, _ string) { ownerUID++ },
		"writable parent": func(t *testing.T, _ string) {
			if err := os.Chmod(dir, 0o720); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			originalOwner := ownerUID
			originalDirMode := os.FileMode(0o700)
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, originalDirMode); err != nil {
				t.Fatal(err)
			}
			mutate(t, path)
			if _, err := loadRootConfig(defaultRootConfigLocation(path), ownerUID, user.Lookup); err == nil {
				t.Fatal("untrusted root config accepted")
			}
			ownerUID = originalOwner
		})
	}
}

func TestLoadRootConfigRejectsSymlinkUnknownAndAmbiguousJSON(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid64, _ := strconv.ParseUint(current.Uid, 10, 32)
	ownerUID := uint32(uid64)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	valid := fmt.Sprintf(`{"agent_id":"agent-1","helper_instance_id":"helper-1","expected_build_id":"dev-1","agent_user":%q,"agent_uid":%d,"orchestrator_key_id":"key-1","orchestrator_public_key":%q,"attestation_key_id":"attest-1","attestation_private_key_file":%q,"store_dir":%q,"proxy_target":{"kind":"nginx","binary":"/usr/sbin/nginx","unit":"nginx.service","systemctl_binary":"/usr/bin/systemctl","config_roots":["/etc/nginx"]},"package_target":{"manager":"/usr/bin/apt-get","package":"nginx"}}`,
		current.Username, ownerUID, key, filepath.Join(dir, "attest.key"), filepath.Join(dir, "store"))
	for name, body := range map[string]string{
		"unknown":   strings.Replace(valid, `"store_dir":`, `"path":"/etc/passwd","store_dir":`, 1),
		"duplicate": strings.Replace(valid, `"helper_instance_id":"helper-1"`, `"helper_instance_id":"helper-1","helper_instance_id":"helper-2"`, 1),
		"raw path":  strings.Replace(valid, filepath.Join(dir, "store"), "/", 1),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name+".conf")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadRootConfig(defaultRootConfigLocation(path), ownerUID, user.Lookup); err == nil {
				t.Fatal("invalid root config accepted")
			}
		})
	}

	realPath := filepath.Join(dir, "real.conf")
	if err := os.WriteFile(realPath, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(dir, "linked.conf")
	if err := os.Symlink(realPath, symlinkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRootConfig(defaultRootConfigLocation(symlinkPath), ownerUID, user.Lookup); err == nil {
		t.Fatal("symlinked root config accepted")
	}
}

func TestPackageTargetConfigMatchesCompiledBackendPackage(t *testing.T) {
	if err := (PackageTargetConfig{Manager: "/usr/bin/apt-get", Package: "apache2"}).Validate("apache"); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []PackageTargetConfig{
		{Manager: "/usr/bin/apt-get", Package: "postgresql"},
		{Manager: "/tmp/apt-get", Package: "nginx"},
		{Manager: "/usr/bin/dnf", Package: "apache2"},
	} {
		if err := candidate.Validate("nginx"); err == nil {
			t.Fatalf("unsafe package mapping accepted: %+v", candidate)
		}
	}
}

func TestFirewallTargetConfigAdmitsOnlyPinnedUFW(t *testing.T) {
	if err := (FirewallTargetConfig{Backend: "ufw", Binary: "/usr/sbin/ufw"}).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, target := range []FirewallTargetConfig{{Backend: "firewalld", Binary: "/usr/bin/firewall-cmd"}, {Backend: "ufw", Binary: "/tmp/ufw"}, {Backend: "iptables", Binary: "/usr/sbin/iptables"}} {
		if err := target.Validate(); err == nil {
			t.Fatalf("unsafe firewall target accepted: %+v", target)
		}
	}
}

func TestProxyTargetConfigRejectsUncompiledTargets(t *testing.T) {
	valid := ProxyTargetConfig{Kind: "nginx", Binary: "/usr/sbin/nginx", Unit: "nginx.service", SystemctlBinary: "/usr/bin/systemctl", ConfigRoots: []string{"/etc/nginx", "/etc/nginx/sites-enabled"}}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid target rejected: %v", err)
	}
	tests := []ProxyTargetConfig{
		{Kind: "nginx", Binary: "/usr/sbin/apachectl", Unit: "nginx.service", SystemctlBinary: "/usr/bin/systemctl", ConfigRoots: []string{"/etc/nginx"}},
		{Kind: "nginx", Binary: "/tmp/nginx", Unit: "nginx.service", SystemctlBinary: "/usr/bin/systemctl", ConfigRoots: []string{"/etc/nginx"}},
		{Kind: "nginx", Binary: "/usr/sbin/nginx", Unit: "postgresql.service", SystemctlBinary: "/usr/bin/systemctl", ConfigRoots: []string{"/etc/nginx"}},
		{Kind: "nginx", Binary: "/usr/sbin/nginx", Unit: "nginx.service", SystemctlBinary: "/tmp/systemctl", ConfigRoots: []string{"/etc/nginx"}},
		{Kind: "nginx", Binary: "/usr/sbin/nginx", Unit: "nginx.service", SystemctlBinary: "/usr/bin/systemctl", ConfigRoots: []string{"/etc"}},
	}
	for _, candidate := range tests {
		if err := candidate.Validate(); err == nil {
			t.Fatalf("unsafe target accepted: %+v", candidate)
		}
	}
}

func TestLoadOrCreateAttestationKeyPersistsSecureEd25519Key(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "attestation.key")
	first, err := loadOrCreateAttestationKey(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateAttestationKey(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	if !first.Equal(second) {
		t.Fatal("attestation key changed across reload")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 600", info.Mode().Perm())
	}
	if len(first) != ed25519.PrivateKeySize || len(first.Public().(ed25519.PublicKey)) != ed25519.PublicKeySize {
		t.Fatal("unexpected Ed25519 key sizes")
	}
}

func TestWriteAndRefreshRootConfigAreAtomicAndStrict(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid64, _ := strconv.ParseUint(current.Uid, 10, 32)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := RootConfig{
		AgentID: "agent-1", HelperInstanceID: "helper-1", ExpectedBuildID: "dev-old",
		AgentUser: current.Username, AgentUID: uint32(uid64), OrchestratorKeyID: "orchestrator-1",
		OrchestratorPublicKeyText: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)),
		AttestationKeyID:          "attestation-1", AttestationPrivateKeyFile: filepath.Join(dir, "attestation.key"), StoreDir: filepath.Join(dir, "store"),
		ProxyTarget:   ProxyTargetConfig{Kind: "nginx", Binary: "/usr/sbin/nginx", Unit: "nginx.service", SystemctlBinary: "/usr/bin/systemctl", ConfigRoots: []string{"/etc/nginx"}},
		PackageTarget: PackageTargetConfig{Manager: "/usr/bin/apt-get", Package: "nginx"},
	}
	path := filepath.Join(dir, "root-helper.json")
	if err := writeRootConfig(defaultRootConfigLocation(path), cfg, uint32(uid64)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("root config identity = %v, %v", info, err)
	}
	changed, err := refreshRootConfigBuildID(defaultRootConfigLocation(path), "dev-new", uint32(uid64), user.Lookup)
	if err != nil || !changed {
		t.Fatalf("refresh = %v, %v", changed, err)
	}
	loaded, err := loadRootConfig(defaultRootConfigLocation(path), uint32(uid64), user.Lookup)
	if err != nil || loaded.ExpectedBuildID != "dev-new" || loaded.HelperInstanceID != cfg.HelperInstanceID {
		t.Fatalf("refreshed config = %+v, %v", loaded, err)
	}
	changed, err = refreshRootConfigBuildID(defaultRootConfigLocation(filepath.Join(dir, "missing.json")), "dev-new", uint32(uid64), user.Lookup)
	if err != nil || changed {
		t.Fatalf("missing refresh = %v, %v", changed, err)
	}
}

// withApacheConfigRoots returns cfg with its Apache target's config roots
// replaced, for example to model a RHEL (/etc/httpd) server.
func withApacheConfigRoots(cfg RootConfig, roots ...string) RootConfig {
	cfg.ProxyTarget.Binary, cfg.ProxyTarget.Unit = "/usr/sbin/httpd", "httpd.service"
	cfg.ProxyTarget.ConfigRoots = roots
	return cfg
}

// instanceRootConfig is a configuration that is valid for the instance name
// with the given managed layout.
func instanceRootConfig(name, kind string, layout *ManagedApplyTargetConfig) RootConfig {
	paths := instance.For(name)
	target := ProxyTargetConfig{Kind: "nginx", Binary: "/usr/sbin/nginx", Unit: "nginx.service", SystemctlBinary: "/usr/bin/systemctl", ConfigRoots: []string{"/etc/nginx"}}
	packageTarget := PackageTargetConfig{Manager: "/usr/bin/apt-get", Package: "nginx"}
	if kind == "apache" {
		target = ProxyTargetConfig{Kind: "apache", Binary: "/usr/sbin/apache2ctl", Unit: "apache2.service", SystemctlBinary: "/usr/bin/systemctl", ConfigRoots: []string{"/etc/apache2"}}
		packageTarget = PackageTargetConfig{Manager: "/usr/bin/apt-get", Package: "apache2"}
	}
	return RootConfig{
		AgentID: "agent-1", HelperInstanceID: "helper-1", ExpectedBuildID: "dev-1",
		AgentUser: "nurproxy-agent", AgentUID: 1000, OrchestratorKeyID: "orchestrator-1",
		OrchestratorPublicKeyText: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)),
		AttestationKeyID:          "attestation-1",
		AttestationPrivateKeyFile: filepath.Join(paths.HelperStoreDir, "attestation.key"),
		StoreDir:                  paths.HelperStoreDir,
		ProxyTarget:               target, PackageTarget: packageTarget, ManagedApply: layout,
	}
}

func instanceLayout(name, available, enabled string) *ManagedApplyTargetConfig {
	paths := instance.For(name)
	return &ManagedApplyTargetConfig{
		StagingDir: paths.HelperStagingDir, CertificateDir: paths.CertDir, AvailableDir: available, EnabledDir: enabled,
		CustomPolicyVersion: "policy-1", ProxyVersion: "1.24.0",
	}
}

func TestRootConfigValidateForBindsInstancePaths(t *testing.T) {
	const a, b = "alpha", "beta"
	pa, pb, pd := instance.For(a), instance.For(b), instance.For(instance.Default)
	nginxA := func() RootConfig { return instanceRootConfig(a, "nginx", instanceLayout(a, pa.NginxIncludeDir, "")) }
	for name, cfg := range map[string]RootConfig{
		"nginx include dir":     nginxA(),
		"apache debian include": instanceRootConfig(a, "apache", instanceLayout(a, pa.ApacheIncludeDir, "")),
		"apache rhel include": withApacheConfigRoots(
			instanceRootConfig(a, "apache", instanceLayout(a, pa.ApacheIncludeDirRHEL, "")), "/etc/httpd"),
		"apache rhel include, conf.d root": withApacheConfigRoots(
			instanceRootConfig(a, "apache", instanceLayout(a, pa.ApacheIncludeDirRHEL, "")), "/etc/httpd/conf", "/etc/httpd/conf.d"),
		"without managed apply": instanceRootConfig(a, "nginx", nil),
		"key in a store subdir": func() RootConfig {
			cfg := nginxA()
			cfg.StoreDir = filepath.Join(pa.HelperStoreDir, "journal")
			cfg.AttestationPrivateKeyFile = filepath.Join(pa.HelperStoreDir, "keys", "attestation.key")
			return cfg
		}(),
	} {
		t.Run("accepts "+name, func(t *testing.T) {
			if err := cfg.ValidateFor(a); err != nil {
				t.Fatalf("own instance configuration rejected: %v", err)
			}
		})
	}
	for name, mutate := range map[string]func(*RootConfig){
		"store of B":              func(c *RootConfig) { c.StoreDir = pb.HelperStoreDir },
		"store of default":        func(c *RootConfig) { c.StoreDir = pd.HelperStoreDir },
		"store is instance root":  func(c *RootConfig) { c.StoreDir = pa.Root },
		"key of B":                func(c *RootConfig) { c.AttestationPrivateKeyFile = filepath.Join(pb.HelperStoreDir, "attestation.key") },
		"key of default":          func(c *RootConfig) { c.AttestationPrivateKeyFile = filepath.Join(pd.HelperStoreDir, "attestation.key") },
		"key is the store itself": func(c *RootConfig) { c.AttestationPrivateKeyFile = pa.HelperStoreDir },
		"key beside the store":    func(c *RootConfig) { c.AttestationPrivateKeyFile = filepath.Join(pa.Root, "attestation.key") },
		"staging of B":            func(c *RootConfig) { c.ManagedApply.StagingDir = pb.HelperStagingDir },
		"staging of default":      func(c *RootConfig) { c.ManagedApply.StagingDir = pd.HelperStagingDir },
		"certs of B":              func(c *RootConfig) { c.ManagedApply.CertificateDir = pb.CertDir },
		"certs of default":        func(c *RootConfig) { c.ManagedApply.CertificateDir = pd.CertDir },
		"available of B":          func(c *RootConfig) { c.ManagedApply.AvailableDir = pb.NginxIncludeDir },
		"default conf.d":          func(c *RootConfig) { c.ManagedApply.AvailableDir = "/etc/nginx/conf.d" },
		"default sites pair": func(c *RootConfig) {
			c.ManagedApply.AvailableDir, c.ManagedApply.EnabledDir = "/etc/nginx/sites-available", "/etc/nginx/sites-enabled"
		},
		"enabled dir set": func(c *RootConfig) { c.ManagedApply.EnabledDir = "/etc/nginx/sites-enabled" },
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			cfg := nginxA()
			layout := *cfg.ManagedApply
			cfg.ManagedApply = &layout
			mutate(&cfg)
			if err := cfg.ValidateFor(a); err == nil {
				t.Fatalf("helper %s accepted foreign configuration %+v / %+v", a, cfg, *cfg.ManagedApply)
			}
		})
	}
	for name, cfg := range map[string]RootConfig{
		"apache include of B":      instanceRootConfig(a, "apache", instanceLayout(a, pb.ApacheIncludeDir, "")),
		"apache rhel include of B": instanceRootConfig(a, "apache", instanceLayout(a, pb.ApacheIncludeDirRHEL, "")),
		"apache default conf.d":    instanceRootConfig(a, "apache", instanceLayout(a, "/etc/httpd/conf.d", "")),
		"apache nginx dir":         instanceRootConfig(a, "apache", instanceLayout(a, pa.NginxIncludeDir, "")),
		"nginx apache dir":         instanceRootConfig(a, "nginx", instanceLayout(a, pa.ApacheIncludeDir, "")),
		// The include dir must belong to the server root the config roots name.
		"apache rhel include on debian": instanceRootConfig(a, "apache", instanceLayout(a, pa.ApacheIncludeDirRHEL, "")),
		"apache debian include on rhel": withApacheConfigRoots(
			instanceRootConfig(a, "apache", instanceLayout(a, pa.ApacheIncludeDir, "")), "/etc/httpd"),
		"apache roots span both layouts": withApacheConfigRoots(
			instanceRootConfig(a, "apache", instanceLayout(a, pa.ApacheIncludeDir, "")), "/etc/apache2", "/etc/httpd"),
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			if err := cfg.ValidateFor(a); err == nil {
				t.Fatal("helper accepted a foreign vhost directory")
			}
		})
	}
	t.Run("B and the default refuse A", func(t *testing.T) {
		cfg := nginxA()
		for _, name := range []string{b, instance.Default, ""} {
			if err := cfg.ValidateFor(name); err == nil {
				t.Fatalf("instance %q accepted the configuration of %s", name, a)
			}
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("default Validate accepted a named instance's configuration")
		}
	})
	t.Run("invalid instance", func(t *testing.T) {
		cfg := nginxA()
		for _, name := range []string{"../alpha", "helper", "Alpha"} {
			if err := cfg.ValidateFor(name); err == nil {
				t.Fatalf("invalid instance %q accepted", name)
			}
		}
	})
}

func TestDefaultRootConfigValidationUnchanged(t *testing.T) {
	paths := instance.For(instance.Default)
	if paths.HelperStagingDir != "/var/lib/nurproxy-agent/helper-staging" || paths.CertDir != "/var/lib/nurproxy-agent/certs" ||
		paths.HelperConfig != DefaultRootConfigPath || rootConfigTrustRoot != "/etc/nurproxy-agent" {
		t.Fatalf("default instance paths drifted: %+v", paths)
	}
	layout := func(available, enabled string) *ManagedApplyTargetConfig {
		return instanceLayout(instance.Default, available, enabled)
	}
	for _, cfg := range []RootConfig{
		instanceRootConfig(instance.Default, "nginx", layout("/etc/nginx/sites-available", "/etc/nginx/sites-enabled")),
		instanceRootConfig(instance.Default, "nginx", layout("/etc/nginx/conf.d", "")),
		instanceRootConfig(instance.Default, "apache", layout("/etc/apache2/sites-available", "/etc/apache2/sites-enabled")),
		instanceRootConfig(instance.Default, "apache", layout("/etc/httpd/conf.d", "")),
		// The default instance has never bound its store or key to compiled paths.
		func() RootConfig {
			cfg := instanceRootConfig(instance.Default, "nginx", nil)
			cfg.StoreDir, cfg.AttestationPrivateKeyFile = "/srv/helper-store", "/srv/helper-key"
			return cfg
		}(),
	} {
		for _, name := range []string{"", instance.Default} {
			if err := cfg.ValidateFor(name); err != nil {
				t.Fatalf("default configuration rejected for %q: %v", name, err)
			}
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("default configuration rejected: %v", err)
		}
	}
	for _, cfg := range []RootConfig{
		instanceRootConfig(instance.Default, "nginx", layout("/etc/nginx/sites-available", "")),
		instanceRootConfig(instance.Default, "nginx", layout(instance.For("alpha").NginxIncludeDir, "")),
		instanceRootConfig(instance.Default, "apache", layout("/etc/apache2/sites-available", "")),
		instanceRootConfig(instance.Default, "apache", layout(instance.For("alpha").ApacheIncludeDir, "")),
	} {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("default accepted a non-compiled layout %+v", *cfg.ManagedApply)
		}
	}
}

// trustedInstanceTree builds trust/instances/alpha with root-helper.json for
// the current user and returns the location and the directories.
func trustedInstanceTree(t *testing.T, cfg RootConfig) (rootConfigLocation, string, string) {
	t.Helper()
	trust := filepath.Join(t.TempDir(), "etc")
	instances := filepath.Join(trust, "instances")
	alpha := filepath.Join(instances, "alpha")
	for _, dir := range []string{trust, instances, alpha} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	location := rootConfigLocation{path: filepath.Join(alpha, "root-helper.json"), trustRoot: trust, instance: "alpha"}
	payload, err := helperprotocol.CanonicalBytes(rootConfigWire(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(location.path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return location, trust, instances
}

func TestLoadRootConfigForBindsInstanceAndTrustsAncestors(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid64, _ := strconv.ParseUint(current.Uid, 10, 32)
	uid := uint32(uid64)
	valid := instanceRootConfig("alpha", "nginx", instanceLayout("alpha", instance.For("alpha").NginxIncludeDir, ""))
	valid.AgentUser, valid.AgentUID = current.Username, uid

	location, _, _ := trustedInstanceTree(t, valid)
	cfg, err := loadRootConfig(location, uid, user.Lookup)
	if err != nil {
		t.Fatalf("trusted instance configuration rejected: %v", err)
	}
	if cfg.instance != "alpha" {
		t.Fatalf("loaded configuration bound to %q, want alpha", cfg.instance)
	}
	if err := writeRootConfig(location, cfg, uid); err != nil {
		t.Fatalf("trusted instance configuration not written: %v", err)
	}

	t.Run("configuration of B", func(t *testing.T) {
		foreign := instanceRootConfig("beta", "nginx", instanceLayout("beta", instance.For("beta").NginxIncludeDir, ""))
		foreign.AgentUser, foreign.AgentUID = current.Username, uid
		location, _, _ := trustedInstanceTree(t, foreign)
		if _, err := loadRootConfig(location, uid, user.Lookup); err == nil {
			t.Fatal("helper alpha loaded the configuration of beta")
		}
		if err := writeRootConfig(location, foreign, uid); err == nil {
			t.Fatal("helper alpha wrote the configuration of beta")
		}
	})
	t.Run("default configuration", func(t *testing.T) {
		foreign := instanceRootConfig(instance.Default, "nginx", instanceLayout(instance.Default, "/etc/nginx/conf.d", ""))
		foreign.AgentUser, foreign.AgentUID = current.Username, uid
		location, _, _ := trustedInstanceTree(t, foreign)
		if _, err := loadRootConfig(location, uid, user.Lookup); err == nil {
			t.Fatal("helper alpha loaded the default configuration")
		}
	})
	for name, mode := range map[string]os.FileMode{"group-writable": 0o775, "world-writable": 0o757} {
		t.Run(name+" instances directory", func(t *testing.T) {
			location, _, instances := trustedInstanceTree(t, valid)
			if err := os.Chmod(instances, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := loadRootConfig(location, uid, user.Lookup); err == nil || !strings.Contains(err.Error(), instances) {
				t.Fatalf("configuration under a %s instances directory loaded: %v", name, err)
			}
			if err := writeRootConfig(location, valid, uid); err == nil {
				t.Fatalf("configuration written under a %s instances directory", name)
			}
		})
	}
	t.Run("group-writable trust root", func(t *testing.T) {
		location, trust, _ := trustedInstanceTree(t, valid)
		if err := os.Chmod(trust, 0o775); err != nil {
			t.Fatal(err)
		}
		if _, err := loadRootConfig(location, uid, user.Lookup); err == nil {
			t.Fatal("configuration under a group-writable trust root loaded")
		}
	})
	t.Run("symlinked instances directory", func(t *testing.T) {
		location, trust, instances := trustedInstanceTree(t, valid)
		real := filepath.Join(trust, "real-instances")
		if err := os.Rename(instances, real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, instances); err != nil {
			t.Fatal(err)
		}
		if _, err := loadRootConfig(location, uid, user.Lookup); err == nil {
			t.Fatal("configuration behind a symlinked instances directory loaded")
		}
		if err := writeRootConfig(location, valid, uid); err == nil {
			t.Fatal("configuration written behind a symlinked instances directory")
		}
	})
	t.Run("outside the trust root", func(t *testing.T) {
		location, _, _ := trustedInstanceTree(t, valid)
		location.trustRoot = filepath.Join(t.TempDir(), "elsewhere")
		if _, err := loadRootConfig(location, uid, user.Lookup); err == nil {
			t.Fatal("configuration outside the trust root loaded")
		}
	})
	t.Run("compiled location", func(t *testing.T) {
		location, err := rootConfigLocationFor("alpha")
		if err != nil || location.path != "/etc/nurproxy-agent/instances/alpha/root-helper.json" || location.trustRoot != "/etc/nurproxy-agent" {
			t.Fatalf("rootConfigLocationFor(alpha) = %+v, %v", location, err)
		}
		if _, err := rootConfigLocationFor("../alpha"); err == nil {
			t.Fatal("invalid instance got a configuration location")
		}
		if _, err := LoadRootConfigFor("../alpha"); err == nil {
			t.Fatal("LoadRootConfigFor accepted an invalid instance")
		}
	})
}

func TestNewEngineValidatesAgainstBoundInstance(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal, err := NewJournal(filepath.Join(dir, "journal"), uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := instanceRootConfig("alpha", "nginx", instanceLayout("alpha", instance.For("alpha").NginxIncludeDir, ""))
	if _, err := NewEngine(cfg, cfg.ExpectedBuildID, journal, key, nil); err == nil {
		t.Fatal("engine accepted a named configuration that was not loaded for its instance")
	}
	cfg.instance = "alpha"
	if _, err := NewEngine(cfg, cfg.ExpectedBuildID, journal, key, nil); err != nil {
		t.Fatalf("engine rejected the configuration of its own instance: %v", err)
	}
	cfg.instance = "beta"
	if _, err := NewEngine(cfg, cfg.ExpectedBuildID, journal, key, nil); err == nil {
		t.Fatal("engine accepted a configuration bound to another instance")
	}
}

// TestValidateInstanceRuntimeRootRequiresTrustedAncestors (KN-6118): a named
// helper's store, staging and certificate dirs sit directly in
// instances/NAME. If that dir or an ancestor up to /var/lib/nurproxy-agent is
// writable by anyone but its owner, the agent could swap them; the helper
// refuses to start.
func TestValidateInstanceRuntimeRootRequiresTrustedAncestors(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid64, err := strconv.ParseUint(current.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	owner := uint32(uid64)
	base := t.TempDir()
	instances := filepath.Join(base, "instances")
	root := filepath.Join(instances, "edge2")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{base, instances, root} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateInstanceRuntimeRoot("edge2", base, owner); err != nil {
		t.Fatalf("trusted layout refused: %v", err)
	}
	if err := validateInstanceRuntimeRoot("", base, owner); err != nil {
		t.Fatalf("default instance: %v", err)
	}
	if err := validateInstanceRuntimeRoot("other", base, owner); err == nil {
		t.Fatal("missing instance dir accepted")
	}
	if err := validateInstanceRuntimeRoot("edge2", base, owner+1); err == nil {
		t.Fatal("instance dir owned by another user accepted")
	}
	if err := validateInstanceRuntimeRoot("../x", base, owner); err == nil {
		t.Fatal("invalid name accepted")
	}
	for _, dir := range []string{root, instances, base} {
		if err := os.Chmod(dir, 0o775); err != nil {
			t.Fatal(err)
		}
		if err := validateInstanceRuntimeRoot("edge2", base, owner); err == nil {
			t.Fatalf("group-writable %s accepted", dir)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A symlinked instance dir is refused too.
	target := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(instances, "edge3")); err != nil {
		t.Fatal(err)
	}
	if err := validateInstanceRuntimeRoot("edge3", base, owner); err == nil {
		t.Fatal("symlinked instance dir accepted")
	}
}

// TestOpenHelperStateRefusesUntrustedInstanceFirst guards where the KN-6118
// check sits: a group-writable instance directory stops the helper before it
// creates the attestation key or the journal in it, not after.
func TestOpenHelperStateRefusesUntrustedInstanceFirst(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid64, err := strconv.ParseUint(current.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	owner := uint32(uid64)
	base := t.TempDir()
	root := filepath.Join(base, "instances", "edge2")
	store := filepath.Join(root, "helper")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{base, filepath.Dir(root), root} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	config := RootConfig{AttestationPrivateKeyFile: filepath.Join(root, "attestation.key"), StoreDir: store}
	validate := func(name string) error { return validateInstanceRuntimeRoot(name, base, owner) }

	if err := os.Chmod(root, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openHelperState("edge2", config, owner, validate); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("group-writable instance dir: err = %v, want the trust check to refuse it", err)
	}
	for _, path := range []string{config.AttestationPrivateKeyFile, store} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("%s was created before the instance dir was checked (err = %v)", path, err)
		}
	}

	// The same layout, trusted, gets its key and journal.
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	key, journal, err := openHelperState("edge2", config, owner, validate)
	if err != nil || len(key) != ed25519.PrivateKeySize || journal == nil {
		t.Fatalf("trusted instance dir: key %d bytes, journal %v, err %v", len(key), journal, err)
	}
}
