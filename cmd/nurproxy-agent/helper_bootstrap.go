//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/helper"
	"github.com/NurRobin/NurProxy/internal/agent/helperclient"
	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/agent/proxy"
	"github.com/NurRobin/NurProxy/internal/agent/recoverycontrol"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
	"github.com/google/uuid"
)

type helperBootstrapConfigInput struct {
	AgentID, AgentUser, BuildID, HelperInstanceID, AttestationKeyID string
	AgentUID                                                        uint32
	Authority                                                       recoverycontrol.AuthorityPin
	ProxyKind, ProxyBinary, ProxyVersion                            string
	DebianLayout                                                    bool
	// Instance is the agent instance the helper serves; "" is the default.
	Instance string
}

func validateHelperBootstrapInvocation(effectiveUID int, buildID, orchestrator, proxyKind string) error {
	if effectiveUID != 0 || strings.TrimSpace(buildID) == "" || strings.TrimSpace(orchestrator) == "" || (proxyKind != "nginx" && proxyKind != "apache") {
		return fmt.Errorf("helper-bootstrap requires root, immutable build identity, explicit orchestrator URL and nginx/apache kind")
	}
	return nil
}

func cmdHelperBootstrap(args []string) {
	fs := flag.NewFlagSet("helper-bootstrap", flag.ExitOnError)
	orchestrator := fs.String("orchestrator", "", "Trusted orchestrator URL")
	proxyKind := fs.String("proxy-kind", "", "Pinned existing proxy kind: nginx or apache")
	instanceName := fs.String("instance", "", "Agent instance the helper serves (default: the unnamed instance)")
	dataDir := fs.String("data-dir", "", "Unprivileged agent state directory (default: the instance's, /var/lib/nurproxy-agent/state)")
	agentUser := fs.String("agent-user", "", "Dedicated main-agent system user (default: nurproxy, nurproxy-NAME for a named instance)")
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		log.Fatalf("Root helper bootstrap refused: positional arguments are unsupported")
	}
	if err := validateHelperBootstrapInvocation(os.Geteuid(), version, *orchestrator, *proxyKind); err != nil {
		log.Fatalf("Root helper bootstrap refused: %v", err)
	}
	name, err := helperBootstrapInstance(*instanceName)
	if err != nil {
		log.Fatalf("Root helper bootstrap refused: %v", err)
	}
	paths := instance.For(name)
	*dataDir, *agentUser = helperBootstrapDefaults(name, *dataDir, *agentUser)

	if err := prepareHelperBootstrapInstanceRoot(name); err != nil {
		log.Fatalf("Root helper bootstrap refused: %v", err)
	}

	agentID, err := readBootstrapIdentity(filepath.Join(*dataDir, "agent-id"), 256)
	if err != nil {
		log.Fatalf("Root helper bootstrap cannot read agent identity: %v", err)
	}
	token, err := readBootstrapIdentity(filepath.Join(*dataDir, "token"), 512)
	if err != nil {
		log.Fatalf("Root helper bootstrap cannot read agent credential: %v", err)
	}
	account, err := user.Lookup(*agentUser)
	if err != nil {
		log.Fatalf("Root helper bootstrap cannot resolve dedicated user: %v", err)
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || uid == 0 {
		log.Fatalf("Root helper bootstrap dedicated user identity is invalid")
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil || gid == 0 {
		log.Fatalf("Root helper bootstrap dedicated group identity is invalid")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	remote, err := recoverycontrol.NewHTTP(*orchestrator, agentID, token, nil)
	if err != nil {
		log.Fatalf("Root helper bootstrap recovery authority client failed: %v", err)
	}
	authority, err := remote.Authority(ctx)
	if err != nil {
		log.Fatalf("Root helper bootstrap cannot authenticate recovery authority: %v", err)
	}
	binary, proxyVersion, debian, err := discoverBootstrapProxy(ctx, *proxyKind)
	if err != nil {
		log.Fatalf("Root helper bootstrap cannot pin local proxy: %v", err)
	}

	if err := prepareHelperBootstrapInstanceDirs(name, uint32(gid)); err != nil {
		log.Fatalf("Root helper bootstrap cannot prepare the instance's helper directories: %v", err)
	}
	config, loadErr := helper.LoadRootConfigFor(name)
	if loadErr == nil {
		if config.AgentID != agentID || config.AgentUser != *agentUser || config.AgentUID != uint32(uid) ||
			config.OrchestratorKeyID != authority.KeyID || config.OrchestratorPublicKeyText != authority.PublicKeyText ||
			config.ProxyTarget.Kind != *proxyKind || config.ProxyTarget.Binary != binary {
			log.Fatalf("Root helper bootstrap refuses implicit trust or target rotation")
		}
		if _, err := helper.RefreshRootConfigBuildIDFor(name, version); err != nil {
			log.Fatalf("Root helper bootstrap cannot refresh build binding: %v", err)
		}
		config.ExpectedBuildID = version
		// The firewall is host-wide: only the default instance's helper may
		// change it.
		if instance.IsDefault(name) && config.FirewallTarget == nil && trustedBootstrapFile("/usr/sbin/ufw") {
			config.FirewallTarget = &helper.FirewallTargetConfig{Backend: "ufw", Binary: "/usr/sbin/ufw"}
			if err := helper.WriteRootConfigFor(name, config); err != nil {
				log.Fatalf("Root helper bootstrap cannot add compiled firewall mapping: %v", err)
			}
		}
	} else if !os.IsNotExist(rootHelperCause(loadErr)) {
		log.Fatalf("Root helper bootstrap found an untrusted existing configuration: %v", loadErr)
	} else {
		instanceID := "helper-" + uuid.NewString()
		attestationID := "attestation-" + uuid.NewString()
		config, err = buildRootHelperConfig(helperBootstrapConfigInput{
			AgentID: agentID, AgentUser: *agentUser, AgentUID: uint32(uid), BuildID: version,
			HelperInstanceID: instanceID, AttestationKeyID: attestationID, Authority: authority,
			ProxyKind: *proxyKind, ProxyBinary: binary, ProxyVersion: proxyVersion, DebianLayout: debian,
			Instance: name,
		})
		if err != nil {
			log.Fatalf("Root helper bootstrap cannot compile root trust: %v", err)
		}
		if instance.IsDefault(name) && trustedBootstrapFile("/usr/sbin/ufw") {
			config.FirewallTarget = &helper.FirewallTargetConfig{Backend: "ufw", Binary: "/usr/sbin/ufw"}
		}
		if _, err := helper.LoadOrCreateAttestationKey(config.AttestationPrivateKeyFile); err != nil {
			log.Fatalf("Root helper bootstrap cannot create attestation identity: %v", err)
		}
		if err := helper.WriteRootConfigFor(name, config); err != nil {
			log.Fatalf("Root helper bootstrap cannot install root trust: %v", err)
		}
	}
	privateKey, err := helper.LoadOrCreateAttestationKey(config.AttestationPrivateKeyFile)
	if err != nil {
		log.Fatalf("Root helper bootstrap cannot load attestation identity: %v", err)
	}
	if err := activateHelperSocket(ctx, paths); err != nil {
		log.Fatalf("Root helper bootstrap cannot activate helper socket: %v", err)
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	pin := helperclient.Pin{HelperInstanceID: config.HelperInstanceID, AttestationKeyID: config.AttestationKeyID, AttestationPublicKey: base64.RawURLEncoding.EncodeToString(publicKey)}
	if err := dropHelperBootstrapPrivileges(uint32(uid), uint32(gid)); err != nil {
		log.Fatalf("Root helper bootstrap cannot enter dedicated agent identity: %v", err)
	}
	client, err := helperclient.New(paths.HelperSocket, agentID, version, pin)
	if err != nil {
		log.Fatalf("Root helper bootstrap cannot create verified local client: %v", err)
	}
	signed, err := client.SignedHello(ctx)
	if err != nil {
		log.Fatalf("Root helper bootstrap local attestation failed: %v", err)
	}
	payload, err := helperprotocol.CanonicalBytes(signed)
	if err != nil {
		log.Fatalf("Root helper bootstrap cannot encode enrollment: %v", err)
	}
	fmt.Println(string(payload))
}

// buildRootHelperConfig compiles the root helper's configuration for the
// instance input.Instance. Every mutable path comes from instance.For: the
// default instance writes into the host's own vhost layout, a named instance
// only into its own include directory and its own helper directories.
func buildRootHelperConfig(input helperBootstrapConfigInput) (helper.RootConfig, error) {
	if err := instance.Validate(input.Instance); err != nil {
		return helper.RootConfig{}, err
	}
	paths := instance.For(input.Instance)
	named := !instance.IsDefault(input.Instance)
	var available, enabled, unit, pkg string
	var roots []string
	switch input.ProxyKind {
	case "nginx":
		unit, pkg, roots = "nginx.service", "nginx", []string{"/etc/nginx"}
		if input.DebianLayout {
			available, enabled = "/etc/nginx/sites-available", "/etc/nginx/sites-enabled"
		} else {
			available = "/etc/nginx/conf.d"
		}
		if named {
			available, enabled = paths.NginxIncludeDir, ""
		}
	case "apache":
		pkg = "apache2"
		if input.DebianLayout {
			unit, roots, available, enabled = "apache2.service", []string{"/etc/apache2"}, "/etc/apache2/sites-available", "/etc/apache2/sites-enabled"
		} else {
			unit, roots, available = "httpd.service", []string{"/etc/httpd"}, "/etc/httpd/conf.d"
		}
		if named {
			available, enabled = paths.ApacheInclude(roots[0]), ""
		}
	default:
		return helper.RootConfig{}, fmt.Errorf("unsupported managed proxy kind")
	}
	systemctl := "/usr/bin/systemctl"
	if _, err := os.Stat(systemctl); err != nil {
		systemctl = "/bin/systemctl"
	}
	config := helper.RootConfig{
		AgentID: input.AgentID, HelperInstanceID: input.HelperInstanceID, ExpectedBuildID: input.BuildID,
		AgentUser: input.AgentUser, AgentUID: input.AgentUID,
		OrchestratorKeyID: input.Authority.KeyID, OrchestratorPublicKeyText: input.Authority.PublicKeyText,
		AttestationKeyID: input.AttestationKeyID, AttestationPrivateKeyFile: filepath.Join(paths.HelperStoreDir, "attestation.key"),
		StoreDir:      paths.HelperStoreDir,
		ProxyTarget:   helper.ProxyTargetConfig{Kind: input.ProxyKind, Binary: input.ProxyBinary, Unit: unit, SystemctlBinary: systemctl, ConfigRoots: roots},
		PackageTarget: helper.PackageTargetConfig{Manager: "/usr/bin/apt-get", Package: pkg},
		ManagedApply: &helper.ManagedApplyTargetConfig{
			StagingDir: paths.HelperStagingDir, AvailableDir: available, EnabledDir: enabled,
			CertificateDir: paths.CertDir, CustomPolicyVersion: input.ProxyKind + "-managed-v1", ProxyVersion: input.ProxyVersion,
		},
	}
	if err := config.ValidateFor(input.Instance); err != nil {
		return helper.RootConfig{}, err
	}
	return config, nil
}

func discoverBootstrapProxy(ctx context.Context, kind string) (string, string, bool, error) {
	candidates := map[string][]string{"nginx": {"nginx"}, "apache": {"apachectl", "apache2ctl", "httpd", "apache2"}}[kind]
	for _, candidate := range candidates {
		binary, err := exec.LookPath(candidate)
		if err != nil {
			continue
		}
		binary, err = filepath.EvalSymlinks(binary)
		if err != nil {
			continue
		}
		args := []string{"-v"}
		output, _ := exec.CommandContext(ctx, binary, args...).CombinedOutput()
		versionText := proxy.ParseVersion(proxy.Kind(kind), string(output))
		if versionText == "" {
			versionText = "unknown"
		}
		debian := (kind == "nginx" && directoryExists("/etc/nginx/sites-available") && directoryExists("/etc/nginx/sites-enabled")) ||
			(kind == "apache" && directoryExists("/etc/apache2/sites-available") && directoryExists("/etc/apache2/sites-enabled"))
		return binary, versionText, debian, nil
	}
	return "", "", false, fmt.Errorf("no trusted %s binary was found", kind)
}

func readBootstrapIdentity(path string, maxBytes int64) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > maxBytes || info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("identity file is missing or unbounded")
	}
	payload, err := os.ReadFile(path)
	identity := strings.TrimSpace(string(payload))
	if err != nil || identity == "" || strings.ContainsAny(identity, "/\\\x00\r\n\t ") {
		return "", fmt.Errorf("identity file content is invalid")
	}
	return identity, nil
}

func directoryExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func trustedBootstrapFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm()&0o022 == 0
}

func activateHelperSocket(ctx context.Context, paths instance.Paths) error {
	for _, args := range helperSocketActivation(paths) {
		command := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
		command.Stdout, command.Stderr = os.Stderr, os.Stderr
		if err := command.Run(); err != nil {
			return err
		}
	}
	return nil
}

// helperSocketActivation is the systemctl calls that start the instance's
// helper socket: nurproxy-agent-helper.socket for the default instance,
// nurproxy-agent-helper@NAME.socket for a named one.
func helperSocketActivation(paths instance.Paths) [][]string {
	return [][]string{{"reset-failed", paths.HelperServiceUnit}, {"enable", "--now", paths.HelperSocketUnit}}
}

// helperBootstrapInstance validates the --instance value and normalizes the
// default instance to "".
func helperBootstrapInstance(name string) (string, error) {
	if err := instance.Validate(name); err != nil {
		return "", err
	}
	if instance.IsDefault(name) {
		return "", nil
	}
	return name, nil
}

// helperBootstrapDefaults fills the data dir and agent user the operator left
// unset from the instance: its own state dir, and nurproxy or nurproxy-NAME.
func helperBootstrapDefaults(name, dataDir, agentUser string) (string, string) {
	if dataDir == "" {
		dataDir = instance.For(name).DataDir
	}
	if agentUser == "" {
		agentUser = "nurproxy"
		if !instance.IsDefault(name) {
			agentUser = "nurproxy-" + name
		}
	}
	return dataDir, agentUser
}

// helperConfigDirs are the directories a named instance's root-helper.json
// needs below /etc/nurproxy-agent, parents first. The default instance's
// configuration sits in /etc/nurproxy-agent itself, which the package creates.
func helperConfigDirs(name string) []string {
	if instance.IsDefault(name) {
		return nil
	}
	dir := filepath.Dir(instance.For(name).HelperConfig)
	return []string{filepath.Dir(dir), dir}
}

// prepareHelperBootstrapInstanceRoot creates a named instance's configuration
// directories root-owned 0755, so they pass the ancestor check of
// root-helper.json (a directory that exists is left as it is and checked
// there), and refuses an instance directory under /var/lib/nurproxy-agent
// the unprivileged agent could write (KN-6118).
func prepareHelperBootstrapInstanceRoot(name string) error {
	for _, dir := range helperConfigDirs(name) {
		if err := ensureHelperConfigDir(dir, 0o755, 0); err != nil {
			return err
		}
	}
	return validateHelperInstanceRuntimeRoot(name)
}

// ensureHelperConfigDir and validateHelperInstanceRuntimeRoot are swapped in
// tests, which cannot create root-owned directories.
var (
	ensureHelperConfigDir             = ensureRootDirectory
	validateHelperInstanceRuntimeRoot = helper.ValidateInstanceRuntimeRoot
)

// prepareHelperBootstrapInstanceDirs creates a named instance's helper store
// and certificate directory (root, 0700) and its staging directory (root and
// the agent's group, 0770), the layout the package lays down for the default
// instance. Existing ones are kept when they are root-owned real directories
// without access for others.
func prepareHelperBootstrapInstanceDirs(name string, agentGID uint32) error {
	if instance.IsDefault(name) {
		return nil
	}
	paths := instance.For(name)
	for _, dir := range []struct {
		path string
		mode os.FileMode
		gid  uint32
	}{
		{paths.HelperStoreDir, 0o700, 0},
		{paths.CertDir, 0o700, 0},
		{paths.HelperStagingDir, 0o770, agentGID},
	} {
		if err := ensureRootDirectory(dir.path, dir.mode, dir.gid); err != nil {
			return err
		}
	}
	return nil
}

// ensureRootDirectory creates path with mode, owned by root and gid, when it
// is missing. An existing path must be a real directory owned by root that
// grants nothing to others and no group write beyond what mode grants.
func ensureRootDirectory(path string, mode os.FileMode, gid uint32) error {
	if err := os.Mkdir(path, mode); err == nil {
		if err := os.Lchown(path, 0, int(gid)); err != nil {
			return err
		}
		return os.Chmod(path, mode)
	} else if !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !ok || stat.Uid != 0 ||
		info.Mode().Perm()&^mode != 0 || info.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("%s exists but is not a root-owned directory with mode %o or narrower", path, mode)
	}
	return nil
}

func rootHelperCause(err error) error {
	for {
		unwrapped, ok := err.(interface{ Unwrap() error })
		if !ok || unwrapped.Unwrap() == nil {
			return err
		}
		err = unwrapped.Unwrap()
	}
}
