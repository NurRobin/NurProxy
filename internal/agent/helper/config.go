package helper

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/agent/instance"
	"github.com/NurRobin/NurProxy/internal/shared/helperprotocol"
)

const MaxRootConfigBytes = 64 << 10

type RootConfig struct {
	AgentID                   string                    `json:"agent_id"`
	HelperInstanceID          string                    `json:"helper_instance_id"`
	ExpectedBuildID           string                    `json:"expected_build_id"`
	AgentUser                 string                    `json:"agent_user"`
	AgentUID                  uint32                    `json:"agent_uid"`
	OrchestratorKeyID         string                    `json:"orchestrator_key_id"`
	OrchestratorPublicKeyText string                    `json:"orchestrator_public_key"`
	AttestationKeyID          string                    `json:"attestation_key_id"`
	AttestationPrivateKeyFile string                    `json:"attestation_private_key_file"`
	StoreDir                  string                    `json:"store_dir"`
	ProxyTarget               ProxyTargetConfig         `json:"proxy_target"`
	PackageTarget             PackageTargetConfig       `json:"package_target"`
	FirewallTarget            *FirewallTargetConfig     `json:"firewall_target"`
	ManagedApply              *ManagedApplyTargetConfig `json:"managed_apply"`
	// IdleExitSeconds is how long the helper may sit without requests before
	// it exits; systemd starts it again on the next connection. Absent means
	// DefaultIdleExit, 0 means never exit.
	IdleExitSeconds *int64 `json:"idle_exit_seconds,omitempty"`

	// instance is the agent instance whose compiled paths this configuration
	// was loaded and validated for. It never comes from the JSON: only
	// LoadRootConfigFor sets it, and NewEngine validates against it. Empty is
	// the default instance.
	instance string
}

// rootConfigWire is RootConfig without its methods, so decoding and encoding
// do not run the default-instance Validate on their own; callers validate for
// the instance they are bound to.
type rootConfigWire RootConfig

// rootConfigTrustRoot is the directory down from which every ancestor of a
// root configuration file must be root-owned and not group- or
// world-writable.
var rootConfigTrustRoot = filepath.Dir(DefaultRootConfigPath)

// rootConfigLocation is where one instance's root configuration lives.
type rootConfigLocation struct {
	path string
	// trustRoot is the highest directory whose ownership and mode are
	// checked; every directory from the file's parent up to it must be
	// trusted.
	trustRoot string
	instance  string
}

func defaultRootConfigLocation(path string) rootConfigLocation {
	return rootConfigLocation{path: path, trustRoot: filepath.Dir(path), instance: instance.Default}
}

func rootConfigLocationFor(name string) (rootConfigLocation, error) {
	if err := instance.Validate(name); err != nil {
		return rootConfigLocation{}, fmt.Errorf("invalid helper instance: %w", err)
	}
	return rootConfigLocation{path: instance.For(name).HelperConfig, trustRoot: rootConfigTrustRoot, instance: name}, nil
}

const (
	// DefaultIdleExit is the idle period after which the helper exits when
	// root-helper.json does not set idle_exit_seconds.
	DefaultIdleExit = 2 * time.Minute
	// MinIdleExitSeconds keeps a configured idle exit well above systemd's
	// start rate limit and the helper's own start-up cost.
	MinIdleExitSeconds = 10
	// MaxIdleExitSeconds bounds the configurable idle period to one day.
	MaxIdleExitSeconds = 24 * 60 * 60
)

// IdleExit returns the configured idle period; zero means never exit.
func (c RootConfig) IdleExit() time.Duration {
	if c.IdleExitSeconds == nil {
		return DefaultIdleExit
	}
	return time.Duration(*c.IdleExitSeconds) * time.Second
}

func validIdleExitSeconds(value *int64) bool {
	return value == nil || *value == 0 || (*value >= MinIdleExitSeconds && *value <= MaxIdleExitSeconds)
}

type FirewallTargetConfig struct {
	Backend string `json:"backend"`
	Binary  string `json:"binary"`
}

func (c FirewallTargetConfig) Validate() error {
	if c.Backend != "ufw" || c.Binary != "/usr/sbin/ufw" || !trustedExecutableLocation(c.Binary) {
		return fmt.Errorf("firewall backend is not a compiled provenanced mapping")
	}
	return nil
}

type ManagedApplyTargetConfig struct {
	StagingDir          string `json:"staging_dir"`
	AvailableDir        string `json:"available_dir"`
	EnabledDir          string `json:"enabled_dir"`
	CertificateDir      string `json:"certificate_dir"`
	CustomPolicyVersion string `json:"custom_policy_version"`
	ProxyVersion        string `json:"proxy_version"`
}

// AuthDir is where basic-auth user files live: a sibling of CertificateDir that
// the proxy worker group may read, so certs/ (with plaintext keys) stays 0700.
func (c ManagedApplyTargetConfig) AuthDir() string {
	return filepath.Join(filepath.Dir(c.CertificateDir), "auth")
}

// ErrorPageDir is where the helper writes the custom error pages of managed
// routes: root:root 0755 beside the auth directory, under the same
// privileged parent, so the proxy workers can read the pages and the
// unprivileged agent cannot replace them. The built-in Caddy uses its own
// directory (proxy.BuiltinErrorPageDirName) in the same parent, so neither
// writer ever meets a directory the other one owns.
func (c ManagedApplyTargetConfig) ErrorPageDir() string {
	return filepath.Join(filepath.Dir(c.CertificateDir), "errorpages")
}

type PackageTargetConfig struct {
	Manager string `json:"manager"`
	Package string `json:"package"`
}

type ProxyTargetConfig struct {
	Kind            string   `json:"kind"`
	Binary          string   `json:"binary"`
	Unit            string   `json:"unit"`
	SystemctlBinary string   `json:"systemctl_binary"`
	ConfigRoots     []string `json:"config_roots"`
}

// Validate checks the configuration against the default instance's compiled
// paths. Use ValidateFor for a named instance.
func (c RootConfig) Validate() error {
	return c.ValidateFor(instance.Default)
}

// ValidateFor checks the configuration against the compiled paths of the
// instance name. A named instance's helper store, staging, certificate and
// vhost directories must be its own; the binding comes from instance.For,
// never from the configuration itself.
func (c RootConfig) ValidateFor(name string) error {
	if err := instance.Validate(name); err != nil {
		return fmt.Errorf("invalid helper instance: %w", err)
	}
	if !validConfigID(c.AgentID) || !validConfigID(c.HelperInstanceID) || !validConfigID(c.ExpectedBuildID) ||
		!validConfigID(c.AgentUser) || c.AgentUID == 0 ||
		!validConfigID(c.OrchestratorKeyID) || !validConfigID(c.AttestationKeyID) {
		return fmt.Errorf("invalid root configuration identity")
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(c.OrchestratorPublicKeyText)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid orchestrator verification key")
	}
	if err := validatePrivatePath(c.AttestationPrivateKeyFile); err != nil {
		return fmt.Errorf("invalid attestation key path: %w", err)
	}
	if err := validatePrivatePath(c.StoreDir); err != nil {
		return fmt.Errorf("invalid helper store path: %w", err)
	}
	if !instance.IsDefault(name) {
		store := instance.For(name).HelperStoreDir
		if !pathWithinAny(c.StoreDir, []string{store}) || c.AttestationPrivateKeyFile == store ||
			!pathWithinAny(c.AttestationPrivateKeyFile, []string{store}) {
			return fmt.Errorf("helper store or attestation key is outside the instance's helper store %s", store)
		}
	}
	if !validIdleExitSeconds(c.IdleExitSeconds) {
		return fmt.Errorf("idle_exit_seconds must be 0 or between %d and %d", MinIdleExitSeconds, MaxIdleExitSeconds)
	}
	if err := c.ProxyTarget.Validate(); err != nil {
		return fmt.Errorf("invalid proxy target: %w", err)
	}
	if err := c.PackageTarget.Validate(c.ProxyTarget.Kind); err != nil {
		return fmt.Errorf("invalid package target: %w", err)
	}
	if c.FirewallTarget != nil {
		if err := c.FirewallTarget.Validate(); err != nil {
			return fmt.Errorf("invalid firewall target: %w", err)
		}
	}
	if c.ManagedApply != nil {
		if err := c.ManagedApply.ValidateFor(name, c.ProxyTarget); err != nil {
			return fmt.Errorf("invalid managed apply target: %w", err)
		}
	}
	return nil
}

// Validate checks the layout against the default instance's compiled paths.
func (c ManagedApplyTargetConfig) Validate(proxyKind string) error {
	return c.ValidateFor(instance.Default, ProxyTargetConfig{Kind: proxyKind})
}

// ValidateFor checks the layout against the compiled paths of the instance
// name and the proxy target it writes for. The default instance writes into
// the host's own vhost layout; a named instance only into its own include
// directory, without an enabled directory. For Apache that is the include
// directory of the one server root the target's config roots lie in.
func (c ManagedApplyTargetConfig) ValidateFor(name string, target ProxyTargetConfig) error {
	proxyKind := target.Kind
	if err := instance.Validate(name); err != nil {
		return fmt.Errorf("invalid helper instance: %w", err)
	}
	paths := instance.For(name)
	named := !instance.IsDefault(name)
	if !validConfigID(c.CustomPolicyVersion) || validatePrivatePath(c.StagingDir) != nil || validatePrivatePath(c.CertificateDir) != nil ||
		c.StagingDir != paths.HelperStagingDir || c.CertificateDir != paths.CertDir {
		return fmt.Errorf("managed staging, certificate, or policy mapping is invalid")
	}
	switch proxyKind {
	case "nginx":
		if !validConfigID(c.ProxyVersion) {
			return fmt.Errorf("nginx version mapping is invalid")
		}
		validPair := (c.AvailableDir == "/etc/nginx/sites-available" && c.EnabledDir == "/etc/nginx/sites-enabled") ||
			(c.AvailableDir == "/etc/nginx/conf.d" && c.EnabledDir == "")
		if named {
			validPair = c.AvailableDir == paths.NginxIncludeDir && c.EnabledDir == ""
		}
		if !validPair {
			return fmt.Errorf("nginx managed directories are not a compiled layout")
		}
	case "apache":
		validPair := (c.AvailableDir == "/etc/apache2/sites-available" && c.EnabledDir == "/etc/apache2/sites-enabled") ||
			(c.AvailableDir == "/etc/httpd/conf.d" && c.EnabledDir == "")
		if named {
			serverRoot, ok := apacheServerRoot(target.ConfigRoots)
			validPair = ok && c.AvailableDir == paths.ApacheInclude(serverRoot) && c.EnabledDir == ""
		}
		if !validPair || (c.ProxyVersion != "" && !validConfigID(c.ProxyVersion)) {
			return fmt.Errorf("apache managed directories are not a compiled layout")
		}
	default:
		return fmt.Errorf("ordinary privileged apply is unsupported for this proxy kind")
	}
	return nil
}

// apacheServerRoot returns the one Apache server root (/etc/apache2 or
// /etc/httpd) that every config root lies in. Roots spanning both layouts, or
// none, give no server root.
func apacheServerRoot(configRoots []string) (string, bool) {
	serverRoot := ""
	for _, root := range configRoots {
		var found string
		for _, candidate := range []string{"/etc/apache2", "/etc/httpd"} {
			if pathWithinAny(root, []string{candidate}) {
				found = candidate
			}
		}
		if found == "" || (serverRoot != "" && serverRoot != found) {
			return "", false
		}
		serverRoot = found
	}
	return serverRoot, serverRoot != ""
}

func (c PackageTargetConfig) Validate(proxyKind string) error {
	if !trustedExecutableLocation(c.Manager) {
		return fmt.Errorf("package manager path is not allowed")
	}
	allowed := map[string]map[string]string{
		"/usr/bin/apt-get": {"nginx": "nginx", "apache": "apache2", "caddy": "caddy"},
	}
	packages, ok := allowed[c.Manager]
	if !ok || packages[proxyKind] != c.Package {
		return fmt.Errorf("package manager, backend, and package are not a compiled mapping")
	}
	return nil
}

func (c ProxyTargetConfig) Validate() error {
	allowed := map[string]struct {
		binaries map[string]bool
		units    map[string]bool
		roots    []string
	}{
		"nginx": {
			binaries: map[string]bool{"nginx": true},
			units:    map[string]bool{"nginx.service": true},
			roots:    []string{"/etc/nginx"},
		},
		"apache": {
			binaries: map[string]bool{"apachectl": true, "apache2ctl": true, "httpd": true, "apache2": true},
			units:    map[string]bool{"apache2.service": true, "httpd.service": true},
			roots:    []string{"/etc/apache2", "/etc/httpd"},
		},
		"caddy": {
			binaries: map[string]bool{"caddy": true},
			units:    map[string]bool{"caddy.service": true},
			roots:    []string{"/etc/caddy"},
		},
	}
	mapping, ok := allowed[c.Kind]
	if !ok || !mapping.binaries[filepath.Base(c.Binary)] || !mapping.units[c.Unit] {
		return fmt.Errorf("proxy kind, binary, or unit is not a compiled mapping")
	}
	if !trustedExecutableLocation(c.Binary) || (c.SystemctlBinary != "/usr/bin/systemctl" && c.SystemctlBinary != "/bin/systemctl") {
		return fmt.Errorf("proxy or systemctl binary path is not allowed")
	}
	if len(c.ConfigRoots) == 0 || len(c.ConfigRoots) > 8 {
		return fmt.Errorf("proxy config roots are not bounded")
	}
	seen := make(map[string]struct{}, len(c.ConfigRoots))
	for _, root := range c.ConfigRoots {
		if err := validatePrivatePath(root); err != nil || !pathWithinAny(root, mapping.roots) {
			return fmt.Errorf("proxy config root is outside the compiled backend layout")
		}
		if _, exists := seen[root]; exists {
			return fmt.Errorf("duplicate proxy config root")
		}
		seen[root] = struct{}{}
	}
	return nil
}

func trustedExecutableLocation(path string) bool {
	if err := validatePrivatePath(path); err != nil {
		return false
	}
	switch filepath.Dir(path) {
	case "/usr/bin", "/usr/sbin", "/bin", "/sbin":
		return true
	default:
		return false
	}
}

func pathWithinAny(path string, roots []string) bool {
	for _, root := range roots {
		if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (c RootConfig) OrchestratorPublicKey() ed25519.PublicKey {
	decoded, _ := base64.RawURLEncoding.Strict().DecodeString(c.OrchestratorPublicKeyText)
	return ed25519.PublicKey(append([]byte(nil), decoded...))
}

// LoadRootConfig reads the default instance's configuration from path.
func LoadRootConfig(path string) (RootConfig, error) {
	return loadRootConfig(defaultRootConfigLocation(path), 0, user.Lookup)
}

// LoadRootConfigFor reads and validates the configuration of the instance
// name from its compiled location.
func LoadRootConfigFor(name string) (RootConfig, error) {
	location, err := rootConfigLocationFor(name)
	if err != nil {
		return RootConfig{}, err
	}
	return loadRootConfig(location, 0, user.Lookup)
}

// WriteRootConfig writes the default instance's configuration to path.
func WriteRootConfig(path string, config RootConfig) error {
	return writeRootConfig(defaultRootConfigLocation(path), config, 0)
}

// WriteRootConfigFor validates config for the instance name and writes it to
// that instance's compiled location.
func WriteRootConfigFor(name string, config RootConfig) error {
	location, err := rootConfigLocationFor(name)
	if err != nil {
		return err
	}
	return writeRootConfig(location, config, 0)
}

func writeRootConfig(location rootConfigLocation, config RootConfig, expectedOwnerUID uint32) error {
	if err := config.ValidateFor(location.instance); err != nil {
		return err
	}
	path := location.path
	if err := validatePrivatePath(path); err != nil {
		return err
	}
	parent := filepath.Dir(path)
	if err := validateTrustedAncestors(parent, location.trustRoot, expectedOwnerUID); err != nil {
		return fmt.Errorf("root configuration parent is not trusted: %w", err)
	}
	payload, err := helperprotocol.CanonicalBytes(rootConfigWire(config))
	if err != nil || len(payload) > MaxRootConfigBytes {
		return fmt.Errorf("encode bounded root configuration")
	}
	temporary, err := os.CreateTemp(parent, ".root-helper-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return err
	}
	if _, err := temporary.Write(payload); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return syncDirectory(parent)
}

// RefreshRootConfigBuildID updates the default instance's configuration at
// path to buildID.
func RefreshRootConfigBuildID(path, buildID string) (bool, error) {
	return refreshRootConfigBuildID(defaultRootConfigLocation(path), buildID, 0, user.Lookup)
}

// RefreshRootConfigBuildIDFor updates the configuration of the instance name
// to buildID.
func RefreshRootConfigBuildIDFor(name, buildID string) (bool, error) {
	location, err := rootConfigLocationFor(name)
	if err != nil {
		return false, err
	}
	return refreshRootConfigBuildID(location, buildID, 0, user.Lookup)
}

// RootConfigRefresh is the outcome of refreshing one instance's root
// configuration.
type RootConfigRefresh struct {
	// Instance is the instance name, instance.Default for the default
	// configuration, or the raw directory name of a skipped entry.
	Instance string
	Changed  bool
	// Skipped says why an entry of the instances directory was not touched;
	// empty when it was refreshed or failed.
	Skipped string
	Err     error
}

// RefreshAllRootConfigBuildIDs updates the default instance's configuration
// and every /etc/nurproxy-agent/instances/NAME/root-helper.json to buildID.
// A failure for one instance does not stop the others; the returned error
// joins all failures.
func RefreshAllRootConfigBuildIDs(buildID string) ([]RootConfigRefresh, error) {
	return refreshAllRootConfigBuildIDs(defaultRootConfigLocation(DefaultRootConfigPath), rootConfigTrustRoot, buildID, 0, user.Lookup)
}

func refreshAllRootConfigBuildIDs(defaultLocation rootConfigLocation, trustRoot, buildID string, expectedOwnerUID uint32, lookup func(string) (*user.User, error)) ([]RootConfigRefresh, error) {
	var results []RootConfigRefresh
	var failures []error
	record := func(result RootConfigRefresh) {
		if result.Err != nil {
			result.Err = fmt.Errorf("instance %s: %w", result.Instance, result.Err)
			failures = append(failures, result.Err)
		}
		results = append(results, result)
	}
	changed, err := refreshRootConfigBuildID(defaultLocation, buildID, expectedOwnerUID, lookup)
	record(RootConfigRefresh{Instance: instance.Default, Changed: changed, Err: err})

	instancesDir := filepath.Join(trustRoot, "instances")
	info, err := os.Lstat(instancesDir)
	switch {
	case os.IsNotExist(err):
		return results, errors.Join(failures...)
	case err != nil:
		record(RootConfigRefresh{Instance: "instances", Err: err})
		return results, errors.Join(failures...)
	case !info.IsDir():
		record(RootConfigRefresh{Instance: "instances", Err: fmt.Errorf("%s is not a real directory", instancesDir)})
		return results, errors.Join(failures...)
	}
	entries, err := os.ReadDir(instancesDir)
	if err != nil {
		record(RootConfigRefresh{Instance: "instances", Err: err})
		return results, errors.Join(failures...)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			record(RootConfigRefresh{Instance: name, Skipped: "symlink"})
			continue
		}
		if instance.IsDefault(name) || instance.Validate(name) != nil {
			record(RootConfigRefresh{Instance: name, Skipped: "not a valid instance name"})
			continue
		}
		if !entry.IsDir() {
			record(RootConfigRefresh{Instance: name, Skipped: "not a directory"})
			continue
		}
		location := rootConfigLocation{
			path:      filepath.Join(instancesDir, name, filepath.Base(instance.For(name).HelperConfig)),
			trustRoot: trustRoot,
			instance:  name,
		}
		changed, err := refreshRootConfigBuildID(location, buildID, expectedOwnerUID, lookup)
		record(RootConfigRefresh{Instance: name, Changed: changed, Err: err})
	}
	return results, errors.Join(failures...)
}

func refreshRootConfigBuildID(location rootConfigLocation, buildID string, expectedOwnerUID uint32, lookup func(string) (*user.User, error)) (bool, error) {
	if !validConfigID(buildID) {
		return false, fmt.Errorf("invalid helper build identity")
	}
	config, err := loadRootConfig(location, expectedOwnerUID, lookup)
	if err != nil {
		if os.IsNotExist(rootCause(err)) {
			return false, nil
		}
		return false, err
	}
	if config.ExpectedBuildID == buildID {
		return false, nil
	}
	config.ExpectedBuildID = buildID
	if err := writeRootConfig(location, config, expectedOwnerUID); err != nil {
		return false, err
	}
	return true, nil
}

func loadRootConfig(location rootConfigLocation, expectedOwnerUID uint32, lookup func(string) (*user.User, error)) (RootConfig, error) {
	var zero RootConfig
	if err := validatePrivatePath(location.path); err != nil {
		return zero, fmt.Errorf("root configuration is not trusted: %w", err)
	}
	if err := validateTrustedAncestors(filepath.Dir(location.path), location.trustRoot, expectedOwnerUID); err != nil {
		return zero, fmt.Errorf("root configuration is not trusted: %w", err)
	}
	payload, err := readTrustedFile(location.path, expectedOwnerUID, MaxRootConfigBytes, false)
	if err != nil {
		return zero, fmt.Errorf("root configuration is not trusted: %w", err)
	}
	wire, err := helperprotocol.Decode[rootConfigWire](payload)
	if err != nil {
		return zero, fmt.Errorf("decode root configuration: %w", err)
	}
	cfg := RootConfig(wire)
	if err := cfg.ValidateFor(location.instance); err != nil {
		return zero, fmt.Errorf("decode root configuration: %w", err)
	}
	if !instance.IsDefault(location.instance) {
		cfg.instance = location.instance
	}
	account, err := lookup(cfg.AgentUser)
	if err != nil {
		return zero, fmt.Errorf("resolve configured agent user: %w", err)
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || uid != uint64(cfg.AgentUID) {
		return zero, fmt.Errorf("configured agent user and uid do not match")
	}
	return cfg, nil
}

func LoadOrCreateAttestationKey(path string) (ed25519.PrivateKey, error) {
	return loadOrCreateAttestationKey(path, 0)
}

func loadOrCreateAttestationKey(path string, expectedOwnerUID uint32) (ed25519.PrivateKey, error) {
	if payload, err := readTrustedFile(path, expectedOwnerUID, ed25519.PrivateKeySize, true); err == nil {
		if len(payload) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("attestation private key has invalid size")
		}
		return ed25519.PrivateKey(append([]byte(nil), payload...)), nil
	} else if !os.IsNotExist(rootCause(err)) {
		return nil, err
	}
	if err := validatePrivatePath(path); err != nil {
		return nil, err
	}
	parent := filepath.Dir(path)
	if err := validateTrustedDirectory(parent, expectedOwnerUID); err != nil {
		return nil, err
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate attestation key: %w", err)
	}
	tmp, err := os.CreateTemp(parent, ".attestation-key-*")
	if err != nil {
		return nil, fmt.Errorf("create attestation key temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	linked := false
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return nil, err
	}
	if _, err := tmp.Write(privateKey); err != nil {
		return nil, fmt.Errorf("write attestation key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return nil, fmt.Errorf("sync attestation key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("close attestation key: %w", err)
	}
	if err := os.Link(tmpPath, path); err != nil {
		if !os.IsExist(err) {
			return nil, fmt.Errorf("install attestation key: %w", err)
		}
	} else {
		linked = true
	}
	if linked {
		if err := syncDirectory(parent); err != nil {
			return nil, err
		}
	}
	payload, err := readTrustedFile(path, expectedOwnerUID, ed25519.PrivateKeySize, true)
	if err != nil {
		return nil, err
	}
	if len(payload) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("attestation private key has invalid size")
	}
	return ed25519.PrivateKey(append([]byte(nil), payload...)), nil
}

// instanceRuntimeTrustRoot is the directory down from which every ancestor of
// a named instance's helper store, staging and certificate directories must be
// root-owned and not group- or world-writable.
const instanceRuntimeTrustRoot = "/var/lib/nurproxy-agent"

// ValidateInstanceRuntimeRoot checks, for a named instance, that its directory
// under /var/lib/nurproxy-agent/instances and every ancestor up to
// /var/lib/nurproxy-agent are root-owned real directories that nobody else may
// write. The helper store (with the attestation key and journal), staging,
// certificate, auth and error page directories all sit directly in that
// directory: if the unprivileged agent could write it, or an ancestor, it
// could rename them and point the root helper's writes elsewhere. The default
// instance's directories are laid out by the package and need no check here.
func ValidateInstanceRuntimeRoot(name string) error {
	return validateInstanceRuntimeRoot(name, instanceRuntimeTrustRoot, 0)
}

// validateInstanceRuntimeRoot is ValidateInstanceRuntimeRoot with the instance
// paths rebased from /var/lib/nurproxy-agent onto trustRoot, for tests.
func validateInstanceRuntimeRoot(name, trustRoot string, expectedOwnerUID uint32) error {
	if err := instance.Validate(name); err != nil {
		return fmt.Errorf("invalid helper instance: %w", err)
	}
	if instance.IsDefault(name) {
		return nil
	}
	rel, err := filepath.Rel(instanceRuntimeTrustRoot, instance.For(name).Root)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("instance directory is not below %s", instanceRuntimeTrustRoot)
	}
	if err := validateTrustedAncestors(filepath.Join(trustRoot, rel), trustRoot, expectedOwnerUID); err != nil {
		return fmt.Errorf("instance directory is not trusted: %w", err)
	}
	return nil
}

// openHelperState loads (or creates) the helper's attestation key and opens
// its journal, after validateRoot has accepted the instance's runtime
// directory. The order is the point (KN-6118): both create files under the
// instance directory, so a directory the agent could write must be refused
// before either touches it. ownerUID is the owner the key and journal must
// have (root outside tests).
func openHelperState(name string, config RootConfig, ownerUID uint32, validateRoot func(string) error) (ed25519.PrivateKey, *Journal, error) {
	if err := validateRoot(name); err != nil {
		return nil, nil, err
	}
	key, err := loadOrCreateAttestationKey(config.AttestationPrivateKeyFile, ownerUID)
	if err != nil {
		return nil, nil, fmt.Errorf("load helper attestation key: %w", err)
	}
	journal, err := NewJournal(config.StoreDir, ownerUID)
	if err != nil {
		return nil, nil, fmt.Errorf("open helper journal: %w", err)
	}
	return key, journal, nil
}

// validateTrustedAncestors checks every directory from dir up to and
// including trustRoot: each must be a real directory (no symlink) owned by
// expectedOwnerUID and not group- or world-writable. Otherwise whoever may
// write to an intermediate directory could swap the configuration's parent.
func validateTrustedAncestors(dir, trustRoot string, expectedOwnerUID uint32) error {
	if validatePrivatePath(dir) != nil || validatePrivatePath(trustRoot) != nil || !pathWithinAny(dir, []string{trustRoot}) {
		return fmt.Errorf("directory %s is not within the trusted root %s", dir, trustRoot)
	}
	for current := dir; ; current = filepath.Dir(current) {
		if err := validateTrustedDirectory(current, expectedOwnerUID); err != nil {
			return fmt.Errorf("%s: %w", current, err)
		}
		if current == trustRoot {
			return nil
		}
	}
}

func validConfigID(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("._:-", r) {
			return false
		}
	}
	return true
}

func validatePrivatePath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return fmt.Errorf("path must be canonical, absolute, and non-root")
	}
	for _, blocked := range []string{"/proc", "/sys", "/dev", "/run/user"} {
		if path == blocked || strings.HasPrefix(path, blocked+"/") {
			return fmt.Errorf("path is under a prohibited virtual filesystem")
		}
	}
	return nil
}

func rootCause(err error) error {
	for {
		unwrapped, ok := err.(interface{ Unwrap() error })
		if !ok || unwrapped.Unwrap() == nil {
			return err
		}
		err = unwrapped.Unwrap()
	}
}
