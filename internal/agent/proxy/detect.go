// Package proxy provides read-only detection of reverse proxies installed on
// the agent host. Phase 0 (§13.0, §2.1, §9) of the external-proxies design: it
// manages nothing, writes no files, and does not change the running Caddy path.
// It only identifies which proxy (caddy / nginx / apache) is installed, parses
// its version, resolves its config dir / binary / log paths using the §9 OS
// defaults, and — when :80/:443 is occupied — reports which process holds the
// port (§2.1).
//
// The parsing helpers (version-string parsing, ss-output parsing, path
// resolution) are pure functions so they can be unit-tested with captured
// sample outputs, no real host required.
package proxy

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/NurRobin/NurProxy/internal/agent/certdiscover"
	"github.com/NurRobin/NurProxy/internal/shared/models"
	"github.com/NurRobin/NurProxy/internal/shared/netdiscover"
	"github.com/NurRobin/NurProxy/internal/shared/nginxdiscover"
)

// Kind identifies a supported reverse-proxy implementation.
type Kind string

const (
	KindUnknown Kind = ""
	KindCaddy   Kind = "caddy"
	KindNginx   Kind = "nginx"
	KindApache  Kind = "apache"
	// KindCustom is an operator-defined proxy engine NurProxy has no native
	// renderer for (e.g. HAProxy, Traefik, lighttpd). It is configured entirely
	// on the agent host — a config template plus reload/test commands — so the
	// host operator, who already owns the host, opts in locally. It is never
	// auto-detected; the operator selects proxy_type=custom explicitly (§9).
	KindCustom Kind = "custom"
)

// Detection is the read-only result reported to the orchestrator at adoption /
// heartbeat. It describes what proxy (if any) is installed on the host and what
// is currently holding the HTTP/HTTPS ports.
type Detection struct {
	// Installed reports whether a supported proxy binary was found.
	Installed bool `json:"installed"`
	// Kind is the detected proxy type (caddy / nginx / apache), empty if none.
	Kind Kind `json:"kind"`
	// Version is the parsed version string (e.g. "1.24.0"), empty if unknown.
	Version string `json:"version,omitempty"`
	// BinaryPath is the absolute path to the resolved proxy binary.
	BinaryPath string `json:"binary_path,omitempty"`
	// ConfigDir is the resolved primary config directory (§9 OS defaults).
	ConfigDir string `json:"config_dir,omitempty"`
	// LogPaths are the discovered error/access log paths (§9 OS defaults).
	LogPaths []string `json:"log_paths,omitempty"`
	// PortConflicts lists the holders of :80/:443 when those ports are occupied.
	PortConflicts []PortConflict `json:"port_conflicts,omitempty"`
	// DiscoveredUpstreams are the backend targets the host proxy already points at,
	// scanned read-only from its config (§52) so the dashboard can suggest them as
	// Servers. nginx only for now; empty otherwise.
	DiscoveredUpstreams []nginxdiscover.Upstream `json:"discovered_upstreams,omitempty"`
	// Networks are the IP subnets attached to the host's interfaces (§38), so the
	// dashboard can suggest a CIDR when adding a Server. Reported regardless of proxy.
	Networks []netdiscover.Network `json:"networks,omitempty"`
	// DiscoveredCerts are certificate bundles already on the host that the
	// operator can adopt (#80). Only scanned when a cert scanner is configured.
	DiscoveredCerts []models.DiscoveredCert `json:"discovered_certs,omitempty"`
}

// PortConflict identifies which process holds a listening port (§2.1). It is
// what turns "Caddy can't bind" into the actionable "nginx is holding :443".
type PortConflict struct {
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"` // e.g. "nginx"
	PID     int    `json:"pid,omitempty"`
}

// ToModel converts the agent-side Detection into the shared wire/storage model
// carried in the adoption + heartbeat payloads. The agent dials out only; this
// is the shape the orchestrator persists on the agent row and exposes read-only.
func (d Detection) ToModel() *models.ProxyDetection {
	m := &models.ProxyDetection{
		Installed:  d.Installed,
		Kind:       string(d.Kind),
		Version:    d.Version,
		BinaryPath: d.BinaryPath,
		ConfigDir:  d.ConfigDir,
		LogPaths:   d.LogPaths,
	}
	for _, c := range d.PortConflicts {
		m.PortConflicts = append(m.PortConflicts, models.ProxyPortConflict{
			Port:    c.Port,
			Process: c.Process,
			PID:     c.PID,
		})
	}
	for _, u := range d.DiscoveredUpstreams {
		m.DiscoveredUpstreams = append(m.DiscoveredUpstreams, models.DiscoveredUpstream{
			Scheme:      u.Scheme,
			Host:        u.Host,
			Port:        u.Port,
			ServerNames: u.ServerNames,
		})
	}
	for _, n := range d.Networks {
		m.Networks = append(m.Networks, models.DiscoveredNetwork{
			Interface:    n.Interface,
			Address:      n.Address,
			PrefixLength: n.PrefixLength,
			Network:      n.Network,
		})
	}
	m.DiscoveredCerts = d.DiscoveredCerts
	return m
}

// runner runs an external command and returns its combined output. It is a
// field on Detector so tests can inject captured sample outputs without a real
// host (the pure parsing helpers below are tested directly).
type runner func(ctx context.Context, name string, args ...string) (string, error)

// Detector performs read-only proxy detection. The zero value is usable on a
// real host; tests construct one with injected lookers/runners.
type Detector struct {
	// lookPath resolves a binary name to a path; defaults to exec.LookPath.
	lookPath func(string) (string, error)
	// run executes a command and returns combined stdout+stderr.
	run runner
	// listListeners returns the current listening sockets; defaults to ss.
	listListeners func(ctx context.Context) ([]listener, error)
	// resolveHolder is the fallback used to name the process holding a port when
	// `ss -ltnp` did not reveal it (an unprivileged agent can't see the process
	// column for another user's socket). It walks /proc to attribute the listening
	// socket to a pid + command, best-effort. Defaults to resolveHolderViaProc; a
	// nil resolver disables the fallback. Returns ok=false when it cannot attribute.
	resolveHolder func(port int) (process string, pid int, ok bool)
	// configDirOverride, when non-empty, replaces the §9-detected config dir for
	// both the reported ConfigDir and upstream discovery — so an operator who
	// points NurProxy at a non-default config tree (the §9 minority) has THAT
	// scanned, not the OS default. Set via WithConfigDir from the agent config.
	configDirOverride string
	// certScanner, when set, makes Detect report the certificate bundles on the
	// host (#80), including those the detected proxy's vhosts reference.
	certScanner    *certdiscover.Scanner
	certConfigRefs bool
	// ownConfigOnly limits upstream and certificate discovery to the config
	// dir itself: a named agent instance sharing the host proxy with others
	// must not report their files to its orchestrator (DEC-67).
	ownConfigOnly bool
}

// WithOwnConfigOnly limits discovery to the agent's own config dir (and its
// sites-enabled sibling), leaving out conf.d and the main config file.
func (d *Detector) WithOwnConfigOnly(own bool) *Detector {
	d.ownConfigOnly = own
	return d
}

// gatherConfig returns the config text discovery reads for kind.
func (d *Detector) gatherConfig(kind Kind, configDir string) string {
	if d.ownConfigOnly {
		// Only the operator-set dir counts as the instance's own; the OS
		// default belongs to whoever else runs the host proxy.
		if d.configDirOverride == "" {
			return ""
		}
		return gatherOwnConfig(d.configDirOverride)
	}
	if kind == KindApache {
		return gatherApacheConfig(configDir)
	}
	return gatherNginxConfig(configDir)
}

// gatherOwnConfig reads only configDir and, for a sites-available dir, its
// sites-enabled sibling: the files of one agent's own layout.
func gatherOwnConfig(configDir string) string {
	if configDir == "" {
		return ""
	}
	dirs := []string{configDir}
	if filepath.Base(configDir) == "sites-available" {
		dirs = append(dirs, filepath.Join(filepath.Dir(configDir), "sites-enabled"))
	}
	return readConfigTree(dirs, nil)
}

// WithCertScanner enables certificate discovery with the given base scanner.
// With configRefs, the pairs the detected nginx/apache config references are
// scanned too.
func (d *Detector) WithCertScanner(s certdiscover.Scanner, configRefs bool) *Detector {
	d.certScanner = &s
	d.certConfigRefs = configRefs
	return d
}

// CertScanner returns the configured scanner extended with the certificate
// pairs the host proxy's config references, or ok=false when certificate
// discovery is off. The agent uses it to load the bundle an operator adopts,
// so a load sees exactly the bundles a scan reports.
func (d *Detector) CertScanner() (certdiscover.Scanner, bool) {
	if d.certScanner == nil {
		return certdiscover.Scanner{}, false
	}
	s := *d.certScanner
	s.Refs = append([]certdiscover.Pair(nil), s.Refs...)
	if !d.certConfigRefs {
		return s, true
	}
	for _, c := range candidates {
		if c.kind != KindNginx && c.kind != KindApache {
			continue
		}
		if _, ok := d.resolveBinary(c.binaries); !ok {
			continue
		}
		configDir := ResolvePaths(c.kind).ConfigDir
		if d.configDirOverride != "" {
			configDir = d.configDirOverride
		}
		s.Refs = append(s.Refs, configCertRefs(c.kind, d.gatherConfig(c.kind, configDir))...)
		break
	}
	return s, true
}

// configCertRefs extracts the certificate pairs a proxy config serves.
func configCertRefs(kind Kind, config string) []certdiscover.Pair {
	var refs []certdiscover.Pair
	switch kind {
	case KindNginx:
		for _, r := range nginxdiscover.CertRefs(config, "/etc/nginx") {
			refs = append(refs, certdiscover.Pair{CertPath: r.CertPath, KeyPath: r.KeyPath, Source: certdiscover.SourceNginx})
		}
	case KindApache:
		root := firstExistingDir("/etc/apache2", "/etc/httpd")
		refs = certdiscover.ApacheRefs(config, root)
	}
	return refs
}

// WithConfigDir overrides the §9-detected config directory used for the reported
// ConfigDir and upstream discovery. Empty keeps the OS default. Returns the
// Detector for chaining (mirrors the agent's NewHolder(...).With... style).
func (d *Detector) WithConfigDir(dir string) *Detector {
	d.configDirOverride = strings.TrimSpace(dir)
	return d
}

// NewDetector returns a Detector wired to the real host.
func NewDetector() *Detector {
	d := &Detector{
		lookPath: exec.LookPath,
		run:      runCombined,
	}
	d.listListeners = d.listListenersSS
	d.resolveHolder = resolveHolderViaProc
	return d
}

// runCombined runs a command and returns its combined stdout+stderr as a string.
// Many version commands (notably `nginx -v`) print to stderr, so we merge both.
func runCombined(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

// candidate describes how to detect one proxy kind: the binary names to probe
// (in order) and the version subcommand to run.
type candidate struct {
	kind        Kind
	binaries    []string // binary names to look for, in priority order
	versionArgs []string // args passed to the resolved binary to print version
}

// candidates is the detection order. nginx/apache are the §13.0 focus alongside
// caddy; caddy is probed too so an external Caddy install is recognized.
var candidates = []candidate{
	{kind: KindNginx, binaries: []string{"nginx"}, versionArgs: []string{"-v"}},
	{kind: KindApache, binaries: []string{"apachectl", "apache2ctl", "httpd", "apache2"}, versionArgs: []string{"-v"}},
	{kind: KindCaddy, binaries: []string{"caddy"}, versionArgs: []string{"version"}},
}

// Detect identifies the installed proxy, its version, and its §9 paths, then
// inspects :80/:443 for conflicts. It never mutates host state. A nil error
// with Installed==false means no supported proxy was found.
func (d *Detector) Detect(ctx context.Context) (Detection, error) {
	det := Detection{}

	if c, bin, ok := d.findProxy(); ok {
		det.Installed = true
		det.Kind = c.kind
		det.BinaryPath = bin
		det.Version = d.version(ctx, c, bin)
		det.ConfigDir, det.LogPaths = d.paths(c.kind)
		if c.kind == KindNginx {
			det.DiscoveredUpstreams = nginxdiscover.Discover(d.gatherConfig(KindNginx, det.ConfigDir))
		}
	}

	if s, ok := d.CertScanner(); ok {
		det.DiscoveredCerts = s.Scan()
	}

	det.PortConflicts = d.detectPortConflicts(ctx)
	// Networks are a host property, independent of which proxy (if any) is installed.
	det.Networks = collectNetworks()
	return det, nil
}

// findProxy returns the first candidate whose binary resolves.
func (d *Detector) findProxy() (candidate, string, bool) {
	for _, c := range candidates {
		if bin, ok := d.resolveBinary(c.binaries); ok {
			return c, bin, true
		}
	}
	return candidate{}, "", false
}

// version runs the binary's version command; "" when that fails.
func (d *Detector) version(ctx context.Context, c candidate, bin string) string {
	run := d.run
	if run == nil {
		run = runCombined
	}
	out, err := run(ctx, bin, c.versionArgs...)
	if err != nil {
		return ""
	}
	return ParseVersion(c.kind, out)
}

// paths returns the config dir (the operator's override, if any) and the log
// paths for kind.
func (d *Detector) paths(kind Kind) (string, []string) {
	paths := ResolvePaths(kind)
	if d.configDirOverride != "" {
		return d.configDirOverride, paths.LogPaths
	}
	return paths.ConfigDir, paths.LogPaths
}

// collectNetworks reads the host's attached subnets (§38). A package variable so
// detection tests can stub it instead of reading the real host's interfaces.
var collectNetworks = netdiscover.Collect

// resolveBinary returns the first resolvable binary path from the candidates.
func (d *Detector) resolveBinary(names []string) (string, bool) {
	look := d.lookPath
	if look == nil {
		look = exec.LookPath
	}
	for _, n := range names {
		if p, err := look(n); err == nil && p != "" {
			return p, true
		}
	}
	return "", false
}

// conflictPorts are the ports the built-in Caddy needs to bind (§2.1).
var conflictPorts = []int{80, 443}

// detectPortConflicts lists which processes hold :80/:443, if any.
func (d *Detector) detectPortConflicts(ctx context.Context) []PortConflict {
	lister := d.listListeners
	if lister == nil {
		return nil
	}
	listeners, err := lister(ctx)
	if err != nil {
		return nil
	}
	var conflicts []PortConflict
	seen := make(map[int]bool)
	for _, want := range conflictPorts {
		for _, l := range listeners {
			if l.port != want || seen[want] {
				continue
			}
			seen[want] = true
			pc := PortConflict{Port: want, Process: l.process, PID: l.pid}
			// `ss -ltnp` omits the process column for sockets the agent doesn't own
			// (a non-root agent can't see a root proxy's process). Fall back to
			// walking /proc to name the holder when we have permission to (§2.1).
			if pc.Process == "" && d.resolveHolder != nil {
				if proc, pid, ok := d.resolveHolder(want); ok {
					pc.Process = proc
					pc.PID = pid
				}
			}
			conflicts = append(conflicts, pc)
		}
	}
	return conflicts
}

// listListenersSS shells out to `ss -ltnp` and parses the result.
func (d *Detector) listListenersSS(ctx context.Context) ([]listener, error) {
	run := d.run
	if run == nil {
		run = runCombined
	}
	out, err := run(ctx, "ss", "-ltnp")
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, err
	}
	return ParseSSOutput(out), nil
}
