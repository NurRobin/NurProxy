package models

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/NurRobin/NurProxy/internal/shared/proxymodel"
	"github.com/NurRobin/NurProxy/internal/shared/recoverymodel"
)

// AgentStatus represents the lifecycle state of an agent.
type AgentStatus string

const (
	AgentStatusPending AgentStatus = "pending"
	AgentStatusAdopted AgentStatus = "adopted"
	AgentStatusOffline AgentStatus = "offline"
	AgentStatusError   AgentStatus = "error"
)

// DomainStatus represents the lifecycle state of a domain.
type DomainStatus string

const (
	DomainStatusPending  DomainStatus = "pending"
	DomainStatusActive   DomainStatus = "active"
	DomainStatusError    DomainStatus = "error"
	DomainStatusDeleting DomainStatus = "deleting"
	// DomainStatusDegraded means the route is applied and serving, but not as the
	// operator intended: a central-TLS domain is being served over plaintext HTTP
	// because no certificate has been issued yet (TLS + force_https were dropped).
	// Distinct from "active" so the dashboard never implies HTTPS is enforced when
	// it is not (§78).
	DomainStatusDegraded DomainStatus = "degraded"
)

// DNSMode is how an agent is anchored in DNS: an A/AAAA record that stays as
// created (static) or follows the agent's address (ddns), or no anchor at all
// because the agent's domains point at its tunnel (tunnel, REQ-766).
type DNSMode string

const (
	DNSModeStatic DNSMode = "static"
	DNSModeDDNS   DNSMode = "ddns"
	// DNSModeTunnel: the agent is a tunnel edge. It has no anchor records;
	// its domains are CNAMEs on the tunnel's target (models.AgentTunnel).
	// Only set through the agent tunnel endpoints, which create the
	// agent_tunnels row in the same step.
	DNSModeTunnel DNSMode = "tunnel"
)

// SSLMode controls how TLS certificates are managed.
type SSLMode string

const (
	SSLModeAuto   SSLMode = "auto"
	SSLModeManual SSLMode = "manual"
	SSLModeOff    SSLMode = "off"
)

// Provider represents a DNS provider configuration (e.g. Cloudflare).
type Provider struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Name      string    `json:"name"`
	Config    string    `json:"-"` // encrypted, never in API responses
	IsDefault bool      `json:"is_default"`
	CreatedAt time.Time `json:"created_at"`
}

// Zone represents a DNS zone belonging to a provider.
type Zone struct {
	ID         string    `json:"id"`
	ProviderID string    `json:"provider_id"`
	ExternalID string    `json:"external_id"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
}

// ProxyPortConflict identifies which process holds a listening port the built-in
// Caddy needs (:80/:443). It is what turns "Caddy can't bind" into the
// actionable "nginx is holding :443" signal (§2.1). It mirrors the agent-side
// proxy.PortConflict, carried over the wire in the adoption/heartbeat payload.
type ProxyPortConflict struct {
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
}

// ProxyCapabilities reports which proxy options the agent's selected backend
// supports on this host (§8). It is the wire/storage counterpart of the
// agent-side proxy.Capabilities, carried in the adoption + heartbeat payloads and
// stored on the agent row. A false field means the dashboard greys out that
// option and the agent drops it during Render with a logged + audited warning,
// never failing the whole apply. Module-dependent fields (e.g. RateLimit) are
// resolved by probing at detection time (is caddy-ratelimit compiled in?).
type ProxyCapabilities struct {
	ReverseProxy  bool `json:"reverse_proxy"`
	WebSocket     bool `json:"websocket"`
	ForceHTTPS    bool `json:"force_https"`
	CustomHeaders bool `json:"custom_headers"`
	PathRewrite   bool `json:"path_rewrite"`
	BasicAuth     bool `json:"basic_auth"`
	IPFilter      bool `json:"ip_filter"`
	RateLimit     bool `json:"rate_limit"`
	CentralTLS    bool `json:"central_tls"`
	// AccessLog reports that the backend can turn a domain's access log off.
	AccessLog bool `json:"access_log"`
	// ErrorLogLevel reports that the backend can set a per-domain error log
	// level.
	ErrorLogLevel bool `json:"error_log_level"`
	// PathRoutes reports that the backend can route request paths of one
	// domain to different upstreams.
	PathRoutes bool `json:"path_routes"`
	// HeaderConfigVars reports that the backend replaces "${NAME}" in header
	// values with an environment variable or Define value when it loads the
	// config (Apache), so such values are refused.
	HeaderConfigVars bool `json:"header_config_vars"`
	// ErrorPage reports that the agent serves a custom error page file for
	// the 502, 503 and 504 its proxy answers itself. The orchestrator sends
	// Route.ErrorPage and IntentSet.ErrorPages only to such an agent: a
	// helper that predates them decodes strictly and would refuse the apply.
	ErrorPage bool `json:"error_page"`
	// ClientIPHeader reports that the agent renders Route.ClientIP (the
	// visitor address from CF-Connecting-IP for trusted proxies only). The
	// orchestrator sends Route.ClientIP only to such an agent, for the same
	// strict-helper reason as ErrorPage.
	ClientIPHeader bool `json:"client_ip_header"`
	// Maintenance reports that the agent renders Route.Maintenance (503 with
	// the maintenance page, Retry-After and an allow list). The orchestrator
	// sends Route.Maintenance and its page only to such an agent, for the same
	// strict-helper reason as ErrorPage.
	Maintenance bool `json:"maintenance"`
	// EngineVersion is the version of the proxy the agent drives (the
	// built-in Caddy, or the host's nginx/Apache when the backend reports it).
	// Empty when unknown or from an older agent.
	EngineVersion string `json:"engine_version,omitempty"`
}

// ProxyDetection is the agent's read-only Phase-0 detection result (§13.0, §2.1,
// §9): which proxy is installed on the host, its version, the discovered config
// dir / binary / log paths, and which process (if any) holds :80/:443. The agent
// dials out and carries this in its adoption + heartbeat payloads; the
// orchestrator persists it on the agent row and exposes it read-only so the
// dashboard can show "nginx 1.24 at /etc/nginx".
type ProxyDetection struct {
	// Installed reports whether a supported proxy binary was found on the host.
	Installed bool `json:"installed"`
	// Kind is the detected proxy type (caddy / nginx / apache), empty if none.
	Kind string `json:"kind,omitempty"`
	// Version is the parsed version string (e.g. "1.24.0"), empty if unknown.
	Version string `json:"version,omitempty"`
	// BinaryPath is the absolute path to the resolved proxy binary.
	BinaryPath string `json:"binary_path,omitempty"`
	// ConfigDir is the resolved primary config directory (§9 OS defaults).
	ConfigDir string `json:"config_dir,omitempty"`
	// LogPaths are the discovered error/access log paths (§9 OS defaults).
	LogPaths []string `json:"log_paths,omitempty"`
	// PortConflicts lists the holders of :80/:443 when those ports are occupied.
	PortConflicts []ProxyPortConflict `json:"port_conflicts,omitempty"`
	// DiscoveredUpstreams are the backend targets the host proxy already points at,
	// scanned read-only from its config (§52), so the dashboard can suggest them as
	// Servers. nginx only for now; empty otherwise.
	DiscoveredUpstreams []DiscoveredUpstream `json:"discovered_upstreams,omitempty"`
	// Networks are the IP subnets attached to the agent host's interfaces (§38), so
	// the dashboard can suggest a CIDR when adding a Server.
	Networks []DiscoveredNetwork `json:"networks,omitempty"`
	// DiscoveredCerts are certificate bundles already on the agent host (certbot,
	// acme.sh, files referenced by the host proxy's vhosts) that an operator can
	// adopt instead of having NurProxy order a new certificate (#80). Metadata
	// only: private keys never leave the host until the operator adopts one.
	DiscoveredCerts []DiscoveredCert `json:"discovered_certs,omitempty"`
}

// DiscoveredCert describes one certificate bundle found on an agent host. The
// agent reports it so the operator can adopt it for a domain; the bundle itself
// is uploaded only when the operator asks for that specific fingerprint.
type DiscoveredCert struct {
	// Fingerprint is the lowercase hex SHA-256 of the leaf certificate's DER.
	// Empty when the certificate file could not be read or parsed.
	Fingerprint string    `json:"fingerprint,omitempty"`
	Names       []string  `json:"names,omitempty"`
	Issuer      string    `json:"issuer,omitempty"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	// Source names where the bundle was found: certbot, acme.sh, nginx, apache
	// or dryrun.
	Source   string `json:"source"`
	CertPath string `json:"cert_path"`
	KeyPath  string `json:"key_path,omitempty"`
	// Error says why the bundle cannot be adopted as found, for example a key
	// the agent may not read or a key that does not match the certificate.
	Error string `json:"error,omitempty"`
}

// DiscoveredNetwork is one IP subnet attached to the agent host (§38): the host's
// own address, the surrounding network CIDR (the suggestion), and the interface.
type DiscoveredNetwork struct {
	Interface    string `json:"interface,omitempty"`
	Address      string `json:"address,omitempty"`
	PrefixLength int    `json:"prefix_length,omitempty"`
	Network      string `json:"network"`
}

// DiscoveredUpstream is one backend target found in the host proxy's existing
// config: where it points (scheme/host/port) and the vhost server_name(s) that
// reference it. It is a suggestion source for Servers (§52) — read-only, never
// auto-created; the operator adds it with a name/notes.
type DiscoveredUpstream struct {
	Scheme      string   `json:"scheme,omitempty"`
	Host        string   `json:"host"`
	Port        int      `json:"port,omitempty"`
	ServerNames []string `json:"server_names,omitempty"`
}

// ProxyPermissions is the agent's structured §12 permission self-test for an
// Existing-mode backend: can it WRITE the proxy's config dir (group/ownership
// grant) and RELOAD the service (scoped-sudoers grant). The agent re-runs the
// probe on every heartbeat and carries the result here, so the dashboard can
// show exactly which grant is missing — and the targeted fix — instead of a
// single opaque error blob, and so a granted permission clears on its own once
// the next beat re-probes. Nil/Checked=false means built-in mode (no file/reload
// privilege to probe).
type ProxyPermissions struct {
	// Checked reports whether a probe actually ran (true only in Existing mode).
	Checked bool `json:"checked"`
	// OK is true when both grants are present (CanWrite && CanReload).
	OK bool `json:"ok"`
	// CanWrite reports whether the agent can create/remove files in the config dir.
	CanWrite bool `json:"can_write"`
	// CanReload reports whether the validate/reload command ran without a denial.
	CanReload bool `json:"can_reload"`
	// WriteError is the actionable message when CanWrite is false, empty otherwise.
	WriteError string `json:"write_error,omitempty"`
	// ReloadError is the actionable message when CanReload is false, empty otherwise.
	ReloadError string `json:"reload_error,omitempty"`
	// Dirs are the config directories the write probe checked.
	Dirs []string `json:"dirs,omitempty"`
	// Remediation carries the least-privilege fix commands when a grant is missing;
	// nil when everything is in order.
	Remediation *Remediation `json:"remediation,omitempty"`
	// RuntimeEnv describes HOW the agent runs (OS/distro, service manager, root,
	// sandbox) — the context that decides which remediation applies. The dashboard
	// shows it so an operator sees, e.g., "systemd service on Debian, running as
	// root" next to the fix. Nil when the agent has not reported it.
	RuntimeEnv *RuntimeEnv `json:"runtime_env,omitempty"`
}

// RuntimeEnv is the agent's read-only report of how it is installed and running
// (see internal/agent/runtimeenv). It is carried inside ProxyPermissions because
// it is the context that selects the remediation: a root agent under a systemd
// sandbox needs a ReadWritePaths drop-in, an unprivileged agent needs group
// ownership + scoped sudoers. Empty fields mean "unknown".
type RuntimeEnv struct {
	// OS is the agent's operating system ("linux", "darwin", "windows", …).
	OS string `json:"os,omitempty"`
	// Distro is the Linux distribution ID (e.g. "debian", "rhel"), empty otherwise.
	Distro string `json:"distro,omitempty"`
	// InitSystem is the service manager the agent runs under ("systemd",
	// "openrc", "launchd", "windows-service"), empty when run directly.
	InitSystem string `json:"init_system,omitempty"`
	// Managed reports whether a service manager started the agent (vs foreground).
	Managed bool `json:"managed"`
	// Unit is the service unit name when known (e.g. "nurproxy-agent.service").
	Unit string `json:"unit,omitempty"`
	// Sandboxed reports whether the agent's filesystem view is read-only-protected
	// (systemd ProtectSystem=), the usual cause of an EROFS on config writes.
	Sandboxed bool `json:"sandboxed"`
	// User is the OS user the agent runs as.
	User string `json:"user,omitempty"`
	// IsRoot reports whether the agent runs as root.
	IsRoot bool `json:"is_root"`
}

// Remediation is the least-privilege fix for missing Existing-mode grants (§12/
// §19): ordered copy-paste steps plus the exact /etc/sudoers.d line. It mirrors
// the agent-side permcheck.Remediation, carried to the dashboard so the operator
// runs exactly what's needed — never blanket sudo.
type Remediation struct {
	// Steps are the ordered fix steps (group/ownership, then scoped sudoers).
	Steps []RemediationStep `json:"steps,omitempty"`
	// SudoersLine is the exact sudoers drop-in content, or empty.
	SudoersLine string `json:"sudoers_line,omitempty"`
	// SudoersFile is the drop-in SudoersLine belongs in (per agent instance).
	SudoersFile string `json:"sudoers_file,omitempty"`
}

// RemediationStep is one ordered fix step: a human title plus copy-paste commands.
type RemediationStep struct {
	// Title describes what this step grants.
	Title string `json:"title"`
	// Commands are the copy-paste shell lines, in run order.
	Commands []string `json:"commands"`
}

// Agent represents a registered proxy agent.
type Agent struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	FQDN         string  `json:"fqdn"`
	APIURL       string  `json:"api_url"`
	TokenHash    string  `json:"-"`
	DNSMode      DNSMode `json:"dns_mode"`
	DDNSInterval int     `json:"ddns_interval"`
	// AnchorFamilies chooses which of A and AAAA the anchor gets.
	AnchorFamilies AnchorFamilies `json:"anchor_families"`
	PublicIP       string         `json:"public_ip,omitempty"`
	// PublicIP6 is the agent's detected public IPv6 address, used to publish an
	// AAAA record for its anchor FQDN alongside the A record. Empty when the agent
	// has no routable IPv6 (IPv4-only host); in that case no AAAA record is made.
	PublicIP6   string `json:"public_ip6,omitempty"`
	DNSRecordID string `json:"dns_record_id,omitempty"`
	// DNSRecordID6 is the provider record ID of the agent's AAAA record, tracked
	// separately from the A record's DNSRecordID so DDNS can update each address
	// family independently. Empty until an AAAA record is created/adopted.
	DNSRecordID6 string `json:"dns_record_id6,omitempty"`
	// DNSRecordOwned / DNSRecordOwned6 report whether NurProxy created the A /
	// AAAA anchor record (true) or adopted an existing one (false). Only owned
	// anchors are deleted at the provider when the agent is renamed or deleted.
	// DNSRecordZoneID / DNSRecordZoneID6 name the zone each record lives in.
	// These are owned by the DB layer: UpdateAgent never writes them from the
	// struct (see db.SetAgentAnchorRecord).
	DNSRecordOwned   bool   `json:"dns_record_owned"`
	DNSRecordOwned6  bool   `json:"dns_record_owned6"`
	DNSRecordZoneID  string `json:"dns_record_zone_id,omitempty"`
	DNSRecordZoneID6 string `json:"dns_record_zone_id6,omitempty"`
	// DNSRecordContent / DNSRecordContent6 are the addresses NurProxy last
	// wrote to or adopted at these records, "" when unknown. A record whose id
	// changed with its content is found again by them.
	DNSRecordContent  string      `json:"-"`
	DNSRecordContent6 string      `json:"-"`
	Status            AgentStatus `json:"status"`
	LastSeen          *time.Time  `json:"last_seen,omitempty"`
	Version           string      `json:"version,omitempty"`
	// VersionStatus is a COMPUTED, non-persisted comparison of the agent's version
	// against the orchestrator's, set by the API when listing/showing an agent so
	// the dashboard can flag skew: "current" | "outdated" | "ahead" | "unknown"
	// (unknown when either version is missing or non-semver, e.g. a dev build). It
	// is never stored — it has no DB column and is recomputed per response.
	VersionStatus string `json:"version_status,omitempty"`
	// CaddyRunning reports whether the agent's embedded Caddy is serving
	// traffic. It can be false (e.g. ports 80/443 are taken by another service)
	// while the agent itself is perfectly healthy and connected.
	CaddyRunning bool `json:"caddy_running"`
	// ProxyMode is the agent's CURRENT live reverse-proxy mode: "built-in" (the
	// bundled Caddy) or "existing" (a host-installed nginx/apache/caddy after a
	// §19 hot-switch). Owned by the agent via heartbeat so the dashboard reflects
	// reality after a hot-switch (or a restart honoring a persisted existing mode)
	// instead of assuming built-in. Defaults to "built-in".
	ProxyMode string `json:"proxy_mode"`
	// CertDir is the directory the agent's proxy loads pushed certificates
	// from, as the agent last reported it (clean and absolute). Empty for an
	// agent that predates the report; callers then assume the default
	// /var/lib/nurproxy-agent/certs. For display only, never a write target.
	CertDir string `json:"cert_dir,omitempty"`
	// Instance is the agent's instance name as last reported, "" for the
	// default instance. Only a name that passes instance validation is stored.
	Instance string `json:"instance,omitempty"`
	// InstanceReported is true when the agent's latest heartbeat announced
	// AgentFeatureInstance with a valid instance name, so an empty Instance
	// is the default instance. False means an empty Instance is unknown: an
	// older agent, an invalid name, or no beat since the orchestrator
	// started. Kept in memory only, like Features.
	InstanceReported bool `json:"instance_reported,omitempty"`
	// LastError is the most recent operational error the agent reported about
	// itself (e.g. a Caddy bind failure). Owned by the agent via heartbeat.
	LastError string `json:"last_error,omitempty"`
	// DNSError is an orchestrator-side problem managing this agent's DNS (e.g.
	// its FQDN is outside every assigned zone, so no A record can be created).
	// Owned by the reconciler. Kept separate from LastError so the two never
	// overwrite one another.
	DNSError string `json:"dns_error,omitempty"`
	// ProxyDetection is the agent's last-reported read-only detection result
	// (installed proxy + version + paths + bind-conflict holder, §13.0/§2.1/§9).
	// Owned by the agent via the adoption/heartbeat payload; the orchestrator only
	// stores and exposes it. Nil when the agent has not yet reported detection.
	ProxyDetection *ProxyDetection `json:"proxy_detection,omitempty"`
	// ProxyDetectedAt is when the orchestrator last received a detection report.
	ProxyDetectedAt *time.Time `json:"proxy_detected_at,omitempty"`
	// ProxyCapabilities is the agent's last-reported capability matrix (§8) for its
	// selected backend, including module probing (e.g. caddy-ratelimit present?).
	// Owned by the agent via the adoption/heartbeat payload; the orchestrator only
	// stores and exposes it so the dashboard can grey out unsupported options. Nil
	// when the agent has not yet reported capabilities.
	ProxyCapabilities *ProxyCapabilities `json:"proxy_capabilities,omitempty"`
	// ProxyPermissions is the agent's last-reported §12 permission self-test for an
	// Existing-mode backend (config-dir writable? service reloadable?) plus the
	// targeted remediation when a grant is missing. Re-probed each heartbeat, so it
	// clears on its own once the operator grants the right. Owned by the agent; the
	// orchestrator stores and exposes it. Nil in built-in mode or before the first
	// existing-mode beat.
	ProxyPermissions *ProxyPermissions `json:"proxy_permissions,omitempty"`
	// AutoReconcileConfig is the opt-in per-agent policy that restores hands-off
	// behavior for config artifacts (§11): when true the reconciler automatically
	// re-applies generated artifacts over on-disk drift instead of flagging it for
	// review. Off by default — drift is a review, not a bulldoze. DNS
	// reconciliation stays automatic regardless of this flag.
	AutoReconcileConfig     bool                      `json:"auto_reconcile_config"`
	SafeAutoRepairOverride  *bool                     `json:"safe_auto_repair_override"`
	SafeAutoRepairEffective bool                      `json:"safe_auto_repair_effective"`
	RecoveryCapability      *recoverymodel.Capability `json:"recovery_capability,omitempty"`
	// AutoUpgrade is the per-agent opt-in to be upgraded to the orchestrator's
	// version without an operator click. Off by default. Like SelfUpdate and
	// Upgrade it lives outside the agents table and is attached by the API.
	AutoUpgrade bool `json:"auto_upgrade"`
	// SelfUpdate is the agent's last report on whether it can self-update.
	SelfUpdate *SelfUpdateStatus `json:"self_update,omitempty"`
	// Upgrade is the latest upgrade attempt for this agent.
	Upgrade *AgentUpgrade `json:"upgrade,omitempty"`
	// ProxyRetry and Features come from the agent's latest heartbeat and are
	// kept in memory only: ProxyRetry while the built-in proxy is down and
	// being restarted, Features as the list of AgentFeature* it announced.
	// Both are absent for an agent that predates them or has not reported
	// since the orchestrator started.
	ProxyRetry *ProxyRetry `json:"proxy_retry,omitempty"`
	Features   []string    `json:"features,omitempty"`
	// OfflineStart is set for some days after the agent reported that it
	// served its stored state without reaching the orchestrator (memory only,
	// like ProxyRetry; the audit log keeps the event).
	OfflineStart *OfflineStartNotice `json:"offline_start,omitempty"`
	CreatedAt    time.Time           `json:"created_at"`
	UpdatedAt    time.Time           `json:"updated_at"`
}

// Server represents a backend server managed by an agent.
type Server struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	Name      string    `json:"name"`
	Address   string    `json:"address"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// DiscoverySourceID and ExternalID link a server imported from a
	// discovery source to the machine it came from (#25).
	DiscoverySourceID string `json:"discovery_source_id,omitempty"`
	ExternalID        string `json:"external_id,omitempty"`
	// DiscoveryMissingSince is set while the source no longer reports the
	// machine.
	DiscoveryMissingSince *time.Time `json:"discovery_missing_since,omitempty"`
}

// DiscoverySource is a configured server discovery source (#25), e.g. a
// Proxmox VE cluster.
type DiscoverySource struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Config string `json:"-"` // encrypted at rest, never in API responses
	// SyncInterval is the periodic re-sync interval in seconds; 0 = only on
	// demand.
	SyncInterval int        `json:"sync_interval"`
	LastRunAt    *time.Time `json:"last_run_at,omitempty"`
	// LastResultAt is the last successful run: the age of the stored result.
	// LastRunAt also moves when a run fails.
	LastResultAt *time.Time `json:"last_result_at,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// BasicAuthConfig holds credentials for HTTP basic authentication.
type BasicAuthConfig struct {
	Username string `json:"username"`
	// Password is the bcrypt hash once stored. A request may carry the
	// plaintext, which the API hashes; responses never carry it.
	Password string `json:"password,omitempty"`
	// PasswordSet is set in API responses instead of the hash. It is never
	// stored.
	PasswordSet bool `json:"password_set,omitempty"`
}

// Redacted returns the domain as every outward surface (REST, MCP) shows it:
// the basic-auth hash is replaced by password_set. The receiver is a copy and
// the stored domain is not changed.
func (d Domain) Redacted() Domain {
	if ba := d.ProxyConfig.BasicAuth; ba != nil {
		d.ProxyConfig.BasicAuth = &BasicAuthConfig{Username: ba.Username, PasswordSet: ba.Password != ""}
	}
	return d
}

// RawConfig is the per-backend escape hatch for a domain's proxy config (§6).
// When set, the operator's raw native config is used verbatim instead of being
// rendered from the structured ProxyConfig fields. It replaces the old
// single-backend ProxyConfig.RawCaddy with a backend-tagged payload so the same
// escape hatch works for caddy, nginx, and apache.
type RawConfig struct {
	// Backend names the proxy this content targets ("caddy" | "nginx" |
	// "apache").
	Backend string `json:"backend,omitempty"`
	// Content is the raw native config text. For built-in Caddy this is route
	// JSON; for nginx/apache it is the native config block.
	Content string `json:"content,omitempty"`
}

// IsZero reports whether the raw escape hatch is unset (no override).
func (r RawConfig) IsZero() bool {
	return r.Backend == "" && r.Content == ""
}

// ProxyConfig holds per-domain reverse proxy settings.
type ProxyConfig struct {
	WebSocket             bool              `json:"websocket,omitempty"`
	ForceHTTPS            bool              `json:"force_https,omitempty"`
	MaxBodySize           string            `json:"max_body_size,omitempty"`
	CustomRequestHeaders  map[string]string `json:"custom_request_headers,omitempty"`
	CustomResponseHeaders map[string]string `json:"custom_response_headers,omitempty"`
	PathStrip             string            `json:"path_strip,omitempty"`
	PathRewrite           string            `json:"path_rewrite,omitempty"`
	UpstreamScheme        string            `json:"upstream_scheme,omitempty"` // "http" or "https"
	TimeoutRead           int               `json:"timeout_read,omitempty"`    // seconds
	TimeoutWrite          int               `json:"timeout_write,omitempty"`
	TimeoutIdle           int               `json:"timeout_idle,omitempty"`
	BasicAuth             *BasicAuthConfig  `json:"basic_auth,omitempty"`
	IPAllowlist           []string          `json:"ip_allowlist,omitempty"`
	IPBlocklist           []string          `json:"ip_blocklist,omitempty"`
	RateLimit             float64           `json:"rate_limit,omitempty"` // requests/second
	RawConfig             RawConfig         `json:"raw_config,omitempty"` // per-backend manual override (§6)
	// TLSPolicy selects how the public-listener certificate is provisioned (§7):
	// "central" (default) issues the cert centrally via DNS-01 and feeds the
	// bundle to the agent (built-in Caddy runs on provided certs with
	// automatic_https disabled); "self-acme" lets the backend (Caddy) obtain its
	// own cert as the explicit fallback for zones not in a configured DNS provider
	// or for orchestrator-down resilience; "off" disables TLS. Empty is treated as
	// "central" by the renderer.
	TLSPolicy string `json:"tls_policy,omitempty"`
	// TLSWildcard serves the domain from the one "*.<zone>" certificate shared
	// by every opted-in domain of its zone instead of a per-host certificate.
	// Only valid with central TLS and for a single label directly below the
	// zone apex; an imported certificate for the host still takes precedence.
	TLSWildcard bool `json:"tls_wildcard,omitempty"`
	// AccessLog is "off" to write no access log for this domain. Empty (or
	// "default", normalized to empty on save) keeps the proxy's host-wide log.
	AccessLog string `json:"access_log,omitempty"`
	// ErrorLogLevel raises the domain's error log threshold to one of
	// proxymodel.ErrorLogLevels (e.g. "crit"). Empty keeps the host default.
	ErrorLogLevel string `json:"error_log_level,omitempty"`
	// Routes send matching request paths to other upstreams; everything else
	// goes to the domain's server and port. See proxymodel.PathRoute for the
	// matching rules.
	Routes []PathRoute `json:"routes,omitempty"`
}

// PathRoute is one extra path-routed upstream of a domain. ServerID must
// belong to the same agent as the domain's server, since that agent proxies
// the request.
type PathRoute struct {
	// Match is "prefix" or "exact".
	Match string `json:"match"`
	// Path is the request path, starting with "/".
	Path     string `json:"path"`
	ServerID string `json:"server_id"`
	Port     int    `json:"port"`
	// UpstreamScheme is "http" (default) or "https".
	UpstreamScheme string `json:"upstream_scheme,omitempty"`
	WebSocket      bool   `json:"websocket,omitempty"`
	// StripPrefix removes Path from the forwarded request path (prefix
	// routes only).
	StripPrefix bool `json:"strip_prefix,omitempty"`
}

// Intent converts the stored route into the backend-neutral form with the
// given upstream address.
func (p PathRoute) Intent(addr string) proxymodel.PathRoute {
	return proxymodel.PathRoute{
		Match:       proxymodel.PathMatch(p.Match),
		Path:        p.Path,
		Upstream:    proxymodel.Upstream{Addr: addr, Port: p.Port, Scheme: proxymodel.Scheme(p.UpstreamScheme)},
		WebSocket:   p.WebSocket,
		StripPrefix: p.StripPrefix,
	}
}

// CheckRoutesSupported refuses path routes when the serving agent reported a
// backend that cannot render them. A nil matrix is not checked.
func (pc ProxyConfig) CheckRoutesSupported(caps *ProxyCapabilities, backend string) error {
	if caps == nil || len(pc.Routes) == 0 || caps.PathRoutes {
		return nil
	}
	if backend == "" {
		backend = "the agent's proxy"
	}
	return fmt.Errorf("%s cannot render path routes", backend)
}

// NormalizeLogging canonicalizes the logging settings ("default" becomes
// empty) and rejects unknown values.
func (pc *ProxyConfig) NormalizeLogging() error {
	switch pc.AccessLog {
	case "", "default":
		pc.AccessLog = ""
	case string(proxymodel.AccessLogOff):
	default:
		return fmt.Errorf("access_log must be \"default\" or \"off\", got %q", pc.AccessLog)
	}
	if pc.ErrorLogLevel == "default" {
		pc.ErrorLogLevel = ""
	}
	if !proxymodel.ValidErrorLogLevel(pc.ErrorLogLevel) {
		return fmt.Errorf("error_log_level must be empty or one of %s, got %q", strings.Join(proxymodel.ErrorLogLevels, ", "), pc.ErrorLogLevel)
	}
	return nil
}

// CheckHeadersSupported refuses custom header values the serving agent's
// backend would not send literally: values with "${" on a backend that
// replaces config-time variables (HeaderConfigVars). backendKind is the
// detected proxy kind; an Apache agent from before the capability existed
// reports it as false, so "apache" is refused by kind as well.
func (pc ProxyConfig) CheckHeadersSupported(caps *ProxyCapabilities, backendKind string) error {
	if (caps == nil || !caps.HeaderConfigVars) && backendKind != "apache" {
		return nil
	}
	if err := proxymodel.CheckHeaderConfigVars(pc.CustomRequestHeaders, pc.CustomResponseHeaders); err != nil {
		return fmt.Errorf("the agent's Apache cannot send this header literally: %w", err)
	}
	return nil
}

// CheckLoggingSupported refuses logging settings the serving agent's backend
// cannot render. A nil matrix (agent never reported one) is not checked.
// Agents from before these capabilities existed report them as false, which
// is correct: their renderers would silently ignore the settings.
func (pc ProxyConfig) CheckLoggingSupported(caps *ProxyCapabilities, backend string) error {
	if caps == nil {
		return nil
	}
	if backend == "" {
		backend = "the agent's proxy"
	}
	if pc.AccessLog != "" && !caps.AccessLog {
		return fmt.Errorf("%s cannot turn off the access log for a domain", backend)
	}
	if pc.ErrorLogLevel != "" && !caps.ErrorLogLevel {
		return fmt.Errorf("%s cannot set a per-domain error log level", backend)
	}
	return nil
}

// ErrDNSTakeoverRefused is wrapped by a takeover or preview that is refused
// because of the domain itself (cert-only, being deleted), not because a
// provider call failed.
var ErrDNSTakeoverRefused = errors.New("DNS takeover refused")

// ErrDNSTakeoverPlanChanged is wrapped by a takeover whose caller named the
// records it expects to delete (from a preview) when the records at the name
// are no longer exactly those. Nothing was changed.
var ErrDNSTakeoverPlanChanged = errors.New("DNS records changed since the preview")

// DNSTakeoverAction is what a DNS takeover does at the domain's name.
type DNSTakeoverAction string

const (
	// DNSTakeoverAdopt: the desired CNAME already exists; it is taken over as
	// managed and nothing is deleted.
	DNSTakeoverAdopt DNSTakeoverAction = "adopt"
	// DNSTakeoverReplace: every record at the name is deleted, then the CNAME
	// is created.
	DNSTakeoverReplace DNSTakeoverAction = "replace"
	// DNSTakeoverCreate: the name is free; the CNAME is created.
	DNSTakeoverCreate DNSTakeoverAction = "create"
)

// DNSRecordInfo is a provider record as shown to an operator.
type DNSRecordInfo struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
}

// DomainApexRecord is one address record NurProxy keeps at the zone apex for
// a domain there whose provider cannot hold a CNAME at the apex.
type DomainApexRecord struct {
	// Type is "A" or "AAAA".
	Type     string `json:"type"`
	RecordID string `json:"record_id"`
	// Managed: NurProxy created the record (true) or adopted one that already
	// had the address (false). Only managed records are deleted.
	Managed bool `json:"managed"`
	// AgentID is the agent whose address NurProxy last wrote or adopted
	// there, "" when that is unknown. A new address an agent outside DDNS
	// mode reports does not move a record written for it.
	AgentID string `json:"agent_id,omitempty"`
	// Content is the address NurProxy last wrote or adopted there, "" when
	// unknown. A record that holds another one was changed at the provider.
	Content string `json:"content,omitempty"`
}

// DNSTakeoverPlan describes what a DNS takeover of one domain does: the
// records it deletes and the CNAME it leaves in place. The preview returns it
// without changing anything; the takeover returns what it carried out.
type DNSTakeoverPlan struct {
	DomainID int64             `json:"domain_id"`
	FQDN     string            `json:"fqdn"`
	Target   string            `json:"target"`
	Action   DNSTakeoverAction `json:"action"`
	// Address is set for an apex domain on a provider without CNAME
	// flattening: the takeover leaves A/AAAA records with the agent's
	// addresses (listed in Target) instead of a CNAME.
	Address bool `json:"address,omitempty"`
	// Delete lists every record at the name the takeover deletes, of any
	// type (MX, TXT and so on included): a CNAME cannot share its name. With
	// Address only the A, AAAA and CNAME records that differ are deleted.
	Delete []DNSRecordInfo `json:"delete"`
	// Proxied is the Cloudflare proxy state the CNAME gets (or keeps).
	Proxied bool `json:"proxied"`
}

// Domain represents a proxied subdomain.
type Domain struct {
	ID           int64       `json:"id"`
	Subdomain    string      `json:"subdomain"`
	ZoneID       string      `json:"zone_id"`
	ServerID     string      `json:"server_id"`
	Port         int         `json:"port"`
	ProxyConfig  ProxyConfig `json:"proxy_config"`
	ManualConfig bool        `json:"manual_config"`
	// ManualArtifact is filled in by the domain list API, never stored: the
	// domain's config artifact is pinned manual (raw edit, kept host change,
	// pinned rollback), so like ManualConfig its settings do not take effect.
	ManualArtifact bool    `json:"manual_artifact,omitempty"`
	WebSocket      bool    `json:"websocket"`
	ForceHTTPS     bool    `json:"force_https"`
	SSLMode        SSLMode `json:"ssl_mode"`
	DNSRecordID    string  `json:"dns_record_id,omitempty"`
	// DNSManaged reports whether NurProxy created this domain's DNS record (true)
	// or adopted a matching pre-existing one (false). On delete, only created
	// records are removed from the provider — an adopted record predates NurProxy
	// and must not be destroyed.
	DNSManaged bool `json:"dns_managed"`
	// DNSRecordContent is the target NurProxy last wrote to or adopted at the
	// record, "" when unknown. Like the id and DNSManaged it is written by the
	// reconciler only.
	DNSRecordContent string `json:"-"`
	// CertOnly marks a domain NurProxy issues + renews a TLS certificate for and
	// installs on the agent's cert store, WITHOUT rendering or serving a vhost
	// (§7). The operator hand-writes the engine config and points it at the stable
	// cert path; NurProxy keeps the cert fresh. No public DNS record is managed —
	// the operator owns DNS for their own hand-written vhost.
	CertOnly bool `json:"cert_only"`
	// Proxied is the operator's Cloudflare proxy (orange cloud) setting for the
	// domain's DNS record (#126). nil means "not set": NurProxy keeps whatever
	// proxy state the live record already has (a new record starts DNS-only).
	// true / false are enforced by the reconciler as desired state. Only zones
	// whose provider supports proxying accept true.
	Proxied *bool `json:"proxied"`
	// BackupServerIDs are the domain's failover servers on other agents, most
	// preferred first (#74). ActiveServerID is the server whose agent the
	// domain's CNAME points at: the primary (ServerID) unless the reconciler
	// failed over. Both live outside the domains row and are filled in by the
	// API (db.FillDomainFailover); a bare row read leaves them empty.
	BackupServerIDs []string `json:"backup_server_ids,omitempty"`
	ActiveServerID  string   `json:"active_server_id,omitempty"`
	// ApexRecords are the A/AAAA records of an apex domain on a provider
	// without CNAME flattening, which gets the active agent's addresses
	// instead of a CNAME (DNSRecordID stays empty). They live outside the
	// domains row and are filled in by the API (db.FillDomainApexRecords).
	ApexRecords []DomainApexRecord `json:"apex_records,omitempty"`
	// ErrorPage describes the domain's own custom error page (size and
	// digest, never the HTML), nil when it has none. It lives outside the
	// domains row and is filled in by the API.
	ErrorPage *DomainErrorPageInfo `json:"error_page,omitempty"`
	// Maintenance is the domain's maintenance mode (REQ-775). Only
	// SetDomainMaintenance and the reconciler's end-time switch-off write it;
	// CreateDomain and UpdateDomain leave it alone.
	Maintenance DomainMaintenance `json:"maintenance"`
	Status      DomainStatus      `json:"status"`
	ErrorMsg    string            `json:"error_msg,omitempty"`
	// DNSError is why the domain's public DNS record could not be created,
	// adopted or corrected in the last DNS pass. While it is set the domain
	// stays in error with this reason, whatever the route apply reports.
	DNSError   string     `json:"dns_error,omitempty"`
	LastSynced *time.Time `json:"last_synced,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// DomainErrorPageInfo describes a domain's own custom error page without its
// content.
type DomainErrorPageInfo struct {
	Digest    string    `json:"digest"`
	Size      int       `json:"size"`
	UpdatedAt time.Time `json:"updated_at"`
}

// DomainFailoverState is the reconciler's stored failover decision for a domain
// with backup servers (#74). ActiveServerID is where the CNAME points;
// PendingServerID is a more preferred candidate that is healthy again and
// waits out the failback delay since PendingSince. AllDown is set while no
// candidate is healthy (the record then stays on the last active agent).
// EvaluatedAt is the last pass that decided; SettleSince starts a settle
// period in which a down target is held (after a late pass or all-down).
type DomainFailoverState struct {
	DomainID        int64      `json:"domain_id"`
	ActiveServerID  string     `json:"active_server_id"`
	PendingServerID string     `json:"pending_server_id,omitempty"`
	PendingSince    *time.Time `json:"pending_since,omitempty"`
	AllDown         bool       `json:"all_down"`
	SwitchedAt      *time.Time `json:"switched_at,omitempty"`
	Switches        int        `json:"switches"`
	EvaluatedAt     *time.Time `json:"evaluated_at,omitempty"`
	SettleSince     *time.Time `json:"settle_since,omitempty"`
}

// FailoverCandidate is one server that may serve a domain: the primary
// (Priority 0) or a backup, with its agent's current health as the reconciler
// judges it.
type FailoverCandidate struct {
	ServerID   string     `json:"server_id"`
	ServerName string     `json:"server_name"`
	AgentID    string     `json:"agent_id"`
	AgentName  string     `json:"agent_name"`
	AgentFQDN  string     `json:"agent_fqdn"`
	Primary    bool       `json:"primary"`
	Priority   int        `json:"priority"`
	Eligible   bool       `json:"eligible"`
	Healthy    bool       `json:"healthy"`
	Active     bool       `json:"active"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

// DomainFailoverStatus is the failover view of one domain for the API, CLI,
// MCP and dashboard.
type DomainFailoverStatus struct {
	DomainFailoverState
	Candidates []FailoverCandidate `json:"candidates"`
	// Settling: a down target is held while agents report in (see
	// failover.Policy.Settle).
	Settling bool `json:"settling"`
}

// OptionalBool is a PATCH-style JSON field for a tri-state bool: Set is false
// when the key is absent, and Value is nil for an explicit null (clear the
// setting) or points at true / false.
type OptionalBool struct {
	Set   bool
	Value *bool
}

// UnmarshalJSON records that the key was present and decodes null/true/false.
func (o *OptionalBool) UnmarshalJSON(b []byte) error {
	o.Set = true
	if string(b) == "null" {
		o.Value = nil
		return nil
	}
	var v bool
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	o.Value = &v
	return nil
}

// ProxiedLabel renders a tri-state proxied setting for audit text.
func ProxiedLabel(p *bool) string {
	switch {
	case p == nil:
		return "keep existing"
	case *p:
		return "proxied"
	default:
		return "DNS only"
	}
}

// IsApex reports whether the domain targets the zone apex (root), represented by
// the "@" subdomain sentinel.
func (d Domain) IsApex() bool { return d.Subdomain == "@" }

// FQDN returns the full domain name (subdomain + zone). The "@" sentinel means
// the zone apex, so the bare zone name is returned.
func (d Domain) FQDN(zoneName string) string {
	if d.IsApex() {
		return zoneName
	}
	return d.Subdomain + "." + zoneName
}

// AuditSource categorizes which channel an audited action came through.
type AuditSource = string

const (
	AuditSourceUI     AuditSource = "ui"     // browser session (dashboard)
	AuditSourceAPI    AuditSource = "api"    // admin API key (REST)
	AuditSourceMCP    AuditSource = "mcp"    // MCP tool call
	AuditSourceAgent  AuditSource = "agent"  // an agent (token auth)
	AuditSourceSystem AuditSource = "system" // orchestrator itself (reconciler)
	AuditSourceDryRun AuditSource = "dryrun" // sandbox mode — DNS/ACME calls were simulated, not real (#93)
)

// AuditLogEntry records a single change event for audit purposes.
type AuditLogEntry struct {
	ID         int64  `json:"id"`
	EntityType string `json:"entity_type"`
	EntityID   string `json:"entity_id"`
	Action     string `json:"action"`
	Actor      string `json:"actor"`
	// Source is the channel the action came through (ui/api/mcp/agent/system).
	Source    string    `json:"source,omitempty"`
	Details   string    `json:"details,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// Severity is derived from the action when listing: info, warn or error.
	Severity string `json:"severity,omitempty"`
	// EntityName is the subject's readable name (FQDN, agent or server name),
	// resolved when listing; empty when it cannot be resolved.
	EntityName string `json:"entity_name,omitempty"`
	// EntityGone reports that the subject no longer exists, so the dashboard
	// shows the name without a link.
	EntityGone bool `json:"entity_gone,omitempty"`
}

// ArtifactSource records whether a managed config artifact is model-backed
// (rendered from a domain's intent) or hand-edited/adopted (§4, §6). Editing a
// generated artifact raw flips it to manual; a "reset to model" re-renders it.
type ArtifactSource = string

const (
	// ArtifactSourceGenerated means the content was rendered from a domain's
	// intent and can be re-rendered (DomainID is set).
	ArtifactSourceGenerated ArtifactSource = "generated"
	// ArtifactSourceManual means the content was hand-edited or adopted from an
	// existing on-disk config and must not be blindly re-rendered.
	ArtifactSourceManual ArtifactSource = "manual"
)

// ArtifactApplyState is the per-artifact lifecycle status surfaced in the UI
// without extra joins (§4, §15).
type ArtifactApplyState = string

const (
	// ArtifactStateLive means the on-disk content matches the accepted state.
	ArtifactStateLive ArtifactApplyState = "live"
	// ArtifactStateApplyFailed means the last apply (write/validate/reload)
	// failed; see LastError.
	ArtifactStateApplyFailed ArtifactApplyState = "apply_failed"
	// ArtifactStateDrifted means the on-disk content diverged from the accepted
	// state and is awaiting operator review (§11).
	ArtifactStateDrifted ArtifactApplyState = "drifted"
	// ArtifactStateApplying means an operator change (edit, rollback, reject,
	// reset) is stored but the agent has not confirmed applying it yet. The
	// next apply-ACK moves it to live or apply_failed.
	ArtifactStateApplying ArtifactApplyState = "applying"
)

// TargetKind names where an artifact lives on the host (§4).
type TargetKind = string

const (
	// TargetKindFile is a config file on disk (nginx/apache/external caddy).
	TargetKindFile TargetKind = "file"
	// TargetKindCaddyRoute is the virtual target for built-in Caddy: the route
	// JSON applied via the admin API rather than a file on disk.
	TargetKindCaddyRoute TargetKind = "caddy-route"
)

// Target is where a managed config artifact lives on the host (§4). For file
// backends Path is the absolute file path; for built-in Caddy the artifact is a
// route in the admin API and Path is the virtual "caddy:route:<id>".
type Target struct {
	Kind TargetKind `json:"kind"`
	Path string     `json:"path"`
}

// ConfigArtifact is the unit of the central managed-config store (§4). The agent
// renders native config and round-trips it here so the orchestrator can version,
// diff, back up, roll back, and drift-review it across hosts (B1, §3). Built-in
// Caddy participates with Target.Kind == "caddy-route" and Content == route JSON.
type ConfigArtifact struct {
	ID      string `json:"id"`
	AgentID string `json:"agent_id"`
	// Backend names the proxy this artifact targets ("caddy" | "nginx" |
	// "apache").
	Backend string `json:"backend"`
	// Target is where the artifact lives on the host.
	Target Target `json:"target"`
	// Source is "generated" (model-backed) or "manual" (hand-edited/adopted).
	Source ArtifactSource `json:"source"`
	// DomainID is set when Source == generated, linking the artifact to the
	// domain whose intent produced it. Nil for manual/adopted artifacts.
	DomainID *int64 `json:"domain_id,omitempty"`
	// Content is the native config text (or Caddy route JSON for built-in).
	Content string `json:"content"`
	// Checksum is of the live/accepted content; the agent reports the on-disk
	// checksum on heartbeat and divergence flags drift (§11).
	Checksum string `json:"checksum"`
	// LiveVersion is the version number of the currently accepted content. It
	// matches a row in config_artifact_versions.
	LiveVersion int `json:"live_version"`
	// Enabled reflects whether the artifact is active on the host (e.g. an nginx
	// sites-enabled symlink is present).
	Enabled bool `json:"enabled"`
	// Drifted is true when on-disk content diverges from the accepted state and
	// the artifact awaits review (§11). Mirrors ApplyState == drifted.
	Drifted bool `json:"drifted"`
	// ApplyState is the lifecycle status (live | applying | apply_failed | drifted).
	ApplyState ArtifactApplyState `json:"apply_state"`
	// LastError is the most recent apply/validate/reload error, if any.
	LastError string `json:"last_error,omitempty"`
	// DriftContent is the operator's on-disk content captured while the artifact is
	// drifted (§11): the heartbeat ships the diverged bytes so the dashboard can
	// diff accepted (Content) vs on-disk (DriftContent) and Accept can persist them.
	// Empty when the artifact is in agreement.
	DriftContent string    `json:"drift_content,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// ConfigArtifactVersion is one entry in the append-only version history of a
// config artifact (§4, §11). A new version is written only on semantic change so
// re-serialization (Caddy) does not spawn phantom versions; history is never
// pruned.
type ConfigArtifactVersion struct {
	ID         int64  `json:"id"`
	ArtifactID string `json:"artifact_id"`
	// Version is the 1-indexed sequence number within the artifact's history.
	Version int `json:"version"`
	// Content is the full config text at this version (full content history).
	Content string `json:"content"`
	// Checksum is of Content, for cheap equality checks.
	Checksum string `json:"checksum"`
	// Source records whether this version was generated or manual at the time it
	// was written (e.g. an accepted drift is manual).
	Source ArtifactSource `json:"source"`
	// Actor and Note describe who/what wrote this version and why, for audit
	// (apply/accept/reject/rollback).
	Actor     string    `json:"actor,omitempty"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Setting is a key-value configuration pair.
type Setting struct {
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Certificate is a TLS certificate issued centrally by the orchestrator via
// DNS-01 (§7) and distributed to agents over the agent-initiated stream. The
// private key is sensitive: it is stored encrypted at rest (AES-256-GCM) and is
// never serialized into API responses (json:"-").
type Certificate struct {
	ID         string   `json:"id"`
	Host       string   `json:"host"`
	Names      []string `json:"names"`
	IsWildcard bool     `json:"is_wildcard"`
	// CertPEM is the leaf certificate plus chain (public, safe to serve).
	CertPEM string `json:"cert_pem"`
	// KeyPEM is the private key (sensitive). Stored encrypted at rest, never in
	// API responses.
	KeyPEM    string    `json:"-"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Source says where the stored bundle came from: CertSourceACME (central
	// issuance) or CertSourceImported (operator upload, #80). Empty is treated
	// as ACME.
	Source string `json:"source"`
}

const (
	CertSourceACME     = "acme"
	CertSourceImported = "imported"
)

// AdminOpType names a kind of pending agent admin op (§19). It drives the
// payload schema and the agent-side handler.
type AdminOpType = string

const (
	// AdminOpSetProxyMode switches an agent between built-in and existing proxy
	// modes (hot-switch). Payload is a SetProxyModePayload.
	AdminOpSetProxyMode AdminOpType = "set_proxy_mode"
)

// AdminOpStatus is the lifecycle of a pending agent admin op (§19). It walks
// pending -> applied | expired | canceled.
type AdminOpStatus = string

const (
	// AdminOpPending means the op is minted and awaiting a matching confirmation
	// code from the agent (not yet expired).
	AdminOpPending AdminOpStatus = "pending"
	// AdminOpApplied means the op was claimed (correct code) and carried out.
	AdminOpApplied AdminOpStatus = "applied"
	// AdminOpExpired means the TTL elapsed before the op was claimed.
	AdminOpExpired AdminOpStatus = "expired"
	// AdminOpCanceled means an operator revoked the op before it was claimed.
	AdminOpCanceled AdminOpStatus = "canceled"
)

// AgentAdminOp is a pending out-of-band administrative operation for an agent,
// gated by a short-lived, single-use confirmation code (§19). The plaintext
// code is shown once at mint time and never stored — only CodeHash (sha256 hex)
// persists. The agent claims the op by presenting the matching code, which
// atomically transitions it pending -> applied.
type AgentAdminOp struct {
	ID      string `json:"id"`
	AgentID string `json:"agent_id"`
	// OpType drives the payload schema and the agent-side handler.
	OpType AdminOpType `json:"op_type"`
	// Payload is the op-type-specific JSON arguments (e.g. SetProxyModePayload).
	Payload string `json:"payload"`
	// CodeHash is the sha256 hex of the confirmation code. The plaintext is never
	// stored.
	CodeHash string `json:"-"`
	// Status walks pending -> applied | expired | canceled.
	Status AdminOpStatus `json:"status"`
	// Result is free-form text describing the outcome once applied (e.g. the
	// agent's apply report or error).
	Result string `json:"result,omitempty"`
	// CreatedBy records the actor that minted the op (for audit).
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// AppliedAt is set when the op is claimed and applied; nil otherwise.
	AppliedAt *time.Time `json:"applied_at,omitempty"`
}

// SetProxyModePayload is the typed payload for an AdminOpSetProxyMode op (§19).
// It instructs an agent to switch proxy mode and (for existing-mode) describes
// how to manage the external proxy: where its config lives, how to reload/test
// it, the service unit, and which logs to surface in the dashboard.
type SetProxyModePayload struct {
	// ProxyMode is "built-in" or "existing".
	ProxyMode string `json:"proxy_mode"`
	// ProxyType names the external proxy ("nginx" | "apache" | ...) when
	// ProxyMode is "existing".
	ProxyType string `json:"proxy_type,omitempty"`
	// ProxyConfigDir is the directory the agent renders managed config into.
	ProxyConfigDir string `json:"proxy_config_dir,omitempty"`
	// ProxyReloadCmd overrides the detected reload command.
	ProxyReloadCmd string `json:"proxy_reload_cmd,omitempty"`
	// ProxyTestCmd overrides the detected config-validate command.
	ProxyTestCmd string `json:"proxy_test_cmd,omitempty"`
	// ProxyService is the service unit (systemd/openrc/launchd).
	ProxyService string `json:"proxy_service,omitempty"`
	// ProxyLogPaths are the error/access logs to surface in the dashboard.
	ProxyLogPaths []string `json:"proxy_log_paths,omitempty"`
}

// MarshalSetProxyModePayload serializes a SetProxyModePayload to the JSON stored
// in AgentAdminOp.Payload.
func MarshalSetProxyModePayload(p SetProxyModePayload) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// UnmarshalSetProxyModePayload parses an AgentAdminOp.Payload (op_type ==
// set_proxy_mode) into a SetProxyModePayload.
func UnmarshalSetProxyModePayload(payload string) (SetProxyModePayload, error) {
	var p SetProxyModePayload
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		return SetProxyModePayload{}, err
	}
	return p, nil
}
