import type { DomainMaintenance } from './maintenance';

export interface Provider {
  id: string;
  type: string;
  name: string;
  is_default: boolean;
  created_at: string;
  /** Whether zones of this provider can proxy records (Cloudflare orange cloud). */
  supports_proxied?: boolean;
  /** False: zones are typed in by hand, the provider cannot list them. */
  lists_zones?: boolean;
  /** False: no CNAME flattening; a domain on the zone apex gets A/AAAA
   *  records with its agent's addresses, and is refused on a tunnel edge. */
  apex_cname?: boolean;
}

export interface Zone {
  id: string;
  provider_id: string;
  external_id: string;
  name: string;
  created_at: string;
}

export interface ProxyPortConflict {
  port: number;
  process?: string;
  pid?: number;
}

export interface ProxyDetection {
  installed: boolean;
  kind?: string;
  version?: string;
  binary_path?: string;
  config_dir?: string;
  log_paths?: string[];
  port_conflicts?: ProxyPortConflict[];
  discovered_upstreams?: DiscoveredUpstream[];
  networks?: DiscoveredNetwork[];
  discovered_certs?: DiscoveredCert[];
}

/** A certificate bundle the agent found on its host (certbot, acme.sh, a
 *  vhost's ssl_certificate) that can be adopted for a domain (#80). */
export interface DiscoveredCert {
  fingerprint?: string;
  names?: string[];
  issuer?: string;
  not_before: string;
  not_after: string;
  source: string;
  cert_path: string;
  key_path?: string;
  error?: string;
}

export interface CertCandidate extends DiscoveredCert {
  agent_id: string;
  agent_name: string;
  serving: boolean;
  adoptable: boolean;
  reason?: string;
}

export interface CertCandidates {
  host: string;
  serving_agent_id: string;
  candidates: CertCandidate[];
  hints: { agent_id: string; agent_name: string; path: string; error: string }[];
  certificate_on_file?: boolean;
  issuance_deferred_until?: string;
}

/** An IP subnet attached to the agent host — a CIDR suggestion for the Server
 *  address dialog (§38). */
export interface DiscoveredNetwork {
  interface?: string;
  address?: string;
  prefix_length?: number;
  network: string;
}

/** A backend target found in the host proxy's existing config — a suggestion
 *  source for Servers (§52). */
export interface DiscoveredUpstream {
  scheme?: string;
  host: string;
  port?: number;
  server_names?: string[];
}

/** One ordered remediation step: a human title plus copy-paste shell commands. */
export interface RemediationStep {
  title: string;
  commands: string[];
}

/** Least-privilege fix for missing existing-mode grants (§12/§19). */
export interface Remediation {
  steps?: RemediationStep[];
  sudoers_line?: string;
  sudoers_file?: string;
}

/**
 * How the agent is installed and running: OS/distro, the service manager that
 * started it, whether it runs as root, and whether its filesystem is sandboxed.
 * This is the context that decides which remediation applies — a root agent under
 * a systemd sandbox needs a ReadWritePaths drop-in, an unprivileged one needs
 * group ownership + scoped sudoers.
 */
export interface RuntimeEnv {
  os?: string;
  distro?: string;
  init_system?: string;
  managed: boolean;
  unit?: string;
  sandboxed: boolean;
  user?: string;
  is_root: boolean;
}

/**
 * The agent's structured §12 permission self-test for an existing-mode backend:
 * can it WRITE the config dir and RELOAD the service. Carries the targeted
 * remediation when a grant is missing, so the dashboard shows exactly what to fix
 * instead of one opaque error. checked=false means built-in mode (nothing to probe).
 */
export interface ProxyPermissions {
  checked: boolean;
  ok: boolean;
  can_write: boolean;
  can_reload: boolean;
  write_error?: string;
  reload_error?: string;
  dirs?: string[];
  remediation?: Remediation;
  /** How the agent is installed/running — the context behind the remediation. */
  runtime_env?: RuntimeEnv;
}

// On-demand log tail (§15). The dashboard opens a session, polls for lines past a
// cursor, and stops the session when the view closes. The agent dials out for
// every hop — the orchestrator never reads the agent inbound.
export interface LogTailLine {
  seq: number;
  text: string;
}

export interface LogTailPoll {
  lines: LogTailLine[];
  cursor: number;
  done: boolean;
  error?: string;
}

/**
 * The agent's last-reported capability matrix (§8) for its selected backend. A
 * false field means the backend cannot honor that option, so the dashboard
 * greys it out and the agent drops it during Render with an audited warning.
 */
export interface ProxyCapabilities {
  reverse_proxy: boolean;
  websocket: boolean;
  force_https: boolean;
  custom_headers: boolean;
  path_rewrite: boolean;
  basic_auth: boolean;
  ip_filter: boolean;
  rate_limit: boolean;
  central_tls: boolean;
  /** Absent on agents that predate per-domain logging control. */
  access_log?: boolean;
  error_log_level?: boolean;
  /** Absent on agents that predate path routes. */
  path_routes?: boolean;
  /** True when the backend replaces ${NAME} in header values at config load (Apache). */
  header_config_vars?: boolean;
  /** Absent on agents that predate custom error pages. */
  error_page?: boolean;
  /**
   * The proxy takes the visitor's address from CF-Connecting-IP behind
   * Cloudflare or a tunnel. False or absent: older agent, Caddy before 2.7,
   * nginx without the realip module.
   */
  client_ip_header?: boolean;
  /** Renders maintenance mode. Absent on agents that predate it. */
  maintenance?: boolean;
  /** Version of the proxy the agent drives (built-in Caddy). Absent on older agents. */
  engine_version?: string;
}

/** The agent's live stream to the orchestrator; every time is the orchestrator's clock. */
export interface AgentConnection {
  stream_connected: boolean;
  /** Connected: when the stream came up. Not connected: when it went down, or when the orchestrator started. */
  since: string;
  /** When the agent last showed it runs its desired routes. */
  last_ack_at?: string;
  reconnects_24h: number;
  /** Set while the orchestrator runs for less than 24 h: reconnects_24h counts since then. */
  reconnects_since?: string;
  family?: 'ipv4' | 'ipv6';
  /** The stream reaches the orchestrator through a reverse proxy (display only). */
  via_proxy: boolean;
}

export interface Agent {
  id: string;
  name: string;
  fqdn: string;
  zones?: Zone[];
  /** 'tunnel': the agent is a tunnel edge (GET/PUT/DELETE /agents/{id}/tunnel); it has no anchor records. */
  dns_mode: 'static' | 'ddns' | 'tunnel';
  ddns_interval: number;
  /** Which records the anchor gets: A and AAAA, A only, AAAA only. Absent on older orchestrators (both). */
  anchor_families?: 'both' | 'v4' | 'v6';
  public_ip?: string;
  /** The agent's public IPv6 address, when it has one (AAAA record). */
  public_ip6?: string;
  /** Provider record ids of the anchor's A and AAAA record; absent while there is none. */
  dns_record_id?: string;
  dns_record_id6?: string;
  /** false: the A record existed before and NurProxy only uses it. Absent on older orchestrators. */
  dns_record_owned?: boolean;
  /** The same for the AAAA record. */
  dns_record_owned6?: boolean;
  status: 'pending' | 'adopted' | 'offline' | 'error';
  last_seen?: string;
  version?: string;
  /**
   * Computed server-side: how the agent's version compares to the orchestrator's
   * ('current' | 'outdated' | 'ahead'). 'unknown' when either side is missing or
   * a non-release (dev) build.
   */
  version_status?: 'current' | 'outdated' | 'ahead' | 'unknown';
  caddy_running?: boolean;
  /**
   * The agent's CURRENT live reverse-proxy mode (§19): 'built-in' (bundled Caddy)
   * or 'existing' (a host-installed nginx/apache/caddy after a hot-switch). Owned
   * by the agent via heartbeat, so the dashboard reflects reality after a switch
   * instead of assuming built-in. Defaults to 'built-in'.
   */
  proxy_mode?: 'built-in' | 'existing';
  /** The agent's instance name when several agents share one host; absent for the default instance. */
  instance?: string;
  /**
   * True when the agent's latest heartbeat named its instance, so an absent
   * `instance` really is the default instance. False or absent: an older
   * agent, an invalid name, or no beat since the orchestrator started, and an
   * absent `instance` says nothing.
   */
  instance_reported?: boolean;
  /** The directory the agent's proxy loads pushed certificates from; absent for older agents. */
  cert_dir?: string;
  last_error?: string;
  dns_error?: string;
  proxy_detection?: ProxyDetection;
  proxy_detected_at?: string;
  proxy_capabilities?: ProxyCapabilities;
  /**
   * The agent's §12 permission self-test for an existing-mode backend (config dir
   * writable? service reloadable?) plus the targeted remediation when a grant is
   * missing. Re-probed each heartbeat, so it clears on its own once granted.
   * Absent in built-in mode or before the first existing-mode beat.
   */
  proxy_permissions?: ProxyPermissions;
  safe_auto_repair_override?: boolean | null;
  safe_auto_repair_effective: boolean;
  recovery_capability?: RecoveryCapability;
  /** Per-agent opt-in: upgrade to the orchestrator's version automatically. Off by default. */
  auto_upgrade?: boolean;
  /** Per-agent opt-in: overwrite config changed on the host instead of holding it as drift. */
  auto_reconcile_config?: boolean;
  /** The agent's own report whether it can replace its binary on its host. Absent for older agents. */
  self_update?: AgentSelfUpdate;
  /** The latest upgrade attempt for this agent, if any. */
  upgrade?: AgentUpgrade;
  /** Unresolved error/critical recovery diagnostics (GET /agents only). */
  open_issues?: number;
  /** State of a tunnel edge's tunnel (GET /agents only); down: no domain of the agent is reachable. */
  tunnel?: { status: string; status_detail?: string; down: boolean };
  /** Set while the agent's configuration is too large to send, so it gets no change (GET /agents only). */
  config_too_large?: { bytes: number; limit: number; since: string };
  /** Set while the agent keeps retrying to start its built-in proxy. */
  proxy_retry?: { attempts: number; next_at?: string; last_error?: string } | null;
  /** What the agent announced it can do ("backend_probes", "proxy_restart"); absent for older agents. */
  features?: string[];
  /**
   * Set for some days after the agent restarted while the orchestrator was
   * unreachable and served its last applied state until it got through
   * (GET /agents only; absent for older agents and orchestrators).
   */
  offline_start?: { since: string; served_seconds: number; reported_at: string };
  /** The agent's stream as the orchestrator sees it (GET /agents only; absent for pending agents and older orchestrators). */
  connection?: AgentConnection;
  created_at: string;
  updated_at: string;
  servers?: Server[];
}

export interface AgentSelfUpdate {
  supported: boolean;
  /** Why self-update is unavailable (only set when supported is false). */
  reason?: string;
  install_kind?: string;
  service_manager?: string;
  dry_run?: boolean;
}

export type AgentUpgradeState =
  | 'requested' | 'downloading' | 'installed' | 'restarting'
  | 'done' | 'failed' | 'rolled_back';

export interface AgentUpgrade {
  id: string;
  agent_id: string;
  from_version: string;
  target_version: string;
  state: AgentUpgradeState;
  error?: string;
  trigger: 'manual' | 'rollout' | 'auto';
  rollout_id?: string;
  requested_by?: string;
  created_at: string;
  updated_at: string;
}

export interface UpgradeRolloutAgent {
  agent_id: string;
  name: string;
  from_version: string;
  state: 'pending' | 'upgrading' | 'done' | 'failed' | 'skipped';
  upgrade_id?: string;
  error?: string;
}

export interface UpgradeRollout {
  id: string;
  target_version: string;
  state: 'running' | 'done' | 'failed';
  started_at: string;
  finished_at?: string;
  current_agent_id?: string;
  error?: string;
  agents: UpgradeRolloutAgent[];
}

export type RecoveryCode =
  | 'managed_orphan_config' | 'managed_stale_temp' | 'managed_cert_file_missing'
  | 'managed_runtime_key_missing' | 'managed_runtime_key_mismatch'
  | 'generated_config_invalid' | 'operator_config_invalid' | 'permission_denied'
  | 'systemd_sandbox_denied' | 'proxy_reload_failed' | 'proxy_not_running'
  | 'port_conflict' | 'proxy_binary_missing' | 'unknown_proxy_error';

export type RecoverySeverity = 'info' | 'warning' | 'error' | 'critical';
export type RecoveryOwnership = 'nurproxy' | 'operator' | 'system' | 'unknown';
export type RecoveryAction =
  | 'prune_managed_orphan' | 'remove_managed_temp' | 'rematerialize_cert_bundle'
  | 'rematerialize_runtime_key' | 'restore_last_live_artifact';
export type RecoveryOperationState =
  | 'detected' | 'diagnosis_only' | 'planned' | 'snapshotted' | 'applying'
  | 'validating' | 'succeeded' | 'rolling_back' | 'rolled_back'
  | 'rollback_failed' | 'suppressed';

export interface RecoveryCapability {
  stage: number;
  actions: RecoveryAction[];
}

export interface RecoveryDiagnostic {
  id: string;
  code: RecoveryCode;
  subsystem: string;
  severity: RecoverySeverity;
  ownership: RecoveryOwnership;
  ownership_confidence?: 'certain' | 'inferred' | 'unknown';
  summary: string;
  evidence: string;
  affected_paths: string[];
  resource_fingerprint: string;
  proposed_action: RecoveryAction | '';
  auto_repair_eligible: boolean;
  hard_change: boolean;
  repair_scope?: string;
  repair_eligible?: boolean;
  repair_refusal_code?: string;
  first_seen_at: string;
  last_seen_at: string;
  occurrences: number;
  resolved_at?: string;
  resolution_reason?: 'repaired' | 'resource_disappeared' | 'desired_state_changed'
    | 'operator_resolved' | 'superseded' | 'condition_no_longer_observed';
  resolution_operation_id?: string;
  breaker?: RecoveryBreaker;
}

export type HardRecoveryAction =
  | 'repair_agent_sandbox_paths' | 'repair_managed_path_access'
  | 'validate_reload_proxy' | 'start_proxy' | 'restart_proxy'
  | 'install_supported_proxy_package' | 'open_proxy_firewall_ports';

export interface HardRecoveryPlanStep {
  kind: string;
  summary: string;
}

export interface HardRecoveryPlan {
  agent_id: string;
  operation_id: string;
  helper_plan_id: string;
  helper_instance_id: string;
  diagnostic_id: string;
  action: HardRecoveryAction;
  logical_target: string;
  display_plan_hash: string;
  execution_plan_hash: string;
  resource_fingerprint: string;
  rollback_coverage: 'full' | 'partial' | 'none';
  signed_plan: {
    envelope: {
      payload: {
        steps: HardRecoveryPlanStep[];
        expires_at: string;
      };
    };
  };
  received_at: string;
  expires_at: string;
  confirmation_event_ids: string[];
  confirmation_times: string[];
  signed_execution_grant?: unknown;
  signed_helper_receipt?: { envelope: { payload: { state: string; sanitized_result: string } } };
}

export interface RecoveryHelperInstance {
  agent_id: string;
  helper_instance_id: string;
  helper_build_id: string;
  attestation_key_id: string;
  hello_digest: string;
  enrolled_at: string;
}

// Set when the newest managed apply receipt is rollback_failed: the root
// helper has latched its persistent breaker and refuses every later apply.
export interface ManagedApplyBreaker {
  open: boolean;
  operation_id: string;
  reason: string;
  opened_at?: string;
}

// Vhost files the newest managed apply left on disk without a desired route;
// repeated by the helper in every receipt until they are removed.
export interface ManagedApplyLeftovers {
  operation_id: string;
  files: string;
  reported_at?: string;
}

export type RecoveryHelperStatus =
  | { enrolled: false }
  | {
      enrolled: true;
      helper: RecoveryHelperInstance;
      managed_apply_breaker?: ManagedApplyBreaker;
      managed_apply_leftovers?: ManagedApplyLeftovers;
    };

export interface RecoveryBreaker {
  open: boolean;
  reason?: 'failure_threshold' | 'rollback_failed_latched';
  expires_at?: string;
}

export interface RecoveryStep {
  name: string;
  summary: string;
  state: RecoveryOperationState;
  at: string;
}

export interface RecoveryOperation {
  operation_id: string;
  diagnostic_id: string;
  action: RecoveryAction;
  source: 'automatic' | 'user';
  state: RecoveryOperationState;
  steps: RecoveryStep[];
  snapshot_reference: string;
  validation_outcome: string;
  rollback_outcome: string;
  error: string;
  started_at: string;
  finished_at?: string | null;
}

export interface Server {
  id: string;
  agent_id: string;
  name: string;
  address: string;
  notes?: string;
  created_at: string;
  /** Set on servers imported from a discovery source (#25). */
  discovery_source_id?: string;
  external_id?: string;
  /** Set while the source no longer reports the machine. */
  discovery_missing_since?: string;
  /** List response only: a cascade delete of this server is in progress. */
  removing?: boolean;
  /**
   * The agent's latest TCP reachability check per backend port in use. Absent
   * when unknown (older agent, agent not reporting, not checked yet); an empty
   * list when nothing sends traffic to the server.
   */
  probes?: { port: number; ok: boolean; since?: string; checked_at: string; error?: string }[];
  /**
   * What the discovery source last saw of the machine behind an imported
   * server. Absent when the server is not imported, the machine is not in the
   * stored result, or the orchestrator is older.
   */
  discovery?: ServerDiscovery;
}

export interface ServerDiscovery {
  /** As the source reports it ("running", "stopped", "paused", ...); empty when unknown. */
  status: string;
  /** Reachable addresses only; empty for a stopped guest. */
  addresses: string[];
  suggested_address?: string;
  /** The last successful run of the source. */
  seen_at?: string;
}

export interface DiscoveryType {
  id: string;
  name: string;
  description: string;
  secret_fields: string[];
}

export interface DiscoverySource {
  id: string;
  type: string;
  type_name: string;
  name: string;
  /** Endpoint and token ID; never the secret. */
  summary: string;
  /** The stored config without its secret fields. */
  settings: Record<string, unknown>;
  /** Seconds; 0 = only on demand. */
  sync_interval: number;
  last_run_at?: string;
  last_error?: string;
  created_at: string;
  candidates: number;
  imported: number;
  missing: number;
  /** Warnings of the stored result ("node pve2 is offline"). Absent on older orchestrators. */
  warnings?: string[];
}

export type DiscoveredAddressKind = 'private' | 'shared' | 'public' | 'container-bridge' | 'link-local' | 'loopback';

export interface DiscoveredAddress {
  ip: string;
  prefix?: number;
  interface?: string;
  kind: DiscoveredAddressKind;
}

export interface DiscoveryCandidate {
  external_id: string;
  name: string;
  kind?: string;
  location?: string;
  status?: string;
  addresses: DiscoveredAddress[];
  suggested_address?: string;
  address_source?: string;
  notes?: string;
  /** Set when the machine is already imported. */
  server_id?: string;
  server_name?: string;
  agent_id?: string;
  /** Every server imported from the machine, one per agent at most. */
  imports?: { server_id: string; server_name: string; agent_id: string }[];
}

export interface DiscoveryView {
  source_id: string;
  last_run_at?: string;
  last_error?: string;
  has_result: boolean;
  candidates: DiscoveryCandidate[];
  warnings?: string[];
  missing: Server[];
}

export interface DiscoveryImportResult {
  created: Server[];
  skipped: { external_id: string; server_id?: string; reason: string }[];
}

export interface Domain {
  id: number;
  subdomain: string;
  zone_id: string;
  server_id: string;
  port: number;
  proxy_config: ProxyConfig;
  manual_config: boolean;
  /** Response-only: the domain's config artifact is pinned manual on the Config page. */
  manual_artifact?: boolean;
  websocket: boolean;
  force_https: boolean;
  ssl_mode: 'auto' | 'manual' | 'off';
  /** cert_only: NurProxy issues + renews the TLS cert and installs it on the
   *  agent without serving a vhost; the operator hand-writes the config. */
  cert_only?: boolean;
  /** Cloudflare proxy (orange cloud) setting. null/absent keeps whatever the
   *  live record has; true/false is enforced. Only Cloudflare zones accept true. */
  proxied?: boolean | null;
  dns_record_id?: string;
  /** Failover backup servers on other agents, most preferred first (#74). */
  backup_server_ids?: string[];
  /** The server whose agent the domain's CNAME points at: the primary
   *  (server_id) unless the reconciler failed over to a backup. */
  active_server_id?: string;
  /** true: NurProxy created or took over the record and deletes it with the
   *  domain; false with a record id: an existing record it uses but leaves. */
  dns_managed?: boolean;
  /** The A/AAAA records of an apex domain on a DNS provider without CNAME
   *  flattening, which gets its agent's addresses instead of a CNAME. */
  apex_records?: { type: 'A' | 'AAAA'; record_id: string; managed: boolean }[];
  /** Maintenance mode; absent from orchestrators that predate it. */
  maintenance?: DomainMaintenance;
  status: 'pending' | 'active' | 'error' | 'deleting' | 'degraded';
  error_msg?: string;
  /** Why the last DNS pass could not create, adopt or correct the record. */
  dns_error?: string;
  last_synced?: string;
  created_at: string;
  updated_at: string;
}

/** One server that may serve a domain, with its agent's health (#74). */
export interface FailoverCandidate {
  server_id: string;
  server_name: string;
  agent_id: string;
  agent_name: string;
  agent_fqdn: string;
  primary: boolean;
  priority: number;
  eligible: boolean;
  healthy: boolean;
  active: boolean;
  last_seen?: string;
  reason?: string;
}

export interface DomainFailoverStatus {
  domain_id: number;
  active_server_id: string;
  pending_server_id?: string;
  pending_since?: string;
  all_down: boolean;
  switched_at?: string;
  switches: number;
  /** A down target is held while agents report in after a restart or outage. */
  settling: boolean;
  candidates: FailoverCandidate[];
}

export interface DNSRecordInfo {
  id: string;
  type: string;
  name: string;
  content: string;
  proxied: boolean;
}

/** What a DNS takeover does at the domain's name (dry run or carried out). */
export interface DNSTakeoverPlan {
  domain_id: number;
  fqdn: string;
  target: string;
  action: 'adopt' | 'replace' | 'create';
  /** The takeover leaves A/AAAA records with the agent's addresses (listed
   *  in target) instead of a CNAME: an apex domain without CNAME flattening. */
  address?: boolean;
  delete: DNSRecordInfo[];
  proxied: boolean;
}

export interface ProxyConfig {
  websocket?: boolean;
  force_https?: boolean;
  max_body_size?: string;
  custom_request_headers?: Record<string, string>;
  custom_response_headers?: Record<string, string>;
  upstream_scheme?: string;
  // tls_policy selects how the public-listener cert is provisioned:
  // "central" (DNS-01 provided cert, the default), "self-acme", or "off".
  tls_policy?: string;
  /** Serve the domain from its zone's shared *.<zone> certificate. */
  tls_wildcard?: boolean;
  /** "off" writes no access log for the domain; unset keeps the host-wide log. */
  access_log?: string;
  /** Minimum error log level (e.g. "crit"); unset keeps the host default. */
  error_log_level?: string;
  /** Extra path-routed upstreams; everything else goes to the domain's server and port. */
  routes?: PathRoute[];
  /**
   * HTTP basic auth. Responses carry password_set instead of the hash; a
   * request sends the plaintext password, or leaves it out to keep the
   * stored one.
   */
  basic_auth?: BasicAuth | null;
  /** Only these IPs / CIDR ranges may connect; empty allows everyone. */
  ip_allowlist?: string[];
  /** These IPs / CIDR ranges get 403; checked before the allowlist. */
  ip_blocklist?: string[];
  /** Requests per second per client; 0 or unset is off. */
  rate_limit?: number;
  /** Upstream timeouts in seconds; 0 or unset keeps the proxy default. */
  timeout_read?: number;
  timeout_write?: number;
  timeout_idle?: number;
  /** @deprecated API-only; use a path route with strip_prefix. Shown when set, never edited. */
  path_strip?: string;
  /** @deprecated API-only, like path_strip. */
  path_rewrite?: string;
}

export interface BasicAuth {
  username: string;
  /** Set by the API when a password is stored; never the hash itself. */
  password_set?: boolean;
  /** Write-only: the new plaintext password. */
  password?: string;
}

/**
 * One path-routed upstream of a domain. An exact route beats any prefix and
 * the longest prefix wins; a prefix "/api" matches "/api" and "/api/...", not
 * "/apix". The server must be on the same agent as the domain's server.
 */
export interface PathRoute {
  match: 'prefix' | 'exact';
  path: string;
  server_id: string;
  port: number;
  upstream_scheme?: string;
  websocket?: boolean;
  strip_prefix?: boolean;
}

export interface AuditLogEntry {
  id: number;
  entity_type: string;
  entity_id: string;
  action: string;
  actor: string;
  /** Channel the action came through: ui | api | mcp | agent | system. */
  source?: string;
  details?: string;
  created_at: string;
  /** Derived from the action: info, warn or error. */
  severity?: 'info' | 'warn' | 'error';
  /** Readable subject (FQDN, agent or server name), resolved server-side. */
  entity_name?: string;
  /** The subject no longer exists: show its name without a link. */
  entity_gone?: boolean;
}

export interface Setting {
  key: string;
  value: string;
  updated_at: string;
}

/** Op type for a pending agent admin op (§19). Only set_proxy_mode for now. */
export type AdminOpType = 'set_proxy_mode';

/** Lifecycle of a pending admin op (§19). */
export type AdminOpStatus = 'pending' | 'applied' | 'expired' | 'canceled';

/** Payload for a set_proxy_mode admin op (§19). Mirrors the agent config keys. */
export interface SetProxyModePayload {
  proxy_mode: 'existing' | 'built-in';
  proxy_type?: string;
  proxy_config_dir?: string;
  proxy_reload_cmd?: string;
  proxy_test_cmd?: string;
  proxy_service?: string;
  proxy_log_paths?: string[];
}

/** The one-time result of preparing an admin op — the code is shown only here (§19). */
export interface PreparedAdminOp {
  id: string;
  code: string;
  expires_at: string;
}

/** The code-free projection of a pending admin op returned to the dashboard (§19). */
export interface AdminOpView {
  id: string;
  op_type: AdminOpType;
  status: AdminOpStatus;
  created_at: string;
  expires_at: string;
  applied_at?: string;
  result?: string;
}

export type ArtifactSource = 'generated' | 'manual';
export type ArtifactApplyState = 'live' | 'applying' | 'drifted' | 'apply_failed';
export type TargetKind = 'file' | 'caddy-route';

export interface ArtifactTarget {
  kind: TargetKind;
  path: string;
}

/** A unit of the central managed-config store (§4). */
export interface ConfigArtifact {
  id: string;
  agent_id: string;
  backend: string;
  target: ArtifactTarget;
  source: ArtifactSource;
  domain_id?: number;
  content: string;
  checksum: string;
  live_version: number;
  enabled: boolean;
  drifted: boolean;
  apply_state: ArtifactApplyState;
  last_error?: string;
  /** Operator's on-disk content captured while drifted (§11): diff baseline + Accept payload. */
  drift_content?: string;
  updated_at: string;
}

/** Backend-neutral proxy route — the structured "mask" recovered from a config (§6). */
export interface ProxyRoute {
  Host?: string;
  Upstream?: { Addr?: string; Port?: number; Scheme?: string };
  WebSocket?: boolean;
  ForceHTTPS?: boolean;
  MaxBodySize?: string;
  RequestHeaders?: Record<string, string>;
  ResponseHeaders?: Record<string, string>;
  Path?: { StripPrefix?: string; Rewrite?: string };
  Timeouts?: { Read?: number; Write?: number; Idle?: number };
  BasicAuth?: { Username?: string } | null;
  IPAllowlist?: string[];
  IPBlocklist?: string[];
  RateLimit?: { RequestsPerSecond?: number };
  TLS?: { Policy?: string; Wildcard?: boolean };
  AccessLog?: string;
  ErrorLogLevel?: string;
  PathRoutes?: Array<{
    Match: 'prefix' | 'exact';
    Path: string;
    Upstream?: { Addr?: string; Port?: number; Scheme?: string };
    WebSocket?: boolean;
    StripPrefix?: boolean;
  }>;
}

/**
 * The structured "mask" view of an artifact's config (§6). The mask is a
 * toggleable, best-effort view: `ok` reports whether it losslessly represents
 * the config; when false the raw text stays authoritative and `unparsed` holds
 * the bytes the parser could not map (never destroyed).
 */
export interface ArtifactMask {
  backend: string;
  ok: boolean;
  route: ProxyRoute;
  unparsed?: string[];
  notes?: string[];
}

/** One entry in an artifact's append-only version history (§4, §11). */
export interface ConfigArtifactVersion {
  id: number;
  artifact_id: string;
  version: number;
  content: string;
  checksum: string;
  source: ArtifactSource;
  actor?: string;
  note?: string;
  created_at: string;
}

/** Lifecycle state of a certificate (F4). 'expiring' = under 14 days left;
 *  'none' = the domain gets no certificate from NurProxy (proxy TLS / TLS off). */
export type CertificateState = 'valid' | 'expiring' | 'expired' | 'failed' | 'backoff' | 'pending' | 'missing' | 'none';

/** One certificate host as GET /certificates and /domains/{id}/certificate report it. */
export interface CertificateInfo {
  host: string;
  domain_ids: number[];
  domains: string[];
  names: string[];
  is_wildcard: boolean;
  source: 'acme' | 'imported' | 'adopted' | 'dryrun' | '';
  issuer: string;
  staging: boolean;
  issued_at?: string;
  expires_at?: string;
  renew_after?: string;
  state: CertificateState;
  last_error?: string;
  last_error_at?: string;
  next_attempt_at?: string;
  /** Cert-only domains: where the agent installs the bundle (default data dir). */
  cert_path?: string;
  key_path?: string;
  /** Agent the adopted certificate came from, with its path on that host. */
  adopted_from?: string;
  /** Issuance waits for a possible adoption from disk until this instant. */
  adoption_hold_until?: string;
}

/** Verdict of a reachability check on one family and port (REQ-769). */
export type ReachState = 'reachable' | 'unreachable' | 'unknown';

/** The latest verdict for one agent, family and port, seen from one vantage point. */
export interface AgentReachability {
  agent_id: string;
  family: 'v4' | 'v6';
  port: number;
  state: ReachState;
  /** Why: ok, hairpin, cgnat, ds_lite, refused, timeout, ... (models.ReachCause*). */
  cause: string;
  /** Where the probe ran from: "orchestrator", another agent, or "external:<service>". */
  vantage: string;
  /** Name of the agent or external service of the vantage point. */
  vantage_name?: string;
  detail?: string;
  checked_at: string;
}

/** GET /agents/{id}/reachability */
export interface AgentReachabilityReport {
  agent_id: string;
  /** A check is due or running. */
  checking: boolean;
  /** The agent's heartbeat comes from a private address: the orchestrator sits in its network. */
  hairpin: boolean;
  results: AgentReachability[] | null;
  /** The external check service behind the "check from outside" button; absent when switched off. */
  external?: { name: string; vantage: string; families: ('v4' | 'v6')[] } | null;
  /** An external check of this agent is running. */
  external_checking?: boolean;
}
