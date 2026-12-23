import type { ProviderType } from './provider-form';
import type { AgentTunnel, TunnelAccess, TunnelAssignResult, TunnelType } from './tunnel';
import type { Provider, Zone, Agent, Server, DiscoveryType, DiscoverySource, DiscoveryView, DiscoveryImportResult, Domain, DNSTakeoverPlan, DomainFailoverStatus, AuditLogEntry, Setting, ConfigArtifact, ConfigArtifactVersion, ArtifactMask, LogTailPoll, AdminOpType, PreparedAdminOp, AdminOpView, RecoveryAction, RecoveryDiagnostic, RecoveryOperation, HardRecoveryPlan, RecoveryHelperInstance, RecoveryHelperStatus, AgentUpgrade, UpgradeRollout, CertCandidates, AgentReachabilityReport } from './types';
import type { ProxyConfigUpdate } from './proxy-config';
import type { CertificateView } from './certificates';
import type { DomainErrorPageView, ErrorPageSetting, ErrorPageView } from './error-page';
import type { MaintenanceUpdate, MaintenanceView } from './maintenance';

const BASE = '/api/v1';

// Registered by App.tsx: a 401 from any non-auth endpoint means the session
// expired, so the app should drop back to the login screen instead of leaving
// every poll toasting errors forever.
let unauthorizedHandler: (() => void) | null = null;
export function onUnauthorized(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

/**
 * Thrown on a 401 outside /auth/*. The global handler already redirects to
 * login, so the toast layer suppresses this error (see errMessage).
 */
export class UnauthorizedError extends Error {
  constructor(body: string) {
    super(`API error 401: ${body}`);
    this.name = 'UnauthorizedError';
  }
}

// ApiError carries the HTTP status and the (JSON-parsed, when possible)
// response body, so callers can branch on structured failures — e.g. the 409
// a parent delete returns while domains still reference it (#104).
export class ApiError extends Error {
  status: number;
  data: unknown;
  constructor(status: number, body: string) {
    super(`API error ${status}: ${body}`);
    this.status = status;
    try { this.data = JSON.parse(body); } catch { this.data = undefined; }
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    ...options,
  });
  if (!res.ok) {
    const body = await res.text();
    // Auth endpoints legitimately return 401 (e.g. wrong password on login)
    // and surface it inline — only a 401 elsewhere means an expired session.
    if (res.status === 401 && !path.startsWith('/auth/')) {
      // Defer to a macrotask so the handler runs after the caller's catch
      // block: a catch that sets its own state (e.g. App's checkSetupWizard
      // setting authState='error') would otherwise overwrite the redirect to
      // login. A microtask is not enough — the awaiting catch resumes as a
      // microtask too, after one queued here.
      window.setTimeout(() => unauthorizedHandler?.(), 0);
      throw new UnauthorizedError(body);
    }
    throw new ApiError(res.status, body);
  }
  // 204 No Content (and other empty bodies) have nothing to parse — return
  // undefined rather than letting res.json() throw on the empty stream.
  if (res.status === 204) return undefined as T;
  return res.json();
}

/**
 * Fetches a file (a GET unless options say otherwise). The session cookie
 * authenticates it like any other request; errors come back as ApiError so
 * callers can show the server's reason.
 */
async function requestFile(path: string, options?: RequestInit): Promise<{ blob: Blob; filename: string }> {
  const res = await fetch(`${BASE}${path}`, options);
  if (!res.ok) {
    const body = await res.text();
    if (res.status === 401) {
      window.setTimeout(() => unauthorizedHandler?.(), 0);
      throw new UnauthorizedError(body);
    }
    throw new ApiError(res.status, body);
  }
  const disposition = res.headers.get('Content-Disposition') ?? '';
  const filename = /filename="?([^";]+)"?/.exec(disposition)?.[1] ?? 'download';
  return { blob: await res.blob(), filename };
}

/** The shared fetch helpers, for feature modules that keep their calls in their own lib file. */
export const apiRequest = request;
export const apiRequestFile = requestFile;

export interface AuthStatus {
  setup_required: boolean;
  authenticated: boolean;
  /** First-run setup from this client needs the one-time setup token. */
  setup_token_required?: boolean;
}

/** One named admin API key; the secret itself is only in the create answer. */
export interface APIKeyInfo {
  id: number;
  name: string;
  hint: string;
  created_at: string;
  last_used_at?: string;
}

/** GET /system: host facts for commands run on the orchestrator. */
export interface SystemInfo {
  version: string;
  /** Absolute data directory; empty for an in-memory database. */
  data_dir: string;
  /** What a setting is while nothing is stored for it, by key. Absent on older orchestrators. */
  setting_defaults?: Record<string, string>;
}

/** One old DNS record the orchestrator still has to delete (GET /dns/cleanups). */
export interface DNSCleanup {
  kind: 'agent' | 'domain';
  id: number;
  fqdn: string;
  record_type: string;
  zone: string;
  provider: string;
  /** Today's name of the agent or domain the record belonged to; empty when it is gone. */
  owner: string;
  reason: string;
  attempts: number;
  last_error: string;
  queued_at: string;
}

export interface DNSCleanups {
  pending: number;
  failing: number;
  cleanups: DNSCleanup[];
}

/** The latest webhook delivery; error fields only while it fails. */
export interface WebhookDelivery {
  ok: boolean;
  at: string;
  action?: string;
  error?: string;
  failing_since?: string;
  failed_count?: number;
}

export interface AuditLogResponse {
  entries: AuditLogEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface HealthResponse {
  status: string;
  version: string;
  dry_run?: boolean;
  dns_dry_run?: boolean;
  acme_dry_run?: boolean;
  discovery_dry_run?: boolean;
  // checks carries subsystem states; "acme_ca" is "ok" or an unreachable
  // detail when the orchestrator cannot reach the ACME CA (#91).
  checks?: Record<string, string>;
  /** When a failing check was first seen failing (RFC 3339), keyed like checks. */
  since?: Record<string, string>;
}

/** Result of a tunnel access test: valid, or the message with the missing field or permission. */
export interface TunnelTestResult {
  valid: boolean;
  message: string;
  code?: string;
  permission?: string;
  config_field?: string;
}

export interface TestProviderZone {
  id: string;
  name: string;
}

/** A zone a provider's token can see; added = the provider already has it. */
export interface ProviderZoneCandidate extends TestProviderZone {
  added: boolean;
}

/** GET /notifications/webhook — the secret itself is never returned. */
export interface WebhookConfig {
  url: string;
  format: 'generic' | 'ntfy' | 'discord' | 'slack';
  secret_set: boolean;
  events: string[];
  custom: boolean;
  default_events: string[];
  /** Address alerts link back to; empty = no links. */
  dashboard_url?: string;
  /** null until something was sent with the current URL, format and secret; absent on older orchestrators. */
  last_delivery?: WebhookDelivery | null;
}

export interface DomainConfig {
  manual: boolean;
  // backend the config is rendered for ("caddy" | "nginx" | "apache"). For caddy,
  // config is a JSON route object; for nginx/apache it is the native config text.
  backend?: string;
  config: unknown;
  // true when the served bytes are the agent's applied artifact rather than a
  // fresh render (optional — older orchestrators don't send it).
  applied?: boolean;
  // Set when manual: "domain" (the domain's own override) or "artifact" (raw
  // edit, kept host change or pinned rollback on the Config page).
  manual_source?: 'domain' | 'artifact';
  // With manual_source "artifact": the artifact and its live version.
  artifact_id?: string;
  version?: number;
}

export const api = {
  // Auth
  authStatus: () => request<AuthStatus>('/auth/status'),
  setup: (password: string, setup_token?: string) =>
    request<{ message: string }>('/auth/setup', { method: 'POST', body: JSON.stringify({ password, setup_token }) }),
  login: (password: string) => request<{ message: string }>('/auth/login', { method: 'POST', body: JSON.stringify({ password }) }),
  logout: () => request<{ message: string }>('/auth/logout', { method: 'POST' }),
  changePassword: (current_password: string, new_password: string) =>
    request<{ message: string }>('/auth/change-password', { method: 'POST', body: JSON.stringify({ current_password, new_password }) }),

  // Providers
  listProviders: () => request<Provider[]>('/providers'),
  createProvider: (data: { type: string; name: string; config: unknown }) =>
    request<{ id: string; name: string }>('/providers', { method: 'POST', body: JSON.stringify(data) }),
  updateProvider: (id: string, data: Partial<Provider>) =>
    request<{ message: string }>(`/providers/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteProvider: (id: string) => request<{ message: string }>(`/providers/${id}`, { method: 'DELETE' }),
  /** Deletes the provider and its zones; refused (409, zones_with_domains) while a zone still has domains. */
  deleteProviderWithZones: (id: string) => request<{ message: string }>(`/providers/${id}?with_zones=true`, { method: 'DELETE' }),
  testProvider: (data: { type: string; config: unknown }) =>
    request<{ valid: boolean; message: string; zones?: TestProviderZone[]; lists_zones?: boolean }>('/providers/test', { method: 'POST', body: JSON.stringify(data) }),
  /** The provider types this orchestrator offers, with their form fields and capabilities. */
  listProviderTypes: () => request<ProviderType[]>('/providers/types'),

  // Tunnel accesses (REQ-766), separate from the DNS providers.
  listTunnelTypes: () => request<TunnelType[]>('/tunnel-providers/types'),
  listTunnelAccesses: () => request<TunnelAccess[]>('/tunnel-providers'),
  getTunnelAccess: (id: string) => request<TunnelAccess & { public_config?: Record<string, unknown> }>(`/tunnel-providers/${id}`),
  createTunnelAccess: (data: { type: string; name: string; config: unknown }) =>
    request<TunnelAccess>('/tunnel-providers', { method: 'POST', body: JSON.stringify(data) }),
  updateTunnelAccess: (id: string, data: { name?: string; config?: unknown }) =>
    request<{ message: string }>(`/tunnel-providers/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteTunnelAccess: (id: string) => request<{ message: string }>(`/tunnel-providers/${id}`, { method: 'DELETE' }),
  /** Test a config that is not stored; the answer carries the missing permission, if any. */
  testTunnelAccess: (data: { type: string; config: unknown }) =>
    request<TunnelTestResult>('/tunnel-providers/test', { method: 'POST', body: JSON.stringify(data) }),
  /** Test the stored config, or a changed one (empty secrets keep the stored value). */
  testExistingTunnelAccess: (id: string, config?: unknown) =>
    request<TunnelTestResult>(`/tunnel-providers/${id}/test`, { method: 'POST', body: config === undefined ? undefined : JSON.stringify({ config }) }),
  getAgentTunnel: (id: string) => request<AgentTunnel>(`/agents/${id}/tunnel`),
  setAgentTunnel: (id: string, tunnelProviderId: string) =>
    request<TunnelAssignResult>(`/agents/${id}/tunnel`, { method: 'PUT', body: JSON.stringify({ tunnel_provider_id: tunnelProviderId }) }),
  /** The agent becomes an anchored edge again; its tunnel is deleted once its domains point at the anchor. */
  removeAgentTunnel: (id: string, dnsMode: 'static' | 'ddns' = 'static') =>
    request<{ message: string; dns_mode: string }>(`/agents/${id}/tunnel?dns_mode=${dnsMode}`, { method: 'DELETE' }),
  /** One provider; public_config holds its non-secret settings, never a secret. */
  getProvider: (id: string) => request<Provider & { public_config?: Record<string, unknown> }>(`/providers/${id}`),

  // Zones
  listAllZones: () => request<Zone[]>('/zones'),
  createZonesBatch: (data: { provider_id: string; zones: Array<{ external_id: string; name: string }> }) =>
    request<Array<{ id: string; name: string }>>('/zones/batch', { method: 'POST', body: JSON.stringify(data) }),
  deleteZone: (id: string, cascade = false) => request<{ message: string }>(`/zones/${id}${cascade ? '?cascade=true' : ''}`, { method: 'DELETE' }),

  // Agents
  listAgents: () => request<Agent[]>('/agents'),
  updateAgent: (id: string, data: { name?: string; fqdn?: string; zone_ids?: string[]; dns_mode?: string; ddns_interval?: number; anchor_families?: 'both' | 'v4' | 'v6' }) =>
    request<Agent>(`/agents/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  adoptAgent: (id: string, data: { name?: string; fqdn?: string; zone_ids?: string[]; dns_mode?: string; ddns_interval?: number; anchor_families?: 'both' | 'v4' | 'v6' }) =>
    request<Agent>(`/agents/${id}/adopt`, { method: 'PUT', body: JSON.stringify(data) }),
  rejectAgent: (id: string) => request<{ message: string }>(`/agents/${id}/reject`, { method: 'PUT' }),
  deleteAgent: (id: string, cascade = false) => request<{ message: string }>(`/agents/${id}${cascade ? '?cascade=true' : ''}`, { method: 'DELETE' }),
  // Reachability from outside (REQ-769): the latest verdicts, and a new check.
  getAgentReachability: (id: string) => request<AgentReachabilityReport>(`/agents/${id}/reachability`),
  checkAgentReachability: (id: string) => request<{ message: string }>(`/agents/${id}/reachability/check`, { method: 'POST' }),
  // Only on the operator's request: the external service sees the agent's public address and ports.
  checkAgentReachabilityExternal: (id: string) => request<{ message: string; service: string }>(`/agents/${id}/reachability/external`, { method: 'POST' }),
  listRecoveryDiagnostics: (id: string, includeResolved = true, resolvedLimit = 100) =>
    request<RecoveryDiagnostic[]>(`/agents/${id}/diagnostics?include_resolved=${includeResolved}${includeResolved ? `&resolved_limit=${resolvedLimit}` : ''}`),
  listRecoveryOperations: (id: string, limit = 50) =>
    request<RecoveryOperation[]>(`/agents/${id}/repairs?limit=${limit}`),
  createRecoveryRepair: (id: string, diagnosticId: string, action: RecoveryAction) =>
    request<RecoveryOperation>(`/agents/${id}/repairs`, {
      method: 'POST', body: JSON.stringify({ diagnostic_id: diagnosticId, action }),
    }),
  // Agent self-update (#73). An empty version means the orchestrator's own.
  upgradeAgent: (id: string, version?: string, allowPrerelease = false) =>
    request<AgentUpgrade>(`/agents/${id}/upgrade`, {
      method: 'POST',
      body: JSON.stringify({ ...(version ? { version } : {}), ...(allowPrerelease ? { allow_prerelease: true } : {}) }),
    }),
  listAgentUpgrades: (id: string) => request<AgentUpgrade[]>(`/agents/${id}/upgrades`),
  setAgentAutoUpgrade: (id: string, enabled: boolean) =>
    request<{ auto_upgrade: boolean }>(`/agents/${id}/auto-upgrade`, { method: 'PUT', body: JSON.stringify({ enabled }) }),
  setAgentAutoReconcile: (id: string, enabled: boolean) =>
    request<{ enabled: boolean }>(`/agents/${id}/auto-reconcile`, { method: 'PUT', body: JSON.stringify({ enabled }) }),
  upgradeOutdatedAgents: (version?: string, allowPrerelease = false) =>
    request<UpgradeRollout>('/agents/upgrade-outdated', {
      method: 'POST',
      body: JSON.stringify({ ...(version ? { version } : {}), ...(allowPrerelease ? { allow_prerelease: true } : {}) }),
    }),
  getUpgradeRollout: () => request<{ rollout: UpgradeRollout | null }>('/agents/upgrade-rollout'),
  setAgentSafeAutoRepair: (id: string, mode: 'inherit' | 'enabled' | 'disabled') =>
    request<{ mode: string; safe_auto_repair_effective: boolean }>(`/agents/${id}/safe-auto-repair`, {
      method: 'PUT', body: JSON.stringify({ mode }),
    }),
  listHardRecoveryPlans: (id: string) =>
    request<HardRecoveryPlan[]>(`/agents/${id}/recovery/hard-plans`),
  getRecoveryHelperStatus: (id: string) =>
    request<RecoveryHelperStatus>(`/agents/${id}/recovery/helper-status`),
  enrollRecoveryHelper: (id: string, signedHello: unknown) =>
    request<RecoveryHelperInstance>(`/agents/${id}/recovery/helper`, {
      method: 'PUT', body: JSON.stringify(signedHello),
    }),
  confirmHardRecoveryPlan: (id: string, planId: string, phase: 1 | 2, confirmationEventId: string, displayPlanHash: string, freshPassword?: string) =>
    request<HardRecoveryPlan>(`/agents/${id}/recovery/plans/${planId}/confirm`, {
      method: 'POST', body: JSON.stringify({ phase, confirmation_event_id: confirmationEventId, display_plan_hash: displayPlanHash, fresh_password: freshPassword }),
    }),

  // Servers
  listServers: (agentId: string) => request<Server[]>(`/agents/${agentId}/servers`),
  createServer: (agentId: string, data: { name: string; address: string; notes?: string }) =>
    request<Server>(`/agents/${agentId}/servers`, { method: 'POST', body: JSON.stringify(data) }),
  updateServer: (id: string, data: Partial<Server>) =>
    request<Server>(`/servers/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteServer: (id: string, cascade = false) => request<{ message: string }>(`/servers/${id}${cascade ? '?cascade=true' : ''}`, { method: 'DELETE' }),
  importServers: (agentId: string, data: { source_id: string; items: { external_id: string; name?: string; address?: string; notes?: string }[] }) =>
    request<DiscoveryImportResult>(`/agents/${agentId}/servers/import`, { method: 'POST', body: JSON.stringify(data) }),

  // Server discovery (#25)
  listDiscoveryTypes: () => request<DiscoveryType[]>('/discovery/types'),
  listDiscoverySources: () => request<DiscoverySource[]>('/discovery/sources'),
  createDiscoverySource: (data: { type: string; name: string; config: Record<string, unknown>; sync_interval: number; skip_test?: boolean }) =>
    request<DiscoverySource>('/discovery/sources', { method: 'POST', body: JSON.stringify(data) }),
  updateDiscoverySource: (id: string, data: { name?: string; config?: Record<string, unknown>; sync_interval?: number; skip_test?: boolean }) =>
    request<DiscoverySource>(`/discovery/sources/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteDiscoverySource: (id: string) => request<{ message: string }>(`/discovery/sources/${id}`, { method: 'DELETE' }),
  testDiscoverySource: (data: { type?: string; config?: Record<string, unknown>; source_id?: string }) =>
    request<{ valid: boolean; message: string }>('/discovery/test', { method: 'POST', body: JSON.stringify(data) }),
  runDiscovery: (id: string) => request<DiscoveryView>(`/discovery/sources/${id}/run`, { method: 'POST' }),
  getDiscoveryCandidates: (id: string) => request<DiscoveryView>(`/discovery/sources/${id}/candidates`),

  // Domains
  listDomains: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return request<Domain[]>(`/domains${qs}`);
  },
  createDomain: (data: Partial<Domain>) =>
    request<Domain>('/domains', { method: 'POST', body: JSON.stringify(data) }),
  getDomain: (id: number) => request<Domain>(`/domains/${id}`),
  updateDomain: (id: number, data: Partial<Omit<Domain, 'proxy_config'>> & { proxy_config?: ProxyConfigUpdate }) =>
    request<Domain>(`/domains/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  deleteDomain: (id: number) => request<{ message: string }>(`/domains/${id}`, { method: 'DELETE' }),
  getDomainFailover: (id: number) => request<DomainFailoverStatus>(`/domains/${id}/failover`),
  getDomainErrorPage: (id: number) => request<DomainErrorPageView>(`/domains/${id}/error-page`),
  /** html null removes the domain's own page; it then shows the global one. */
  updateDomainErrorPage: (id: number, html: string | null) =>
    request<DomainErrorPageView>(`/domains/${id}/error-page`, { method: 'PUT', body: JSON.stringify({ html }) }),
  getDomainMaintenance: (id: number) => request<MaintenanceView>(`/domains/${id}/maintenance`),
  updateDomainMaintenance: (id: number, update: MaintenanceUpdate) =>
    request<MaintenanceView>(`/domains/${id}/maintenance`, { method: 'PUT', body: JSON.stringify(update) }),
  setDomainBackups: (id: number, serverIds: string[]) =>
    request<DomainFailoverStatus>(`/domains/${id}/backups`, { method: 'PUT', body: JSON.stringify({ server_ids: serverIds }) }),
  getDomainConfig: (id: number) => request<DomainConfig>(`/domains/${id}/config`),
  updateDomainConfig: (id: number, config: unknown) =>
    request<{ message: string }>(`/domains/${id}/config`, { method: 'PUT', body: JSON.stringify({ config }) }),
  resetDomainConfig: (id: number) =>
    request<{ message: string }>(`/domains/${id}/config/reset`, { method: 'POST' }),
  /** Asks the agent to restart its built-in proxy now (409 with a reason when it cannot). */
  restartAgentProxy: (id: string) => request<{ message: string }>(`/agents/${id}/proxy/restart`, { method: 'POST' }),
  /** Asks the agent for a fresh proxy detection (it caches detection otherwise). 409 when it cannot. */
  detectAgent: (id: string) => request<{ message: string }>(`/agents/${id}/detect`, { method: 'POST' }),
  /** Runs the domain's push, DNS pass and certificate issuance again now. */
  retryDomain: (id: number) =>
    request<{ message: string; pushed: string[]; offline?: string[]; dns: boolean; certificate: boolean }>(`/domains/${id}/retry`, { method: 'POST' }),
  getCertCandidates: (id: number) => request<CertCandidates>(`/domains/${id}/certificate/candidates`),
  issueCertificateNow: (id: number) =>
    request<{ message: string }>(`/domains/${id}/certificate/issue-now`, { method: 'POST' }),
  adoptCertificate: (id: number, fingerprint: string, agentId: string) =>
    request<{ message: string; expires_at: string; source_path?: string; warning?: string }>(`/domains/${id}/certificate/adopt`, {
      method: 'POST', body: JSON.stringify({ fingerprint, agent_id: agentId }),
    }),
  // Certificates (F4)
  listCertificates: () => request<CertificateView[]>('/certificates'),
  getDomainCertificate: (id: number) => request<CertificateView>(`/domains/${id}/certificate`),
  /** keep=true: renewal never replaces the domain's uploaded certificate. */
  setCertificateKeep: (id: number, keep: boolean) =>
    request<{ host: string; keep: boolean }>(`/domains/${id}/certificate/keep`, { method: 'PUT', body: JSON.stringify({ keep }) }),
  /** The PEM serving the domain: the full chain, or the private key (audited). */
  downloadDomainCertificate: (id: number, part: 'fullchain' | 'key') =>
    requestFile(`/domains/${id}/certificate/download?part=${part}`),
  /** The certificate serving the domain as a ZIP of cert.pem, chain.pem and
   *  fullchain.pem; privkey.pem only with includeKey. Audited, never cached. */
  exportDomainCertificateZip: (id: number, includeKey: boolean) =>
    requestFile(`/domains/${id}/certificate/export`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format: 'zip', include_key: includeKey }),
    }),
  /** Re-orders every staging certificate now (after switching to production). */
  reissueStagingCertificates: () =>
    request<{ count: number }>('/certificates/reissue-staging', { method: 'POST' }),
  /** Renews (or first-issues) the certificate for host now. done=false: the order
   *  is still running in the background. An uploaded certificate is only replaced
   *  with replaceImported (409 code "imported" otherwise). */
  renewCertificate: (host: string, replaceImported = false) =>
    request<{ done: boolean; certificate?: CertificateView; message: string }>('/certificates/renew', {
      method: 'POST', body: JSON.stringify({ host, replace_imported: replaceImported }),
    }),
  importDomainCertificate: (id: number, certPem: string, keyPem: string) =>
    request<{ message: string; expires_at: string; warning?: string }>(`/domains/${id}/certificate`, {
      method: 'PUT', body: JSON.stringify({ cert_pem: certPem, key_pem: keyPem }),
    }),
  /** Lists the records a DNS takeover would delete; changes nothing. */
  previewDnsTakeover: (id: number) =>
    request<{ message: string; plan: DNSTakeoverPlan; dry_run: boolean }>(`/domains/${id}/dns/takeover?dry_run=true`, { method: 'POST' }),
  /** expectDelete: the record ids from the preview; the server refuses (409)
   *  when the records at the name changed since. */
  dnsTakeover: (id: number, expectDelete: string[]) =>
    request<{ message: string; plan: DNSTakeoverPlan }>(`/domains/${id}/dns/takeover`, { method: 'POST', body: JSON.stringify({ expect_delete: expectDelete }) }),

  // Config artifacts + drift review (§11, Phase 3)
  listArtifacts: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return request<ConfigArtifact[]>(`/artifacts${qs}`);
  },
  getArtifact: (id: string) => request<ConfigArtifact>(`/artifacts/${id}`),
  listArtifactVersions: (id: string) => request<ConfigArtifactVersion[]>(`/artifacts/${id}/versions`),
  acceptArtifact: (id: string, content?: string) =>
    request<ConfigArtifactVersion>(`/artifacts/${id}/accept`, { method: 'POST', body: JSON.stringify(content !== undefined ? { content } : {}) }),
  rejectArtifact: (id: string) => request<ConfigArtifact>(`/artifacts/${id}/reject`, { method: 'POST' }),
  rollbackArtifact: (id: string, version: number) =>
    request<ConfigArtifactVersion>(`/artifacts/${id}/rollback`, { method: 'POST', body: JSON.stringify({ version }) }),
  bulkArtifacts: (action: 'accept' | 'reject', agentId?: string) =>
    request<{ action: string; resolved: number; total: number }>('/artifacts/bulk', {
      method: 'POST',
      body: JSON.stringify({ action, agent_id: agentId ?? '' }),
    }),
  // Bulk review over the artifacts the operator selected. Accept skips the
  // ones whose host content has not arrived yet, reject the ones without a
  // domain (both counted in `skipped`; the latter also in `skipped_no_domain`).
  bulkArtifactsSelected: (action: 'accept' | 'reject', ids: string[]) =>
    request<{ action: string; resolved: number; skipped: number; skipped_no_domain?: number; total: number }>('/artifacts/bulk', {
      method: 'POST',
      body: JSON.stringify({ action, ids }),
    }),
  // Config UX: structured "mask" + raw edit + reset-to-model (§6, Phase 6)
  artifactMask: (id: string) => request<ArtifactMask>(`/artifacts/${id}/mask`),
  editArtifactContent: (id: string, content: string) =>
    request<ConfigArtifactVersion>(`/artifacts/${id}/content`, { method: 'PUT', body: JSON.stringify({ content }) }),
  resetArtifactToModel: (id: string) =>
    request<ConfigArtifactVersion>(`/artifacts/${id}/reset-to-model`, { method: 'POST' }),
  /** What reset-to-model would stage, nothing stored. exact=false: the agent renders it (nginx), no preview. */
  previewResetArtifactToModel: (id: string) =>
    request<{ content: string; exact: boolean }>(`/artifacts/${id}/reset-to-model?dry=1`, { method: 'POST' }),

  // System
  health: () => request<HealthResponse>('/health'),
  getAuditLog: (params?: Record<string, string>) => {
    const qs = params ? '?' + new URLSearchParams(params).toString() : '';
    return request<AuditLogResponse>(`/audit-log${qs}`);
  },
  getSettings: () => request<Setting[]>('/settings'),
  /** The stored "Address for agents" (setting agent_url); '' when none is set. */
  getAgentUrl: () => request<Setting[]>('/settings').then((s) => s.find((st) => st.key === 'agent_url')?.value ?? ''),
  updateSetting: (key: string, value: string) =>
    request<{ key: string; value: string }>(`/settings/${key}`, { method: 'PUT', body: JSON.stringify({ value }) }),
  getErrorPage: () => request<ErrorPageView>('/settings/error-page'),
  updateErrorPage: (setting: ErrorPageSetting) =>
    request<ErrorPageView>('/settings/error-page', { method: 'PUT', body: JSON.stringify(setting) }),

  // On-demand log tailing (§15): open → poll → close. The agent tails the file
  // and posts chunks back up its stream; the dashboard never reaches the agent.
  startLogTail: (agentId: string, path: string, lines?: number) =>
    request<{ session_id: string }>(`/agents/${agentId}/logs/tail`, {
      method: 'POST',
      body: JSON.stringify({ path, lines: lines ?? 0 }),
    }),
  pollLogTail: (agentId: string, sessionId: string, cursor: number) =>
    request<LogTailPoll>(`/agents/${agentId}/logs/tail/${sessionId}?cursor=${cursor}`),
  stopLogTail: (agentId: string, sessionId: string) =>
    request<{ status: string }>(`/agents/${agentId}/logs/tail/${sessionId}`, { method: 'DELETE' }),

  // Agent admin-change channel (§19): prepare a pending op (returns a one-time
  // confirmation code), list the agent's pending ops, or cancel one. The
  // privileged apply stays gated on local shell presence on the host.
  prepareAdminOp: (agentId: string, opType: AdminOpType, payload: unknown) =>
    request<PreparedAdminOp>(`/agents/${agentId}/admin-ops`, {
      method: 'POST',
      body: JSON.stringify({ op_type: opType, payload }),
    }),
  listAdminOps: (agentId: string) =>
    request<{ ops: AdminOpView[] }>(`/agents/${agentId}/admin-ops`),
  cancelAdminOp: (agentId: string, opId: string) =>
    request<void>(`/agents/${agentId}/admin-ops/${opId}`, { method: 'DELETE' }),

  // Admin API key
  listAPIKeys: () => request<APIKeyInfo[]>('/api-keys'),
  createAPIKey: (name: string) =>
    request<APIKeyInfo & { api_key: string }>('/api-keys', { method: 'POST', body: JSON.stringify({ name }) }),
  deleteAPIKey: (id: number) => request<{ message: string }>(`/api-keys/${id}`, { method: 'DELETE' }),
  systemInfo: () => request<SystemInfo>('/system'),
  listDNSCleanups: () => request<DNSCleanups>('/dns/cleanups'),

  // Sessions: logout (above) ends this browser only; this ends every device.
  logoutAll: () => request<{ message: string }>('/auth/logout-all', { method: 'POST' }),

  // Provider maintenance: test the stored token (no config) or a candidate
  // token (config) and list the zones it sees, marked when already added.
  testExistingProvider: (id: string, config?: unknown) =>
    request<{ valid: boolean; message: string; zones?: ProviderZoneCandidate[]; lists_zones?: boolean }>(`/providers/${id}/test`, {
      method: 'POST',
      body: JSON.stringify(config === undefined ? {} : { config }),
    }),
  renameOrRotateProvider: (id: string, data: { name?: string; config?: unknown }) =>
    request<{ message: string }>(`/providers/${id}`, { method: 'PUT', body: JSON.stringify(data) }),

  // Webhook notifications
  getWebhook: () => request<WebhookConfig>('/notifications/webhook'),
  testWebhook: (data: { url?: string; secret?: string; format?: string }) =>
    request<{ delivered: boolean; error?: string }>('/notifications/webhook/test', { method: 'POST', body: JSON.stringify(data) }),
};
