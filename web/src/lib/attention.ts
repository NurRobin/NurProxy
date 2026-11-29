import { useEffect, useSyncExternalStore } from 'react';
// Explicit .ts extensions keep this module loadable by the node test runner (test/attention.test.ts).
import { api, ApiError, type HealthResponse } from './api.ts';
import { agentHealth, domainServing, proxyDown } from './status.ts';
import type { Agent, CertificateInfo, ConfigArtifact, Domain, Server } from './types';

/**
 * Everything that needs a look, counted once for the whole dashboard. The
 * Overview health summary, the wallboard, the nav badges, the spreadsheet
 * header and the tab title all read these numbers, so no surface can say
 * "all normal" while another one shows a problem.
 */
export interface Attention {
  domainErrors: number;
  /** Domains serving with options dropped (e.g. plain HTTP, no certificate yet). */
  domainDegraded: number;
  agentsOffline: number;
  /** The single offline agent, so a chip can open it directly. */
  offlineAgentId?: string;
  /** Domains whose serving agent is offline right now (not part of `total`, it explains `agentsOffline`). */
  affectedDomains: number;
  /** Connected agents whose built-in proxy is not running: nothing they carry is served. */
  agentsProxyDown: number;
  proxyDownAgentId?: string;
  /** Domains on those agents (not part of `total`, like affectedDomains). */
  proxyDownDomains: number;
  agentErrors: number;
  /** Connected agents with an operational error or a failed permission self-test. */
  agentsDegraded: number;
  /** Agents with open error/critical recovery diagnostics, and how many diagnostics. */
  agentsWithIssues: number;
  issues: number;
  issueAgentId?: string;
  drifted: number;
  applyFailed: number;
  /** The single apply_failed artifact, so a chip can deep-link to it. */
  applyFailedId?: string;
  /** Certificates that failed, wait in backoff or have expired. */
  certsFailing: number;
  /** Certificates valid for less than 14 days. */
  certsExpiring: number;
  /** The orchestrator cannot reach the ACME CA: no issuance or renewal works. */
  caUnreachable: boolean;
  /** No ACME email while domains need certificates from NurProxy: none are issued. */
  noAcmeEmail: boolean;
  /** Agents waiting for approval: an action, not a fault, so not part of `total`. */
  pendingAgents: number;
  /** No agent at all: nothing to be healthy about yet. */
  notSetUp: boolean;
  /** Number of problems (everything above except the domain counts that explain an agent, pending and notSetUp). */
  total: number;
  /** At least one problem means something is down or failing (red), not only limited (amber). */
  severe: boolean;
  /** The last poll failed: the counts are from an older snapshot and may be wrong. */
  unknown: boolean;
}

export interface AttentionInput {
  agents: Agent[];
  domains: Domain[];
  artifacts: ConfigArtifact[];
  /** server id → agent id, for the servers of agents that cannot serve (offline, proxy down). */
  serverAgent?: Record<string, string>;
  /** /health, for the CA check and whether ACME is simulated. */
  health?: HealthResponse | null;
  /** Whether acme_email is set; undefined while unknown (then it is not counted). */
  acmeEmailSet?: boolean;
  /** GET /certificates; undefined when this orchestrator has no such endpoint. */
  certificates?: CertificateInfo[];
  /** agent id → number of open error/critical recovery diagnostics. */
  diagnostics?: Record<string, number>;
  failing?: boolean;
}

/** The server a domain is served from right now (a failover may have moved it). */
export function servingServer(d: Pick<Domain, 'server_id' | 'active_server_id'>): string {
  return d.active_server_id || d.server_id;
}

/** The domain needs a certificate that NurProxy issues (not proxy-managed TLS, not TLS off). */
export function usesCentralTLS(d: Pick<Domain, 'ssl_mode' | 'proxy_config'>): boolean {
  const policy = d.proxy_config?.tls_policy;
  return d.ssl_mode !== 'off' && policy !== 'self-acme' && policy !== 'off';
}

/** The ACME CA check from /health, when it reports a failure. */
export function caFailure(health?: HealthResponse | null): string | undefined {
  const c = health?.checks?.acme_ca;
  return c && c !== 'ok' ? c : undefined;
}

export function computeAttention({
  agents, domains, artifacts, serverAgent = {}, health, acmeEmailSet, certificates = [], diagnostics = {}, failing = false,
}: AttentionInput): Attention {
  const live = domains.filter((d) => d.status !== 'deleting');
  const health_ = agents.map(agentHealth);
  const byId = new Map(agents.map((a) => [a.id, a]));
  const offline = agents.filter((_, i) => health_[i] === 'offline');
  const down = agents.filter(proxyDown);
  const enabled = artifacts.filter((a) => a.enabled);
  const failed = enabled.filter((a) => a.apply_state === 'apply_failed');
  const agentOfServer = (sid: string) => byId.get(serverAgent[sid] ?? '');
  const serving = live.map((d) => domainServing(d, agentOfServer));
  const withIssues = agents.filter((ag) => ag.status !== 'offline' && (diagnostics[ag.id] ?? 0) > 0);

  const a: Attention = {
    domainErrors: live.filter((d) => d.status === 'error').length,
    domainDegraded: live.filter((d, i) => d.status === 'degraded' && serving[i] === 'served').length,
    agentsOffline: offline.length,
    offlineAgentId: offline.length === 1 ? offline[0].id : undefined,
    affectedDomains: serving.filter((s) => s === 'agent_offline').length,
    agentsProxyDown: down.length,
    proxyDownAgentId: down.length === 1 ? down[0].id : undefined,
    proxyDownDomains: serving.filter((s) => s === 'proxy_down').length,
    agentErrors: agents.filter((ag, i) => health_[i] === 'error' && !proxyDown(ag)).length,
    agentsDegraded: health_.filter((h) => h === 'degraded').length,
    agentsWithIssues: withIssues.length,
    issues: withIssues.reduce((n, ag) => n + (diagnostics[ag.id] ?? 0), 0),
    issueAgentId: withIssues.length === 1 ? withIssues[0].id : undefined,
    drifted: enabled.filter((x) => x.drifted || x.apply_state === 'drifted').length,
    applyFailed: failed.length,
    applyFailedId: failed.length === 1 ? failed[0].id : undefined,
    certsFailing: certificates.filter((c) => c.state === 'failed' || c.state === 'backoff' || c.state === 'expired').length,
    certsExpiring: certificates.filter((c) => c.state === 'expiring').length,
    caUnreachable: !!caFailure(health),
    // Simulated ACME issues without an email, so only a real CA makes this a problem.
    noAcmeEmail: acmeEmailSet === false && !!health && !health.acme_dry_run && live.some(usesCentralTLS),
    pendingAgents: health_.filter((h) => h === 'pending').length,
    notSetUp: agents.length === 0,
    total: 0,
    severe: false,
    unknown: failing,
  };
  const severe = a.domainErrors + a.agentsOffline + a.agentsProxyDown + a.agentErrors + a.agentsWithIssues
    + a.applyFailed + a.certsFailing + (a.caUnreachable ? 1 : 0);
  a.total = severe + a.domainDegraded + a.agentsDegraded + a.drifted + a.certsExpiring + (a.noAcmeEmail ? 1 : 0);
  a.severe = severe > 0;
  return a;
}

/** "(3) NurProxy" while something needs a look, "(?) NurProxy" while the status is unknown. */
export function attentionTitle(a: Pick<Attention, 'total' | 'unknown'>, base = 'NurProxy'): string {
  if (a.unknown) return `(?) ${base}`;
  return a.total > 0 ? `(${a.total}) ${base}` : base;
}

// ---- shared store: one poll for every consumer ----

export interface AttentionSnapshot {
  agents: Agent[];
  domains: Domain[];
  artifacts: ConfigArtifact[];
  /** server id → agent id for the servers of agents that cannot serve (see loadServerAgents). */
  serverAgent: Record<string, string>;
  health: HealthResponse | null;
  acmeEmailSet?: boolean;
  certificates?: CertificateInfo[];
  diagnostics: Record<string, number>;
  attention: Attention;
  /** At least one poll has finished (successfully or not). */
  loaded: boolean;
  /** ISO time of the last successful poll; null if none succeeded yet. */
  lastOk: string | null;
  failing: boolean;
  /** Why the last poll failed (network or HTTP error), for LoadError. */
  error: unknown;
}

const VISIBLE_MS = 30_000;
// A background tab keeps polling (slower) so its title can still say "(2) NurProxy".
const HIDDEN_MS = 60_000;

let snapshot: AttentionSnapshot = {
  agents: [], domains: [], artifacts: [], serverAgent: {}, health: null, diagnostics: {},
  attention: computeAttention({ agents: [], domains: [], artifacts: [] }),
  loaded: false, lastOk: null, failing: false, error: null,
};
const listeners = new Set<() => void>();
let timer: ReturnType<typeof setTimeout> | null = null;
let inflight: Promise<void> | null = null;

function publish(next: Partial<AttentionSnapshot>) {
  const merged = { ...snapshot, ...next };
  merged.attention = computeAttention(merged);
  snapshot = merged;
  listeners.forEach((l) => l());
}

async function loadServerAgents(agents: Agent[]): Promise<Record<string, string>> {
  // Only agents that cannot serve matter ("N domains down"); healthy ones cost no request.
  const down = agents.filter((a) => a.status === 'offline' || proxyDown(a));
  const lists = await Promise.all(down.map(async (a) => {
    try { return { agent: a.id, servers: await api.listServers(a.id) }; }
    catch { return { agent: a.id, servers: [] as Server[] }; }
  }));
  const map: Record<string, string> = {};
  for (const { agent, servers } of lists) for (const s of servers) map[s.id] = agent;
  return map;
}

async function loadDiagnostics(agents: Agent[]): Promise<Record<string, number>> {
  const reachable = agents.filter((a) => a.status === 'adopted');
  const counts = await Promise.all(reachable.map(async (a) => {
    try {
      const open = await api.listRecoveryDiagnostics(a.id, false);
      return [a.id, open.filter((d) => !d.resolved_at && (d.severity === 'error' || d.severity === 'critical')).length] as const;
    } catch { return [a.id, snapshot.diagnostics[a.id] ?? 0] as const; }
  }));
  return Object.fromEntries(counts);
}

/** Best effort: an extra source that fails keeps its last value instead of failing the whole status. */
async function extras(agents: Agent[]): Promise<Partial<AttentionSnapshot>> {
  const [health, settings, certs, diagnostics] = await Promise.allSettled([
    api.health(),
    api.getSettings(),
    api.listCertificates(),
    loadDiagnostics(agents),
  ]);
  const out: Partial<AttentionSnapshot> = {};
  if (health.status === 'fulfilled') out.health = health.value;
  if (settings.status === 'fulfilled') out.acmeEmailSet = !!settings.value.find((s) => s.key === 'acme_email')?.value?.trim();
  if (certs.status === 'fulfilled') out.certificates = Array.isArray(certs.value) ? certs.value : [];
  // An orchestrator without the certificates endpoint has nothing to report there.
  else if (certs.reason instanceof ApiError && certs.reason.status === 404) out.certificates = undefined;
  if (diagnostics.status === 'fulfilled') out.diagnostics = diagnostics.value;
  return out;
}

function poll(): Promise<void> {
  if (inflight) return inflight;
  inflight = (async () => {
    try {
      const [agents, domains, artifacts] = await Promise.all([api.listAgents(), api.listDomains(), api.listArtifacts()]);
      const [serverAgent, more] = await Promise.all([loadServerAgents(agents), extras(agents)]);
      publish({ agents, domains, artifacts, serverAgent, ...more, loaded: true, lastOk: new Date().toISOString(), failing: false, error: null });
    } catch (error) {
      // Keep the last data but mark it: consumers show "status unknown", never stale green.
      publish({ loaded: true, failing: true, error });
    } finally {
      inflight = null;
      schedule();
    }
  })();
  return inflight;
}

function schedule() {
  if (timer) clearTimeout(timer);
  timer = null;
  if (listeners.size === 0) return;
  timer = setTimeout(poll, document.visibilityState === 'visible' ? VISIBLE_MS : HIDDEN_MS);
}

function onVisibility() {
  if (document.visibilityState === 'visible') void poll();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  if (listeners.size === 1) {
    document.addEventListener('visibilitychange', onVisibility);
    void poll();
  }
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      document.removeEventListener('visibilitychange', onVisibility);
      if (timer) clearTimeout(timer);
      timer = null;
    }
  };
}

/** Polls now (e.g. after a change on a page) instead of waiting for the next tick. */
export function refreshAttention(): Promise<void> {
  return poll();
}

/** The shared attention state; mounting the first consumer starts the poll. */
export function useAttention(): AttentionSnapshot {
  return useSyncExternalStore(subscribe, () => snapshot);
}

/** Mirrors the attention count into the browser tab title. */
export function useAttentionTitle() {
  const { attention, loaded } = useAttention();
  const { total, unknown } = attention;
  useEffect(() => {
    if (!loaded) return;
    const previous = document.title;
    document.title = attentionTitle({ total, unknown });
    return () => { document.title = previous; };
  }, [total, unknown, loaded]);
}
