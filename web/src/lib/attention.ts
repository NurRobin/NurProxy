import { useEffect, useSyncExternalStore } from 'react';
// Explicit .ts extensions keep this module loadable by the node test runner (test/attention.test.ts).
import { api, ApiError, type HealthResponse } from './api.ts';
import { agentHealth, backendApplies, cannotApply, domainBackend, domainServing, proxyDown, tunnelDown } from './status.ts';
import { matchesCertFilter, type CertificateView } from './certificates.ts';
import type { TFunction } from 'i18next';
import { sourceProblem } from './discovery.ts';
import { anchorIPv6Only } from './anchorFamilies.ts';
import { dashboardEvents } from './events.ts';
import { STREAM_DOWN_GRACE_MS } from './usePolling.ts';
import type { Agent, CertificateInfo, ConfigArtifact, DiscoverySource, Domain, Server } from './types';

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
  /** Connected tunnel edges whose tunnel is down: no visitor reaches their domains. */
  agentsTunnelDown: number;
  tunnelDownAgentId?: string;
  /** Domains on those agents (not part of `total`, like affectedDomains). */
  tunnelDownDomains: number;
  agentErrors: number;
  /** Connected agents with an operational error or a failed permission self-test (except can't-apply, counted below). */
  agentsDegraded: number;
  /** Agents whose heartbeats arrive while their stream has been down for STREAM_GRACE_MS: no change reaches them. */
  agentsStreamDown: number;
  streamDownAgentId?: string;
  /** Agents whose anchor has only AAAA: visitors without IPv6 cannot reach their domains. */
  agentsIPv6Only: number;
  ipv6OnlyAgentId?: string;
  /** Domains on those agents (not part of `total`, it explains agentsIPv6Only). */
  ipv6OnlyDomains: number;
  /** Existing-mode agents that may not reload their host proxy: they serve, but no change arrives. */
  agentsCantApply: number;
  cantApplyAgentId?: string;
  /** Active domains on those agents (not part of `total`, it explains agentsCantApply). */
  notAppliedDomains: number;
  /** Backend ports (server:port) the serving agent cannot reach right now. */
  backendsDown: number;
  /** The single unreachable backend's server, so a chip can open it. */
  backendDownServerId?: string;
  /** Domains whose upstream is one of those ports (not part of `total`, it explains backendsDown). */
  backendDownDomains: number;
  /** Agents with open error/critical recovery diagnostics, and how many diagnostics. */
  agentsWithIssues: number;
  issues: number;
  issueAgentId?: string;
  drifted: number;
  applyFailed: number;
  /** The single apply_failed artifact, so a chip can deep-link to it. */
  applyFailedId?: string;
  /**
   * Certificates the Certificates page lists under "Problems" (failed, backoff,
   * expired, missing, untrusted): the same rule, so both say the same number.
   */
  certProblems: number;
  /** Of certProblems, the ones that break HTTPS now (failed, backoff, expired): these make it red. */
  certsBroken: number;
  /** Certificates valid for less than 14 days. */
  certsExpiring: number;
  /** The orchestrator cannot reach the ACME CA: no issuance or renewal works. */
  caUnreachable: boolean;
  /** No ACME email while domains need certificates from NurProxy: none are issued. */
  noAcmeEmail: boolean;
  /**
   * Old DNS records the orchestrator keeps failing to delete (agent anchors and
   * released domain records). The chip names the records; they count as one problem.
   */
  dnsCleanupFailing: number;
  /** Discovery sources whose last run failed or whose periodic run is overdue. */
  discoveryFailing: number;
  /** The webhook receiver refuses what is sent: alerts do not arrive. */
  notifyFailing: boolean;
  /** Agents waiting for approval: an action, not a fault, so not part of `total`. */
  pendingAgents: number;
  /** The single pending agent, so the overview can offer "Approve edge9". */
  pendingAgentId?: string;
  /** No approved agent yet (none at all, or only pending ones): nothing is served, so nothing is "normal". */
  notSetUp: boolean;
  /** Number of problems (everything above except the domain counts that explain an agent, pending and notSetUp). */
  total: number;
  /** Problems the viewer acknowledged for now: listed, but not in `total`. */
  acknowledged: number;
  /** The problem kinds (attentionParts keys) that are acknowledged right now. */
  ackedKeys: string[];
  /**
   * Per problem kind, the objects it is about (agents, domains, hosts, ...).
   * An acknowledgement is bound to these, not to how many there are.
   */
  refs: Record<string, string[]>;
  /** At least one problem means something is down or failing (red), not only limited (amber). */
  severe: boolean;
  /** The last poll failed: the counts are from an older snapshot and may be wrong. */
  unknown: boolean;
  /**
   * Sources whose last fetch failed. Their problems are not counted (or are
   * counted from an older copy), so zero problems is not "all normal".
   */
  missing: AttentionSource[];
}

/** The extra sources behind the counts; each can fail on its own. */
export type AttentionSource = 'health' | 'certificates' | 'servers' | 'diagnostics' | 'settings' | 'discovery';

export const ATTENTION_SOURCES: readonly AttentionSource[] = ['health', 'certificates', 'servers', 'diagnostics', 'settings', 'discovery'];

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
  /** Servers with their latest backend probes (all approved agents). */
  servers?: Server[];
  /** Discovery sources, for failed or overdue runs. */
  discoverySources?: DiscoverySource[];
  /** What the viewer acknowledged (see Acks); those problems leave `total` and `severe`. */
  acked?: Acks;
  /** agent id → number of open error/critical recovery diagnostics. */
  diagnostics?: Record<string, number>;
  failing?: boolean;
  /** Sources whose last fetch failed (see Attention.missing). */
  missing?: readonly AttentionSource[];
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

export type CaCause = 'timeout' | 'dns' | 'refused' | 'tls' | 'network' | 'config' | 'other';

/** The short cause behind a failing CA check ("timeout", "DNS lookup failed", ...). */
export function caCause(raw: string): CaCause {
  if (/invalid acme directory url/i.test(raw)) return 'config';
  if (/timeout|deadline exceeded|timed out/i.test(raw)) return 'timeout';
  if (/no such host|lookup |server misbehaving/i.test(raw)) return 'dns';
  if (/connection refused/i.test(raw)) return 'refused';
  if (/x509|certificate|tls:/i.test(raw)) return 'tls';
  if (/unreachable|no route to host|connection reset/i.test(raw)) return 'network';
  return 'other';
}

// The dashboard language, not the browser's: a German UI says "22:42", never "10:42 PM".
// utils.ts keeps it in step with i18n; tests pass a locale.
let clockLocale: string | undefined;

/** Sets the locale clockTime uses by default (the dashboard language). */
export function setClockLocale(locale: string | undefined) {
  clockLocale = locale;
}

/** "14:20" today, otherwise "28.11., 14:20": a point in time, not "12m ago" that goes stale on screen. */
export function clockTime(iso: string, now = new Date(), locale = clockLocale): string {
  const d = new Date(iso);
  return d.toDateString() === now.toDateString()
    ? d.toLocaleTimeString(locale, { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleString(locale, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
}

/**
 * The CA outage as title + what is known beyond it ("since 21:50 · timeout")
 * + what to check. Every surface uses these parts, so none repeats the title
 * as its own "reason".
 */
export function caProblem(t: TFunction, health?: HealthResponse | null): { title: string; detail: string; hint: string } | undefined {
  const raw = caFailure(health);
  if (!raw) return undefined;
  const cause = caCause(raw);
  const since = health?.since?.acme_ca;
  const detail = [
    since ? t('banner.since', { time: clockTime(since) }) : '',
    cause !== 'other' ? t(`attention.caCause.${cause}`) : '',
  ].filter(Boolean).join(' · ');
  return { title: t('attention.caUnreachable'), detail, hint: t(cause === 'config' ? 'attention.caHintConfig' : 'reasons.caUnreachableHint') };
}

/** Failing old-record DNS cleanups from /health ("3 ... queued for deletion, 2 failing"), summed. */
export function dnsCleanupFailures(health?: HealthResponse | null): number {
  let failing = 0;
  for (const key of ['agent_dns_cleanup', 'domain_dns_cleanup']) {
    const v = health?.checks?.[key];
    if (!v || v.startsWith('ok')) continue;
    const nums = v.match(/\d+/g)?.map(Number) ?? [];
    failing += nums[1] ?? 1;
  }
  return failing;
}

/** /health reports that the last webhook delivery failed. */
export function notifyFailure(health?: HealthResponse | null): boolean {
  const c = health?.checks?.notifications;
  return !!c && c !== 'ok';
}

/** The certificate counts the Certificates page shows under "Problems". */
export function certProblemCounts(certificates: CertificateInfo[]): { problems: number; broken: number } {
  const problems = certificates.filter((c) => matchesCertFilter(c as CertificateView, 'problems'));
  return {
    problems: problems.length,
    broken: problems.filter((c) => c.state === 'failed' || c.state === 'backoff' || c.state === 'expired').length,
  };
}

/** Unreachable backend ports per server, from the agents' probes. */
export function downBackends(servers: Pick<Server, 'id' | 'probes'>[]): { serverId: string; port: number }[] {
  const out: { serverId: string; port: number }[] = [];
  for (const s of servers) for (const p of s.probes ?? []) if (!p.ok) out.push({ serverId: s.id, port: p.port });
  return out;
}

/** How long a stream may be down while heartbeats arrive before it is a problem (a reconnect takes seconds). */
export const STREAM_GRACE_MS = 60_000;

/**
 * The agent's heartbeats arrive, but its stream has been down for at least
 * STREAM_GRACE_MS: it looks online, yet no change is pushed to it. Both times
 * come from the orchestrator's clock (a heartbeat refreshes last_seen, a
 * connected stream does too), so a wrong browser clock cannot raise it.
 */
export function streamMissing(agent: Pick<Agent, 'status' | 'last_seen' | 'connection'>): boolean {
  const c = agent.connection;
  if (!c || c.stream_connected || !agent.last_seen) return false;
  if (agent.status === 'pending' || agent.status === 'offline') return false;
  return Date.parse(agent.last_seen) - Date.parse(c.since) >= STREAM_GRACE_MS;
}

export function computeAttention({
  agents, domains, artifacts, serverAgent = {}, health, acmeEmailSet, certificates = [], servers = [], discoverySources = [], diagnostics = {}, acked, failing = false, missing = [],
}: AttentionInput): Attention {
  const live = domains.filter((d) => d.status !== 'deleting');
  const health_ = agents.map(agentHealth);
  const byId = new Map(agents.map((a) => [a.id, a]));
  const offline = agents.filter((_, i) => health_[i] === 'offline');
  const down = agents.filter(proxyDown);
  const tunnels = agents.filter(tunnelDown);
  const enabled = artifacts.filter((a) => a.enabled);
  const failed = enabled.filter((a) => a.apply_state === 'apply_failed');
  const agentOfServer = (sid: string) => byId.get(serverAgent[sid] ?? '');
  const serving = live.map((d) => domainServing(d, agentOfServer));
  const withIssues = agents.filter((ag) => ag.status !== 'offline' && (diagnostics[ag.id] ?? 0) > 0);
  const cantApply = agents.filter(cannotApply);
  const streamDown = agents.filter(streamMissing);
  const ipv6Only = agents.filter(anchorIPv6Only);
  const ipv6OnlyIds = new Set(ipv6Only.map((ag) => ag.id));
  const ipv6OnlyDomains = live.filter((d) => !d.cert_only && ipv6OnlyIds.has(serverAgent[d.active_server_id || d.server_id] ?? ''));
  const certs = certProblemCounts(certificates);
  const backends = downBackends(servers);
  const serverById = new Map(servers.map((srv) => [srv.id, srv]));
  const backendDomains = live.filter((d, i) => backendApplies(d, serving[i], domainBackend(d, (sid) => serverById.get(sid))));
  const discovery = discoverySources.filter((src) => sourceProblem(src) !== null);
  const domainErrors = live.filter((d) => d.status === 'error');
  const limited = live.filter((d, i) => d.status === 'degraded' && serving[i] === 'served');
  const agentErrors = agents.filter((ag, i) => health_[i] === 'error' && !proxyDown(ag) && !tunnelDown(ag));
  const agentsLimited = agents.filter((ag, i) => health_[i] === 'degraded' && !cannotApply(ag));
  const driftedArts = enabled.filter((x) => x.drifted || x.apply_state === 'drifted');
  const certProblemHosts = certificates.filter((c) => matchesCertFilter(c as CertificateView, 'problems')).map((c) => c.host);
  const expiring = certificates.filter((c) => c.state === 'expiring');
  const cleanup = dnsCleanupFailures(health);
  const notifying = notifyFailure(health);
  // The domains an agent outage takes down belong to that problem: one more
  // domain on a dead agent is news even when the agent was acknowledged.
  const domainsWhere = (state: string) => live.filter((_, i) => serving[i] === state).map((d) => `domain:${d.id}`);

  const a: Attention = {
    domainErrors: domainErrors.length,
    domainDegraded: limited.length,
    agentsOffline: offline.length,
    offlineAgentId: offline.length === 1 ? offline[0].id : undefined,
    affectedDomains: serving.filter((s) => s === 'agent_offline').length,
    agentsProxyDown: down.length,
    proxyDownAgentId: down.length === 1 ? down[0].id : undefined,
    proxyDownDomains: serving.filter((s) => s === 'proxy_down').length,
    agentsTunnelDown: tunnels.length,
    tunnelDownAgentId: tunnels.length === 1 ? tunnels[0].id : undefined,
    tunnelDownDomains: serving.filter((s) => s === 'tunnel_down').length,
    agentErrors: agentErrors.length,
    agentsDegraded: agentsLimited.length,
    agentsStreamDown: streamDown.length,
    streamDownAgentId: streamDown.length === 1 ? streamDown[0].id : undefined,
    agentsIPv6Only: ipv6Only.length,
    ipv6OnlyAgentId: ipv6Only.length === 1 ? ipv6Only[0].id : undefined,
    ipv6OnlyDomains: ipv6OnlyDomains.length,
    agentsCantApply: cantApply.length,
    cantApplyAgentId: cantApply.length === 1 ? cantApply[0].id : undefined,
    notAppliedDomains: live.filter((d, i) => serving[i] === 'not_applied' && d.status === 'active').length,
    backendsDown: backends.length,
    backendDownServerId: backends.length === 1 ? backends[0].serverId : undefined,
    backendDownDomains: backendDomains.length,
    agentsWithIssues: withIssues.length,
    issues: withIssues.reduce((n, ag) => n + (diagnostics[ag.id] ?? 0), 0),
    issueAgentId: withIssues.length === 1 ? withIssues[0].id : undefined,
    drifted: driftedArts.length,
    applyFailed: failed.length,
    applyFailedId: failed.length === 1 ? failed[0].id : undefined,
    certProblems: certs.problems,
    certsBroken: certs.broken,
    certsExpiring: expiring.length,
    caUnreachable: !!caFailure(health),
    // Simulated ACME issues without an email, so only a real CA makes this a problem.
    noAcmeEmail: acmeEmailSet === false && !!health && !health.acme_dry_run && live.some(usesCentralTLS),
    dnsCleanupFailing: cleanup,
    discoveryFailing: discovery.length,
    notifyFailing: notifying,
    pendingAgents: health_.filter((h) => h === 'pending').length,
    pendingAgentId: undefined,
    notSetUp: !agents.some((ag) => ag.status !== 'pending'),
    total: 0,
    acknowledged: 0,
    ackedKeys: [],
    refs: {
      ca: ['ca'],
      'agents-offline': [...offline.map((ag) => ag.id), ...domainsWhere('agent_offline')],
      'proxy-down': [...down.map((ag) => ag.id), ...domainsWhere('proxy_down')],
      'tunnel-down': [...tunnels.map((ag) => ag.id), ...domainsWhere('tunnel_down')],
      'domain-errors': domainErrors.map((d) => String(d.id)),
      'agent-errors': agentErrors.map((ag) => ag.id),
      // With the count: a further diagnostic on the same agent is a new problem.
      'agent-problems': withIssues.map((ag) => `${ag.id}#${diagnostics[ag.id] ?? 0}`),
      certs: certProblemHosts,
      'apply-failed': failed.map((x) => x.id),
      'backends-down': [...backends.map((b) => `${b.serverId}:${b.port}`), ...backendDomains.map((d) => `domain:${d.id}`)],
      'cant-apply': cantApply.map((ag) => ag.id),
      'stream-down': streamDown.map((ag) => ag.id),
      // A further domain on the agent is news even when the agent was acknowledged.
      'ipv6-only': [...ipv6Only.map((ag) => ag.id), ...ipv6OnlyDomains.map((d) => `domain:${d.id}`)],
      'acme-email': ['acme-email'],
      'certs-expiring': expiring.map((c) => c.host),
      'domains-limited': limited.map((d) => String(d.id)),
      'agents-limited': agentsLimited.map((ag) => ag.id),
      drifted: driftedArts.map((x) => x.id),
      // /health names no records, only how many fail.
      'dns-cleanup': [`failing#${cleanup}`],
      discovery: discovery.map((src) => src.id),
      // Per outage: a delivery that fails again later is a new problem.
      notifications: [`since#${health?.since?.notifications ?? ''}`],
    },
    severe: false,
    unknown: failing,
    missing: ATTENTION_SOURCES.filter((src) => missing.includes(src)),
  };
  const pending = agents.filter((ag) => ag.status === 'pending');
  if (pending.length === 1) a.pendingAgentId = pending[0].id;
  // Each kind of problem with how many it counts and whether it is severe; an
  // acknowledged kind drops out of the headline, the badges and the title.
  for (const p of attentionParts(a)) {
    if (isAcked(p, acked)) {
      a.acknowledged += p.count;
      a.ackedKeys.push(p.key);
      continue;
    }
    a.total += p.count;
    if (p.severe) a.severe = true;
  }
  return a;
}

/**
 * What the viewer acknowledged: per problem kind, the objects that were
 * affected at that moment.
 */
export type Acks = Readonly<Record<string, readonly string[]>>;

/**
 * An acknowledgement holds while every object the problem is about now was
 * already part of it when it was acknowledged. Acknowledging "edge3 offline"
 * therefore never covers edge1 going offline later, nor a further domain on
 * edge3; a problem that shrinks stays acknowledged.
 */
export function isAcked(p: Pick<AttentionPart, 'key' | 'ids'>, acked?: Acks): boolean {
  const known = acked?.[p.key];
  if (!known) return false;
  const set = new Set(known);
  return p.ids.every((id) => set.has(id));
}

export interface AttentionPart {
  /** Stable key per kind of problem, also the acknowledge key. */
  key: string;
  count: number;
  severe: boolean;
  /** The objects the problem is about; see isAcked. */
  ids: string[];
}

/**
 * The problems behind `total`, one entry per kind, worst first. Certificates
 * are red once one is failed, in backoff or expired; untrusted or missing
 * alone is amber. Failing DNS cleanups are one problem, whatever the record count.
 */
export function attentionParts(a: Attention): AttentionPart[] {
  const parts: Omit<AttentionPart, 'ids'>[] = [
    { key: 'ca', count: a.caUnreachable ? 1 : 0, severe: true },
    { key: 'agents-offline', count: a.agentsOffline, severe: true },
    { key: 'proxy-down', count: a.agentsProxyDown, severe: true },
    { key: 'tunnel-down', count: a.agentsTunnelDown, severe: true },
    { key: 'domain-errors', count: a.domainErrors, severe: true },
    { key: 'agent-errors', count: a.agentErrors, severe: true },
    { key: 'agent-problems', count: a.agentsWithIssues, severe: true },
    { key: 'certs', count: a.certProblems, severe: a.certsBroken > 0 },
    { key: 'apply-failed', count: a.applyFailed, severe: true },
    // A backend the proxy cannot connect to answers visitors with 502: down, not limited.
    { key: 'backends-down', count: a.backendsDown, severe: true },
    { key: 'cant-apply', count: a.agentsCantApply, severe: false },
    // Served as before, but changes wait until the stream is back.
    { key: 'stream-down', count: a.agentsStreamDown, severe: false },
    // Served, but only to visitors with IPv6.
    { key: 'ipv6-only', count: a.agentsIPv6Only, severe: false },
    { key: 'acme-email', count: a.noAcmeEmail ? 1 : 0, severe: false },
    { key: 'certs-expiring', count: a.certsExpiring, severe: false },
    { key: 'domains-limited', count: a.domainDegraded, severe: false },
    { key: 'agents-limited', count: a.agentsDegraded, severe: false },
    { key: 'drifted', count: a.drifted, severe: false },
    { key: 'dns-cleanup', count: a.dnsCleanupFailing > 0 ? 1 : 0, severe: false },
    { key: 'discovery', count: a.discoveryFailing, severe: false },
    { key: 'notifications', count: a.notifyFailing ? 1 : 0, severe: false },
  ];
  return parts.filter((p) => p.count > 0).map((p) => ({ ...p, ids: a.refs[p.key] ?? [] }));
}

/**
 * The objects with an open problem right now, as "entity_type:entity_id" the
 * way the audit log names them. The overview's activity preview keeps the
 * events about these on top, whatever unrelated event came later.
 */
export function openProblemRefs({
  agents, domains, artifacts, serverAgent = {}, certificates = [], diagnostics = {}, servers = [],
}: Pick<AttentionInput, 'agents' | 'domains' | 'artifacts' | 'serverAgent' | 'certificates' | 'diagnostics' | 'servers'>): Set<string> {
  const refs = new Set<string>();
  const byId = new Map(agents.map((a) => [a.id, a]));
  const serverById = new Map(servers.map((srv) => [srv.id, srv]));
  for (const b of downBackends(servers)) refs.add(`server:${b.serverId}`);
  for (const ag of agents) {
    const h = agentHealth(ag);
    if (h === 'offline' || h === 'error' || h === 'degraded' || (diagnostics[ag.id] ?? 0) > 0) refs.add(`agent:${ag.id}`);
  }
  for (const d of domains) {
    if (d.status === 'deleting') continue;
    const serving = domainServing(d, (sid) => byId.get(serverAgent[sid] ?? ''));
    const backend = backendApplies(d, serving, domainBackend(d, (sid) => serverById.get(sid)));
    if (d.status === 'error' || d.status === 'degraded' || serving !== 'served' || backend) refs.add(`domain:${d.id}`);
  }
  for (const x of artifacts) {
    if (x.enabled && (x.apply_state === 'apply_failed' || x.apply_state === 'drifted' || x.drifted)) refs.add(`config_artifact:${x.id}`);
  }
  for (const c of certificates) {
    if (matchesCertFilter(c as CertificateView, 'problems') || c.state === 'expiring') refs.add(`certificate:${c.host}`);
  }
  return refs;
}

/** "certificates, servers": the sources whose last fetch failed, in words. */
export function missingSources(a: Pick<Attention, 'missing'>, t: TFunction): string {
  return a.missing.map((src) => t(`attention.source.${src}`)).join(', ');
}

/** "(3) NurProxy" while something needs a look, "(?) NurProxy" while the status is unknown or incomplete. */
export function attentionTitle(a: { total: number; unknown: boolean; incomplete?: boolean }, base = 'NurProxy'): string {
  if (a.unknown) return `(?) ${base}`;
  if (a.total > 0) return `(${a.total}) ${base}`;
  // No known problem, but a source did not load: not "all normal" either.
  return a.incomplete ? `(?) ${base}` : base;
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
  /** Servers of every approved agent, with their backend probes. */
  servers: Server[];
  discoverySources: DiscoverySource[];
  diagnostics: Record<string, number>;
  /** What this viewer acknowledged (see acknowledge()). */
  acked: Acks;
  /** Sources whose last fetch failed; what they held before is kept but may be stale. */
  missing: AttentionSource[];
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
// While the change stream is up, events trigger the refresh; the poll is a safety net.
const STREAM_UP_MS = 60_000;
// Attention reads many endpoints: a burst of events becomes one refresh.
const EVENT_DEBOUNCE_MS = 1000;
const ATTENTION_TOPICS = new Set<string>(['domain', 'agent', 'server', 'artifact', 'cert', 'recovery', 'attention']);
// A background tab keeps polling (slower) so its title can still say "(2) NurProxy".
const HIDDEN_MS = 60_000;

let snapshot: AttentionSnapshot = {
  agents: [], domains: [], artifacts: [], serverAgent: {}, servers: [], discoverySources: [], health: null, diagnostics: {}, acked: {}, missing: [],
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

/**
 * Servers of every approved agent: which agent serves a domain (down, can't
 * apply) and the backend probes. A list that fails keeps its last copy.
 */
async function loadServers(agents: Agent[]): Promise<{ serverAgent: Record<string, string>; servers: Server[]; failed: boolean }> {
  const approved = agents.filter((a) => a.status !== 'pending');
  let failed = false;
  const lists = await Promise.all(approved.map(async (a) => {
    try { return await api.listServers(a.id); }
    catch { failed = true; return snapshot.servers.filter((s) => s.agent_id === a.id); }
  }));
  const servers = lists.flat();
  const serverAgent: Record<string, string> = {};
  for (const s of servers) serverAgent[s.id] = s.agent_id;
  return { serverAgent, servers, failed };
}

async function loadDiagnostics(agents: Agent[]): Promise<{ counts: Record<string, number>; failed: boolean }> {
  const reachable = agents.filter((a) => a.status === 'adopted');
  let failed = false;
  const counts = await Promise.all(reachable.map(async (a) => {
    try {
      const open = await api.listRecoveryDiagnostics(a.id, false);
      return [a.id, open.filter((d) => !d.resolved_at && (d.severity === 'error' || d.severity === 'critical')).length] as const;
    } catch { failed = true; return [a.id, snapshot.diagnostics[a.id] ?? 0] as const; }
  }));
  return { counts: Object.fromEntries(counts), failed };
}

/** An endpoint this orchestrator does not have: nothing to report, and nothing missing. */
const absent = (reason: unknown) => reason instanceof ApiError && reason.status === 404;

/**
 * Best effort: an extra source that fails keeps its last value instead of
 * failing the whole status, and is named in `missing` so nobody reads the
 * result as complete.
 */
async function extras(agents: Agent[]): Promise<Partial<AttentionSnapshot>> {
  const [health, settings, certs, diagnostics, sources] = await Promise.allSettled([
    api.health(),
    api.getSettings(),
    api.listCertificates(),
    loadDiagnostics(agents),
    api.listDiscoverySources(),
  ]);
  const out: Partial<AttentionSnapshot> = {};
  const missing: AttentionSource[] = [];
  if (health.status === 'fulfilled') out.health = health.value;
  else missing.push('health');
  if (settings.status === 'fulfilled') out.acmeEmailSet = !!settings.value.find((s) => s.key === 'acme_email')?.value?.trim();
  else missing.push('settings');
  if (certs.status === 'fulfilled') out.certificates = Array.isArray(certs.value) ? certs.value : [];
  else if (absent(certs.reason)) out.certificates = undefined;
  else missing.push('certificates');
  if (diagnostics.status === 'fulfilled') {
    out.diagnostics = diagnostics.value.counts;
    if (diagnostics.value.failed) missing.push('diagnostics');
  } else missing.push('diagnostics');
  if (sources.status === 'fulfilled') { if (Array.isArray(sources.value)) out.discoverySources = sources.value; }
  else if (!absent(sources.reason)) missing.push('discovery');
  out.missing = missing;
  return out;
}

// A refresh asked for while a poll is running: that poll may have read the old state.
let again = false;

function poll(): Promise<void> {
  if (inflight) return inflight;
  inflight = (async () => {
    try {
      const [agents, domains, artifacts] = await Promise.all([api.listAgents(), api.listDomains(), api.listArtifacts()]);
      const [{ failed: serversFailed, ...srv }, more] = await Promise.all([loadServers(agents), extras(agents)]);
      const missing = [...(more.missing ?? []), ...(serversFailed ? ['servers' as const] : [])];
      publish({ agents, domains, artifacts, ...srv, ...more, missing, acked: currentAcks(), loaded: true, lastOk: new Date().toISOString(), failing: false, error: null });
    } catch (error) {
      // Keep the last data but mark it: consumers show "status unknown", never stale green.
      publish({ loaded: true, failing: true, error });
    } finally {
      inflight = null;
      if (again) { again = false; void poll(); }
      else schedule();
    }
  })();
  return inflight;
}

function schedule() {
  if (timer) clearTimeout(timer);
  timer = null;
  if (listeners.size === 0) return;
  const visibleMs = streamUp ? STREAM_UP_MS : VISIBLE_MS;
  timer = setTimeout(poll, document.visibilityState === 'visible' ? visibleMs : HIDDEN_MS);
}

// ---- change stream: refresh on events, poll slower while it is up ----

let streamUp = false;
let streamDownTimer: ReturnType<typeof setTimeout> | null = null;
let eventTimer: ReturnType<typeof setTimeout> | null = null;
let unsubscribeStream: (() => void) | null = null;

function onStreamEvent() {
  if (eventTimer) return;
  eventTimer = setTimeout(() => { eventTimer = null; void refreshAttention(); }, EVENT_DEBOUNCE_MS);
}

function onStreamState(connected: boolean) {
  if (connected) {
    if (streamDownTimer) { clearTimeout(streamDownTimer); streamDownTimer = null; }
    if (!streamUp) { streamUp = true; if (!inflight) schedule(); }
    return;
  }
  if (!streamUp || streamDownTimer) return;
  // Down for longer than a blip: back to the normal pace, and catch up.
  streamDownTimer = setTimeout(() => { streamDownTimer = null; streamUp = false; void refreshAttention(); }, STREAM_DOWN_GRACE_MS);
}

function startStream() {
  unsubscribeStream = dashboardEvents()?.subscribe({
    topics: ATTENTION_TOPICS, onChange: onStreamEvent, onResync: onStreamEvent, onState: onStreamState,
  }) ?? null;
}

function stopStream() {
  unsubscribeStream?.();
  unsubscribeStream = null;
  if (eventTimer) clearTimeout(eventTimer);
  if (streamDownTimer) clearTimeout(streamDownTimer);
  eventTimer = streamDownTimer = null;
  streamUp = false;
}

function onVisibility() {
  if (document.visibilityState === 'visible') void poll();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  if (listeners.size === 1) {
    document.addEventListener('visibilitychange', onVisibility);
    startStream();
    void poll();
  }
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      document.removeEventListener('visibilitychange', onVisibility);
      stopStream();
      if (timer) clearTimeout(timer);
      timer = null;
    }
  };
}

// ---- per-viewer acknowledgements ----

const ACK_STORAGE = 'nurproxy-acked';
/** How long an acknowledgement holds. */
export const ACK_MS = 24 * 60 * 60 * 1000;

interface StoredAck { ids: string[]; until: number }

function liveAcks(acks: Record<string, StoredAck>): Record<string, StoredAck> {
  const now = Date.now();
  return Object.fromEntries(Object.entries(acks).filter(([, v]) =>
    !!v && typeof v === 'object' && Array.isArray(v.ids) && typeof v.until === 'number' && v.until > now));
}

function readAcks(): Record<string, StoredAck> {
  try {
    // Entries of the earlier format (a bare expiry per "kind:count") are dropped by liveAcks().
    return liveAcks(JSON.parse(localStorage.getItem(ACK_STORAGE) || '{}') as Record<string, StoredAck>);
  } catch { return {}; }
}

function writeAcks(acks: Record<string, StoredAck>) {
  try { localStorage.setItem(ACK_STORAGE, JSON.stringify(acks)); } catch { /* storage blocked: the ack lasts until reload */ }
}

let memoryAcks: Record<string, StoredAck> = {};

function currentAcks(): Acks {
  const all = { ...liveAcks(memoryAcks), ...readAcks() };
  return Object.fromEntries(Object.entries(all).map(([key, v]) => [key, v.ids]));
}

/**
 * Acknowledges a problem kind for this viewer for 24 h: exactly the objects
 * it is about right now. Anything that joins later shows the problem again.
 */
export function acknowledge(key: string) {
  const ack: StoredAck = { ids: snapshot.attention.refs[key] ?? [], until: Date.now() + ACK_MS };
  memoryAcks = { ...memoryAcks, [key]: ack };
  writeAcks({ ...readAcks(), [key]: ack });
  publish({ acked: currentAcks() });
}

/** Takes an acknowledgement back. */
export function unacknowledge(key: string) {
  memoryAcks = Object.fromEntries(Object.entries(memoryAcks).filter(([k]) => k !== key));
  writeAcks(Object.fromEntries(Object.entries(readAcks()).filter(([k]) => k !== key)));
  publish({ acked: currentAcks() });
}

/** Polls now (e.g. after a change on a page) instead of waiting for the next tick. */
export function refreshAttention(): Promise<void> {
  if (inflight) again = true;
  return poll();
}

/** The shared attention state; mounting the first consumer starts the poll. */
export function useAttention(): AttentionSnapshot {
  return useSyncExternalStore(subscribe, () => snapshot);
}

/** The normal icon with a red dot in the corner, for a tab that needs a look. */
function alertFavicon(base: string): string {
  return base.replace(/<\/svg>\s*$/, '<circle cx="25" cy="7" r="6.5" fill="#e5484d" stroke="#fff" stroke-width="1.5"/></svg>');
}

/** Mirrors the attention count into the browser tab title, and turns the icon red while something severe is open. */
export function useAttentionTitle() {
  const { attention, loaded } = useAttention();
  const { total, unknown, severe } = attention;
  const incomplete = attention.missing.length > 0;
  useEffect(() => {
    if (!loaded) return;
    const previous = document.title;
    document.title = attentionTitle({ total, unknown, incomplete });
    return () => { document.title = previous; };
  }, [total, unknown, incomplete, loaded]);
  useEffect(() => {
    if (!loaded || !severe || unknown) return;
    const link = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
    if (!link) return;
    const previous = link.href;
    let cancelled = false;
    fetch(previous).then((r) => r.text()).then((svg) => {
      if (!cancelled && svg.includes('</svg>')) link.href = `data:image/svg+xml,${encodeURIComponent(alertFavicon(svg))}`;
    }).catch(() => { /* keep the normal icon */ });
    return () => { cancelled = true; link.href = previous; };
  }, [severe, unknown, loaded]);
}
