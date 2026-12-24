/**
 * Single source of truth for entity status presentation (badge + topology dot).
 * Keeps StatusBadge and the topology node dots from drifting apart.
 */
export type Status = 'active' | 'adopted' | 'pending' | 'error' | 'offline' | 'deleting' | 'degraded' | 'not_served' | 'not_applied';

export interface StatusMeta {
  label: string;
  /** badge background + foreground classes */
  badge: string;
  /** solid dot background class */
  dot: string;
  /** whether the dot should pulse (transient states) */
  pulse: boolean;
}

const META: Record<Status, StatusMeta> = {
  active:   { label: 'Active',   badge: 'bg-success-soft text-success-fg', dot: 'bg-success',  pulse: false },
  adopted:  { label: 'Adopted',  badge: 'bg-success-soft text-success-fg', dot: 'bg-success',  pulse: false },
  pending:  { label: 'Pending',  badge: 'bg-warning-soft text-warning-fg', dot: 'bg-warning',  pulse: true },
  error:    { label: 'Error',    badge: 'bg-danger-soft text-danger-fg',   dot: 'bg-danger',   pulse: false },
  // Offline means "not serving": it reads as a fault, not as a quiet grey.
  offline:  { label: 'Offline',  badge: 'bg-danger-soft text-danger-fg',   dot: 'bg-danger',   pulse: false },
  deleting: { label: 'Deleting', badge: 'bg-info-soft text-info-fg',       dot: 'bg-info',     pulse: true },
  // Domain serves, but with options dropped (e.g. plain HTTP until a cert exists).
  degraded: { label: 'Limited',  badge: 'bg-warning-soft text-warning-fg', dot: 'bg-warning',  pulse: false },
  // Derived, never stored: the domain is fine, but its agent or that agent's proxy is down.
  not_served: { label: 'Not served', badge: 'bg-danger-soft text-danger-fg', dot: 'bg-danger', pulse: false },
  // Derived, never stored: served as before, but its agent cannot reload the host proxy, so edits do not arrive.
  not_applied: { label: 'Active · changes not applied', badge: 'bg-warning-soft text-warning-fg', dot: 'bg-warning', pulse: false },
};

// A status this build does not know yet: neutral, never "Offline" or green.
const UNKNOWN: StatusMeta = { label: 'Unknown', badge: 'bg-surface-2 text-fg-muted', dot: 'bg-fg-faint', pulse: false };

export function isKnownStatus(status: string): status is Status {
  return Object.prototype.hasOwnProperty.call(META, status);
}

export function statusMeta(status: string): StatusMeta {
  return isKnownStatus(status) ? META[status] : UNKNOWN;
}

/**
 * isDegraded reports whether an agent is connected but not fully healthy: it has
 * an operational error, or its §12 permission self-test failed (e.g. existing-mode
 * nginx it can read+write but cannot reload). This is orthogonal to status —
 * a degraded agent is still 'adopted' — so the UI shows it alongside the status
 * badge rather than overriding it. Reading/serving keeps working; only pushing
 * changes live is constrained.
 */
export function isDegraded(agent: {
  status?: string;
  last_error?: string;
  proxy_permissions?: { checked?: boolean; ok?: boolean };
  tunnel?: { status: string };
  config_too_large?: unknown;
}): boolean {
  if (agent.status === 'offline' || agent.status === 'error') return false; // own state
  if (agent.last_error) return true;
  if (agent.status === 'adopted' && agent.config_too_large) return true;
  // Its provider refuses changes; one that carries no traffic is tunnelDown.
  if (agent.status === 'adopted' && agent.tunnel?.status === 'error') return true;
  const p = agent.proxy_permissions;
  return !!(p?.checked && !p.ok);
}

/**
 * Operational health of an agent, as an operator reads it: is it serving right
 * now? Lifecycle states like "adopted" say nothing about that, so boards and
 * graph dots show this instead of the raw status.
 */
export type AgentHealth = 'online' | 'degraded' | 'offline' | 'error' | 'pending';

type AgentLike = Parameters<typeof isDegraded>[0] & {
  caddy_running?: boolean;
  proxy_mode?: string;
  proxy_permissions?: { checked?: boolean; ok?: boolean; can_reload?: boolean };
  tunnel?: { status: string; down?: boolean };
};

/**
 * The agent is connected but its built-in Caddy is not running, so nothing it
 * should serve is served. Existing-mode agents run a host proxy that Caddy's
 * flag says nothing about.
 */
export function proxyDown(agent: AgentLike): boolean {
  return agent.status === 'adopted' && agent.proxy_mode !== 'existing' && agent.caddy_running === false;
}

/**
 * A connected tunnel edge whose tunnel carries no traffic: visitors reach none
 * of its domains, although the agent and its proxy run.
 */
export function tunnelDown(agent: Pick<AgentLike, 'status' | 'tunnel'>): boolean {
  return agent.status === 'adopted' && !!agent.tunnel?.down;
}

/**
 * What the agent runs keeps running, but no change reaches it: its
 * configuration is too large to send, or it is in existing mode and its
 * permission self-test says it may not reload the host proxy.
 */
export function cannotApply(agent: AgentLike): boolean {
  if (agent.status === 'adopted' && agent.config_too_large) return true;
  const p = agent.proxy_permissions;
  return agent.status === 'adopted' && agent.proxy_mode === 'existing' && !!p?.checked && p.can_reload === false;
}

export function agentHealth(agent: AgentLike): AgentHealth {
  switch (agent.status) {
    case 'error': return 'error';
    case 'offline': return 'offline';
    case 'pending': return 'pending';
  }
  if (proxyDown(agent) || tunnelDown(agent)) return 'error';
  return isDegraded(agent) ? 'degraded' : 'online';
}

export type DomainServing = 'served' | 'agent_offline' | 'proxy_down' | 'tunnel_down' | 'not_applied';

/**
 * Whether the agent behind a domain can serve it right now. Follows a
 * failover (active_server_id). An unknown server or agent counts as served:
 * this only reports what is known to be down.
 */
export function domainServing(
  d: { server_id: string; active_server_id?: string; cert_only?: boolean },
  agentOfServer: (serverId: string) => AgentLike | undefined,
): DomainServing {
  const agent = agentOfServer(d.active_server_id || d.server_id);
  if (!agent) return 'served';
  if (agent.status === 'offline') return 'agent_offline';
  if (proxyDown(agent)) return 'proxy_down';
  // A cert-only domain has no visitors to lose.
  if (tunnelDown(agent) && !d.cert_only) return 'tunnel_down';
  if (cannotApply(agent)) return 'not_applied';
  return 'served';
}

/** An upstream of a domain that its agent cannot reach right now. */
export interface BackendProblem {
  serverId: string;
  port: number;
  /** Since when the port is unreachable, when the agent says. */
  since?: string;
  /** Set when it is the upstream of a path route, not the domain's own. */
  path?: string;
}

type ProbedServer = { probes?: { port: number; ok: boolean; since?: string }[] };

/**
 * The unreachable upstream of a domain, from its servers' probes: the domain's
 * own (active server and port) first, else the first path route's. Only what is
 * known to be down; no probe says nothing. A cert-only domain has no upstream,
 * and a pinned config sends traffic where its text says, not where the model does.
 */
export function domainBackend(
  d: {
    server_id: string; active_server_id?: string; port: number; cert_only?: boolean;
    manual_config?: boolean; manual_artifact?: boolean;
    proxy_config?: { routes?: { path: string; server_id: string; port: number }[] };
  },
  serverById: (serverId: string) => ProbedServer | undefined,
): BackendProblem | undefined {
  if (d.cert_only || d.manual_config || d.manual_artifact) return undefined;
  const down = (serverId: string, port: number) => serverById(serverId)?.probes?.find((p) => p.port === port && !p.ok);
  const main = d.active_server_id || d.server_id;
  const own = down(main, d.port);
  if (own) return { serverId: main, port: d.port, since: own.since };
  for (const r of d.proxy_config?.routes ?? []) {
    const probe = down(r.server_id, r.port);
    if (probe) return { serverId: r.server_id, port: r.port, since: probe.since, path: r.path };
  }
  return undefined;
}

/**
 * The status to show for a domain: its stored status, unless its agent cannot
 * serve it, then 'not_served'. Error and deleting stay as they are (they say
 * more than "not served"). An active domain whose agent cannot apply changes
 * is 'not_applied': still served, but edits do not reach it.
 *
 * With `backend` (see domainBackend) an unreachable upstream shows as well:
 * the domain's own makes it 'not_served' (visitors get 502), a path route's
 * 'degraded'. An offline agent, a stopped proxy or a dead tunnel stays the reason,
 * and so do error, pending and deleting.
 */
export function effectiveDomainStatus(d: { status: string }, serving: DomainServing, backend?: BackendProblem): string {
  if (backendApplies(d, serving, backend)) return backend!.path === undefined ? 'not_served' : 'degraded';
  if (serving === 'served') return d.status;
  if (serving === 'not_applied') return d.status === 'active' ? 'not_applied' : d.status;
  return d.status === 'error' || d.status === 'deleting' ? d.status : 'not_served';
}

/** Whether an unreachable upstream is what the domain's status shows (see effectiveDomainStatus). */
export function backendApplies(d: { status: string }, serving: DomainServing, backend?: BackendProblem): boolean {
  if (!backend || serving === 'agent_offline' || serving === 'proxy_down' || serving === 'tunnel_down') return false;
  return d.status === 'active' || d.status === 'degraded';
}

/** Sort rank for a domain status: most urgent first. */
export function domainUrgency(status: string): number {
  return ({ not_served: 0, error: 0, degraded: 1, not_applied: 1, pending: 2, deleting: 3, active: 4 } as Record<string, number>)[status] ?? 5;
}

export interface HealthMeta {
  /** solid dot background class */
  dot: string;
  pulse: boolean;
  /** text color class for a headline showing this state */
  text: string;
}

const HEALTH_META: Record<AgentHealth, HealthMeta> = {
  online:   { dot: 'bg-success',  pulse: false, text: 'text-success-fg' },
  degraded: { dot: 'bg-warning',  pulse: false, text: 'text-warning-fg' },
  pending:  { dot: 'bg-warning',  pulse: true,  text: 'text-warning-fg' },
  error:    { dot: 'bg-danger',   pulse: false, text: 'text-danger-fg' },
  offline:  { dot: 'bg-danger',   pulse: false, text: 'text-danger-fg' },
};

export function healthMeta(health: AgentHealth): HealthMeta {
  return HEALTH_META[health];
}

/** Whether an agent can reach a server's ports: down, ok, not known, or nothing uses the server. */
export type BackendState = 'down' | 'ok' | 'unknown' | 'unused';

/**
 * The reachability of a server from its agent's probes. One unreachable port
 * makes it down. Without probes a server that carries traffic is unknown,
 * never ok: an older agent or one that stopped reporting says nothing.
 */
export function backendState(server: { probes?: { ok: boolean }[] }, inUse: boolean): BackendState {
  if (server.probes?.some((p) => !p.ok)) return 'down';
  if (!inUse) return 'unused';
  return server.probes && server.probes.length > 0 ? 'ok' : 'unknown';
}

/** A domain's public DNS record as the dashboard shows it. */
export type DomainDnsRecord = 'none' | 'managed' | 'adopted';

/**
 * domainDnsRecord says whether the domain has its public record and who owns
 * it: the CNAME (dns_record_id), or for an apex domain on a DNS provider
 * without CNAME flattening its A/AAAA records (apex_records). It is managed
 * only when NurProxy created every record, since deleting the domain then
 * deletes them all; one adopted record makes it adopted.
 */
export function domainDnsRecord(d: {
  dns_record_id?: string;
  dns_managed?: boolean;
  apex_records?: { managed: boolean }[];
}): DomainDnsRecord {
  if (d.dns_record_id) return d.dns_managed ? 'managed' : 'adopted';
  const recs = d.apex_records ?? [];
  if (recs.length === 0) return 'none';
  return recs.every((r) => r.managed) ? 'managed' : 'adopted';
}
