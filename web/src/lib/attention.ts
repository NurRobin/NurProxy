import { useEffect, useSyncExternalStore } from 'react';
// Explicit .ts extensions keep this module loadable by the node test runner (test/attention.test.ts).
import { api } from './api.ts';
import { agentHealth } from './status.ts';
import type { Agent, ConfigArtifact, Domain, Server } from './types';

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
  /** Domains whose serving agent is offline right now (not part of `total`, it explains `agentsOffline`). */
  affectedDomains: number;
  agentErrors: number;
  /** Connected agents with an operational error or a failed permission self-test. */
  agentsDegraded: number;
  drifted: number;
  applyFailed: number;
  /** The single apply_failed artifact, so a chip can deep-link to it. */
  applyFailedId?: string;
  /** Agents waiting for approval: an action, not a fault, so not part of `total`. */
  pendingAgents: number;
  /** Number of problems (everything above except affectedDomains and pendingAgents). */
  total: number;
  /** The last poll failed: the counts are from an older snapshot and may be wrong. */
  unknown: boolean;
}

export interface AttentionInput {
  agents: Agent[];
  domains: Domain[];
  artifacts: ConfigArtifact[];
  /** server id → agent id, for the servers of offline agents. */
  serverAgent?: Record<string, string>;
  failing?: boolean;
}

/** The server a domain is served from right now (a failover may have moved it). */
export function servingServer(d: Pick<Domain, 'server_id' | 'active_server_id'>): string {
  return d.active_server_id || d.server_id;
}

export function computeAttention({ agents, domains, artifacts, serverAgent = {}, failing = false }: AttentionInput): Attention {
  const live = domains.filter((d) => d.status !== 'deleting');
  const health = agents.map(agentHealth);
  const offlineIds = new Set(agents.filter((_, i) => health[i] === 'offline').map((a) => a.id));
  const enabled = artifacts.filter((a) => a.enabled);
  const failed = enabled.filter((a) => a.apply_state === 'apply_failed');

  const a: Attention = {
    domainErrors: live.filter((d) => d.status === 'error').length,
    domainDegraded: live.filter((d) => d.status === 'degraded').length,
    agentsOffline: offlineIds.size,
    affectedDomains: live.filter((d) => offlineIds.has(serverAgent[servingServer(d)] ?? '')).length,
    agentErrors: health.filter((h) => h === 'error').length,
    agentsDegraded: health.filter((h) => h === 'degraded').length,
    drifted: enabled.filter((x) => x.drifted || x.apply_state === 'drifted').length,
    applyFailed: failed.length,
    applyFailedId: failed.length === 1 ? failed[0].id : undefined,
    pendingAgents: health.filter((h) => h === 'pending').length,
    total: 0,
    unknown: failing,
  };
  a.total = a.domainErrors + a.domainDegraded + a.agentsOffline + a.agentErrors + a.agentsDegraded + a.drifted + a.applyFailed;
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
  /** server id → agent id for the servers of offline agents (see loadServerAgents). */
  serverAgent: Record<string, string>;
  attention: Attention;
  /** At least one poll has finished (successfully or not). */
  loaded: boolean;
  /** ISO time of the last successful poll; null if none succeeded yet. */
  lastOk: string | null;
  failing: boolean;
}

const VISIBLE_MS = 30_000;
// A background tab keeps polling (slower) so its title can still say "(2) NurProxy".
const HIDDEN_MS = 60_000;

let snapshot: AttentionSnapshot = {
  agents: [], domains: [], artifacts: [], serverAgent: {},
  attention: computeAttention({ agents: [], domains: [], artifacts: [] }),
  loaded: false, lastOk: null, failing: false,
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
  // Only offline agents matter (for "N domains affected"); healthy ones cost no request.
  const offline = agents.filter((a) => agentHealth(a) === 'offline');
  const lists = await Promise.all(offline.map(async (a) => {
    try { return { agent: a.id, servers: await api.listServers(a.id) }; }
    catch { return { agent: a.id, servers: [] as Server[] }; }
  }));
  const map: Record<string, string> = {};
  for (const { agent, servers } of lists) for (const s of servers) map[s.id] = agent;
  return map;
}

function poll(): Promise<void> {
  if (inflight) return inflight;
  inflight = (async () => {
    try {
      const [agents, domains, artifacts] = await Promise.all([api.listAgents(), api.listDomains(), api.listArtifacts()]);
      const serverAgent = await loadServerAgents(agents);
      publish({ agents, domains, artifacts, serverAgent, loaded: true, lastOk: new Date().toISOString(), failing: false });
    } catch {
      // Keep the last data but mark it: consumers show "status unknown", never stale green.
      publish({ loaded: true, failing: true });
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
