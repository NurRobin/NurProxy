import type { AnchorFamilies } from './anchorFamilies';
import type { Agent, AgentReachability, ReachState } from './types';

/**
 * Reachability from outside (REQ-769): what the dashboard makes of the rows
 * the orchestrator stores per agent, family, port and vantage point. Nothing
 * here changes a domain's status; a failed check is a hint, never a verdict
 * on the domain.
 */

export type ReachFamily = 'v4' | 'v6';
export const REACH_FAMILIES: ReachFamily[] = ['v4', 'v6'];
export const REACH_PORTS = [80, 443];

/** The vantage point of the orchestrator's own probe. */
export const REACH_VANTAGE_ORCHESTRATOR = 'orchestrator';

/** Vantage points of an external check service start with this ("external:check-host"). */
export const REACH_VANTAGE_EXTERNAL_PREFIX = 'external:';

export function isExternalVantage(vantage: string): boolean {
  return vantage.startsWith(REACH_VANTAGE_EXTERNAL_PREFIX);
}

/**
 * Causes the dashboard has a text and a next step for (models.ReachCause*).
 * A cause outside this list (a newer orchestrator) is shown as "other" with
 * the probe's detail.
 */
const KNOWN_CAUSES = new Set([
  'ok', 'hairpin', 'hairpin_inconclusive', 'cgnat', 'ds_lite', 'refused', 'timeout',
  'unroutable', 'foreign_answer', 'identity_unknown', 'not_public', 'not_dialed',
  'tcp_open', 'external_unsupported', 'external_failed',
]);

/**
 * Causes that need no explanation of their own: the probe was answered, an
 * external service connected (its table says it checks TCP only), or the
 * service does not check that family (its table says so too).
 */
const SILENT_CAUSES = new Set(['ok', 'tcp_open', 'external_unsupported']);

/** The key under reach.cause and reach.step for a row. */
export function reachCauseKey(row: Pick<AgentReachability, 'state' | 'cause'>): string {
  const cause = row.cause ?? '';
  if (KNOWN_CAUSES.has(cause)) return cause;
  // An empty cause on a reachable row means the probe was answered.
  return cause === '' && row.state === 'reachable' ? 'ok' : 'other';
}

/** Whether a family's records are published under the agent's address families. */
export function familyPublished(family: string, families: AnchorFamilies = 'both'): boolean {
  return families === 'both' || families === family;
}

/**
 * One verdict per family and port when several vantage points checked it:
 * an answer from anywhere outside proves the edge is reachable, a failure
 * only counts when nobody got an answer. A hairpin answer (from inside the
 * edge's own network) proves nothing about outside, so it only counts when no
 * other vantage point saw a failure. An external check service stands outside
 * by definition: its "connected" counts in full.
 */
export function mergeReachStates(states: ReachState[], hairpinAnswered = false): ReachState | undefined {
  if (states.length === 0 && !hairpinAnswered) return undefined;
  if (states.includes('reachable')) return 'reachable';
  if (states.includes('unreachable')) return 'unreachable';
  if (hairpinAnswered) return 'reachable';
  return 'unknown';
}

/** The merged verdict per "family:port" over all vantage points. */
function mergedCells(rows: AgentReachability[], families: AnchorFamilies): Map<string, ReachState> {
  const by = new Map<string, ReachState[]>();
  const hairpin = new Set<string>();
  for (const r of rows) {
    if (!familyPublished(r.family, families)) continue;
    const key = `${r.family}:${r.port}`;
    if (!by.has(key)) by.set(key, []);
    if (r.state === 'reachable' && r.cause === 'hairpin') {
      hairpin.add(key);
      continue;
    }
    by.get(key)!.push(r.state);
  }
  const out = new Map<string, ReachState>();
  for (const [key, states] of by) {
    const merged = mergeReachStates(states, hairpin.has(key));
    if (merged) out.set(key, merged);
  }
  return out;
}

export type ReachVerdict = 'none' | 'reachable' | 'partial' | 'unreachable' | 'unknown';

/**
 * The agent in one word, over the families its anchor publishes: unreachable
 * when nothing answers where something failed, partial when one family or
 * port answers and another fails (DS-Lite: IPv6 yes, IPv4 no), reachable when
 * nothing failed and something answered. An existing-mode proxy that proves
 * itself on 443 but not on 80 is therefore reachable, not unknown.
 */
export function reachVerdict(rows: AgentReachability[] | null | undefined, families: AnchorFamilies = 'both'): ReachVerdict {
  const cells = [...mergedCells(rows ?? [], families).values()];
  if (cells.length === 0) return 'none';
  const failed = cells.includes('unreachable');
  const answered = cells.includes('reachable');
  if (failed) return answered ? 'partial' : 'unreachable';
  return answered ? 'reachable' : 'unknown';
}

/**
 * The published families with a port nobody reached, for the hint at the
 * agent's domains. Empty when everything that failed was only "unknown".
 */
export function unreachableFamilies(rows: AgentReachability[] | null | undefined, families: AnchorFamilies = 'both'): ReachFamily[] {
  const cells = mergedCells(rows ?? [], families);
  return REACH_FAMILIES.filter((f) => REACH_PORTS.some((p) => cells.get(`${f}:${p}`) === 'unreachable'));
}

export type ReachTone = 'warning' | 'info';

/** One explanation: a cause seen from one vantage point, with the families and ports it applies to. */
export interface ReachFinding {
  /** Key under reach.cause and reach.step. */
  key: string;
  state: ReachState;
  vantage: string;
  families: ReachFamily[];
  ports: number[];
  /** The probe's own words, for the curious (first non-empty of the group). */
  detail?: string;
  /** The next step can be the agent's address-family setting (publish AAAA only). */
  editFamilies: boolean;
  /** No port forwarding can help (CGNAT, DS-Lite): a tunnel edge needs no open ports. */
  tunnel: boolean;
  tone: ReachTone;
}

const STATE_ORDER: Record<ReachState, number> = { unreachable: 0, unknown: 1, reachable: 2 };

/**
 * The explanations to show, one per vantage point and cause, failures first.
 * A plain "answered" needs none. DS-Lite points to "publish AAAA only"
 * unless the agent already does that; then the step says it is done.
 */
export function reachFindings(rows: AgentReachability[] | null | undefined, families: AnchorFamilies = 'both'): ReachFinding[] {
  const groups = new Map<string, ReachFinding>();
  for (const r of rows ?? []) {
    let key = reachCauseKey(r);
    if (SILENT_CAUSES.has(key)) continue;
    if (key === 'ds_lite' && families === 'v6') key = 'ds_lite_done';
    const id = `${r.vantage}\u0000${key}\u0000${r.state}`;
    let g = groups.get(id);
    if (!g) {
      g = {
        key, state: r.state, vantage: r.vantage, families: [], ports: [],
        // Publishing AAAA only is the way out of DS-Lite, and of CGNAT when the agent has IPv6.
        editFamilies: key === 'ds_lite' || (key === 'cgnat' && families !== 'v6'),
        tunnel: key === 'cgnat' || key === 'ds_lite',
        tone: r.state === 'unreachable' ? 'warning' : 'info',
      };
      groups.set(id, g);
    }
    if ((r.family === 'v4' || r.family === 'v6') && !g.families.includes(r.family)) g.families.push(r.family);
    if (!g.ports.includes(r.port)) g.ports.push(r.port);
    if (!g.detail && r.detail) g.detail = r.detail;
  }
  const out = [...groups.values()];
  for (const g of out) {
    g.families.sort((a, b) => REACH_FAMILIES.indexOf(a) - REACH_FAMILIES.indexOf(b));
    g.ports.sort((a, b) => a - b);
  }
  return out.sort((a, b) => STATE_ORDER[a.state] - STATE_ORDER[b.state]
    || vantageRank(a.vantage) - vantageRank(b.vantage) || a.vantage.localeCompare(b.vantage));
}

/** Other agents first (they stand outside the network), then an external service, the orchestrator last. */
function vantageRank(vantage: string): number {
  if (vantage === REACH_VANTAGE_ORCHESTRATOR) return 2;
  return isExternalVantage(vantage) ? 1 : 0;
}

/** The rows of one vantage point, laid out as a family × port grid. */
export interface ReachVantageView {
  vantage: string;
  /** Newest check of this vantage point. */
  checkedAt: string;
  /** "family:port" → row. */
  cells: Record<string, AgentReachability>;
  families: ReachFamily[];
}

export function reachByVantage(rows: AgentReachability[] | null | undefined): ReachVantageView[] {
  const views = new Map<string, ReachVantageView>();
  for (const r of rows ?? []) {
    let v = views.get(r.vantage);
    if (!v) {
      v = { vantage: r.vantage, checkedAt: r.checked_at, cells: {}, families: [] };
      views.set(r.vantage, v);
    }
    v.cells[`${r.family}:${r.port}`] = r;
    if (Date.parse(r.checked_at) > Date.parse(v.checkedAt)) v.checkedAt = r.checked_at;
    if ((r.family === 'v4' || r.family === 'v6') && !v.families.includes(r.family)) v.families.push(r.family);
  }
  const out = [...views.values()];
  for (const v of out) v.families.sort((a, b) => REACH_FAMILIES.indexOf(a) - REACH_FAMILIES.indexOf(b));
  return out.sort((a, b) => vantageRank(a.vantage) - vantageRank(b.vantage) || a.vantage.localeCompare(b.vantage));
}

/** Newest check over all vantage points, or undefined when there is none. */
export function lastReachCheck(rows: AgentReachability[] | null | undefined): string | undefined {
  let best: string | undefined;
  for (const r of rows ?? []) if (!best || Date.parse(r.checked_at) > Date.parse(best)) best = r.checked_at;
  return best;
}

export type ReachVantage = { kind: 'orchestrator' } | { kind: 'agent'; name: string } | { kind: 'external'; name: string };

/**
 * Who ran the probe. Another agent's vantage is its id (or "agent:<id>");
 * it is shown by name when that agent is known, otherwise as given. An
 * external service is named by the name the orchestrator sent with the row
 * (vantage_name), else by what follows "external:".
 */
export function reachVantage(vantage: string, agents: Pick<Agent, 'id' | 'name' | 'fqdn'>[] = [], vantageName?: string): ReachVantage {
  if (vantage === REACH_VANTAGE_ORCHESTRATOR || vantage === '') return { kind: 'orchestrator' };
  if (isExternalVantage(vantage)) {
    return { kind: 'external', name: vantageName || vantage.slice(REACH_VANTAGE_EXTERNAL_PREFIX.length) };
  }
  const id = vantage.startsWith('agent:') ? vantage.slice('agent:'.length) : vantage;
  const agent = agents.find((a) => a.id === id) ?? agents.find((a) => a.name === id || a.fqdn === id);
  return { kind: 'agent', name: agent?.name || id };
}

/** Poll quickly while a check runs, slowly otherwise (the scheduled checks are hours apart). */
export function reachPollMs(checking: boolean): number {
  return checking ? 2000 : 60000;
}
