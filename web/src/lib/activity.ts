// Explicit .ts extension keeps this module loadable by the node test runner (test/activity.test.ts).
import type { AuditLogEntry } from './types.ts';

export type Severity = 'info' | 'warn' | 'error';

/** What a follow-up event touched, listed after the headline: "app4 deleted (DNS, certificate, config)". */
export type ActivityPart = 'dns' | 'certificate' | 'config';

export interface ActivityGroup {
  key: string;
  /** The object the group is about (see objectKey). */
  object: string;
  /** Newest first. */
  entries: AuditLogEntry[];
  /** The entry the headline is about. */
  primary: AuditLogEntry;
  severity: Severity;
  /** Newest entry's time. */
  at: string;
  /** Readable subject, when the server could resolve one. */
  name?: string;
  parts: ActivityPart[];
  /** How many entries besides the headline the group holds; 0 for a run of identical repeats. */
  more: number;
  /** All entries are the same event repeated ("· 3×"). */
  repeats: boolean;
  /** Where the object lives in the dashboard; absent when it is gone. */
  link?: string;
}

// Events of one object closer together than this are one thing that happened.
// The teardown after a delete follows on the next reconcile pass (up to a minute later).
const WINDOW_MS = 150_000;

const RANK: Record<Severity, number> = { info: 0, warn: 1, error: 2 };

// State reports: they only fold into an identical neighbour, so "went offline"
// is never hidden inside a later "came back online".
const STANDALONE = new Set(['status_change', 'caddy_state', 'cert_ca_unreachable', 'safe_auto_repair', 'log_tail_start', 'log_tail_stop', 'auto_upgrade']);

// What a person (or a script) did to an object; preferred as the headline.
const LIFECYCLE: Set<string> = new Set(['create', 'update', 'delete', 'adopt', 'reject', 'register', 'edit', 'rollback', 'reset', 'reset_to_model', 'accept', 'update_config', 'reset_config', 'tls_wildcard_set', 'delete_cascade_requested', 'cert_renew_requested']);

// Read-only events: someone looked at something (a log tail, a discovery run
// whose findings are audited on their own). Kept out of the default feed; the
// server filters them with ?access=exclude, this is the same list.
export const ACCESS_ACTIONS: ReadonlySet<string> = new Set(['log_tail_start', 'log_tail_stop', 'discovery_run']);

export function isAccess(e: Pick<AuditLogEntry, 'action'>): boolean {
  return ACCESS_ACTIONS.has(e.action);
}

// Entries that never make a line: the wizard's own "setup complete" flag is
// already the "Setup completed" event.
function hidden(e: AuditLogEntry): boolean {
  return e.entity_type === 'setting' && e.entity_id === 'setup_complete';
}

// Actions that end an open problem of the same object, by the problem's action.
// Anything else that happens to the object later (a log closed, a DNS record
// refreshed) leaves the problem open.
const RESOLVED_BY: Record<string, string[]> = {
  went_offline: ['back_online'],
  proxy_stopped: ['proxy_running'],
  issue_failed: ['cert_issued', 'renewed', 'cert_imported', 'cert_adopted'],
  renew_failed: ['cert_issued', 'renewed', 'cert_imported', 'cert_adopted'],
  cert_rate_limited: ['cert_issued', 'renewed', 'cert_imported', 'cert_adopted'],
  cert_ca_unreachable: ['cert_issued', 'renewed', 'cert_imported', 'cert_adopted'],
  dns_error: ['dns_error_cleared', 'dns_created', 'dns_updated'],
  dns_create_failed: ['dns_created', 'dns_updated', 'dns_error_cleared'],
  dns_update_failed: ['dns_updated', 'dns_created', 'dns_error_cleared'],
  dns_delete_failed: ['dns_deleted'],
  dns_takeover_failed: ['dns_takeover', 'dns_created', 'dns_updated'],
  apply_failed: ['apply'],
  route_push_failed: ['route_pushed', 'apply'],
  drifted: ['drift_resolved', 'drift_fixed', 'accept', 'reset', 'reset_to_model', 'rollback'],
  drift_detected: ['drift_resolved', 'drift_fixed', 'accept', 'reset', 'reset_to_model', 'rollback'],
  upgrade_failed: ['upgrade_done'],
  upgrade_rolled_back: ['upgrade_done'],
  discovery_failed: ['discovery_run'],
  detected: ['resolved'],
  reactivated: ['resolved'],
};

/**
 * The action an entry stands for, with state reports split by what they say:
 * an agent's status_change is "went_offline" or "back_online", a caddy_state
 * "proxy_stopped" or "proxy_running".
 */
export function effectiveAction(e: Pick<AuditLogEntry, 'action' | 'details'>): string {
  if (e.action === 'status_change') return /offline/i.test(e.details ?? '') ? 'went_offline' : 'back_online';
  if (e.action === 'caddy_state') return /=false/.test(e.details ?? '') ? 'proxy_stopped' : 'proxy_running';
  return e.action;
}
const USER_SOURCES = new Set(['ui', 'api', 'mcp']);

export function severityOf(e: Pick<AuditLogEntry, 'severity' | 'action'>): Severity {
  if (e.severity === 'error' || e.severity === 'warn' || e.severity === 'info') return e.severity;
  // Older orchestrators do not send a severity: failures still read as failures.
  return /_failed$|_error$/.test(e.action) ? 'error' : 'info';
}

/** Everything about one domain (its DNS, artifact and certificate) shares the domain's key. */
export function objectKey(e: AuditLogEntry): string {
  const domainLike = e.entity_type === 'domain' || e.entity_type === 'certificate'
    || (e.entity_type === 'config_artifact' && e.entity_id.startsWith('dom-'));
  if (domainLike) {
    if (e.entity_name) return `host:${e.entity_name}`;
    if (e.entity_type === 'certificate') return `host:${e.entity_id}`;
    return `domain:${e.entity_type === 'domain' ? e.entity_id : e.entity_id.slice(4)}`;
  }
  // Several settings saved together are one change.
  if (e.entity_type === 'setting') return 'setting';
  return `${e.entity_type}:${e.entity_id}`;
}

export function partOf(e: AuditLogEntry): ActivityPart | undefined {
  if (e.entity_type === 'certificate') return 'certificate';
  if (e.entity_type === 'config_artifact') return 'config';
  if (e.action.startsWith('dns_') || e.action.includes('_record_')) return 'dns';
  return undefined;
}

function pickPrimary(entries: AuditLogEntry[]): AuditLogEntry {
  const worst = entries.reduce((w, e) => (RANK[severityOf(e)] > RANK[severityOf(w)] ? e : w), entries[0]);
  if (severityOf(worst) !== 'info') return worst;
  const byUser = entries.find((e) => LIFECYCLE.has(e.action) && USER_SOURCES.has(e.source ?? ''));
  if (byUser) return byUser;
  // The object itself (the domain) speaks before its parts (certificate, config).
  const life = entries.filter((e) => LIFECYCLE.has(e.action) || e.action === 'deleted');
  const lifecycle = life.find((e) => !partOf(e)) ?? life[0];
  // Otherwise the oldest entry: the cause, the rest follows from it.
  return lifecycle ?? entries[entries.length - 1];
}

/** Dashboard location of the object an entry is about. */
export function linkFor(e: AuditLogEntry, entries: AuditLogEntry[] = [e]): string | undefined {
  const domainEntry = entries.find((x) => x.entity_type === 'domain' && !x.entity_gone);
  switch (e.entity_type) {
    case 'domain':
    case 'certificate':
      if (domainEntry) return `/domains?edit=${encodeURIComponent(domainEntry.entity_id)}`;
      return e.entity_type === 'certificate' ? '/certificates' : undefined;
    case 'config_artifact':
      if (e.entity_gone) return undefined;
      if (e.entity_id.startsWith('dom-') && domainEntry) return `/domains?edit=${encodeURIComponent(domainEntry.entity_id)}`;
      return `/config?artifact=${encodeURIComponent(e.entity_id)}`;
    case 'agent':
      return e.entity_gone ? undefined : `/agents?agent=${encodeURIComponent(e.entity_id)}`;
    case 'server':
      return e.entity_gone ? undefined : `/servers?edit=${encodeURIComponent(e.entity_id)}`;
    case 'provider':
    case 'zone':
      return '/settings#providers';
    case 'discovery_source':
      return '/settings#discovery';
    case 'setting':
      return '/settings';
  }
  return undefined;
}

/**
 * Folds an audit page (newest first) into one line per thing that happened:
 * entries about the same object within a minute of each other become one
 * group, headed by the most severe entry, else by what a person did.
 */
export function groupActivity(all: AuditLogEntry[]): ActivityGroup[] {
  type Open = { key: string; object: string; entries: AuditLogEntry[]; newest: number; byUser: boolean };
  const entries = all.filter((e) => !hidden(e));
  const groups: Open[] = [];
  const open = new Map<string, Open>();
  // Oldest first: follow-up events (DNS, certificate, config) join the action
  // that caused them, which always comes first.
  for (let i = entries.length - 1; i >= 0; i--) {
    const e = entries[i];
    const t = new Date(e.created_at).getTime();
    const standalone = STANDALONE.has(e.action);
    const key = standalone ? `${objectKey(e)}|${e.action}|${e.details ?? ''}` : objectKey(e);
    const byUser = LIFECYCLE.has(e.action) && USER_SOURCES.has(e.source ?? '');
    const g = open.get(key);
    // Two things a person did (create, then delete) stay two lines, and a
    // creation and a removal never share a line, even when only one side was
    // done by a person.
    const lifeOf = (a: string) => (a === 'create' || a === 'register' ? 'start' : a === 'delete' || a === 'deleted' ? 'end' : '');
    const life = lifeOf(e.action);
    const clash = !!life && !!g?.entries.some((x) => { const l = lifeOf(x.action); return l !== '' && l !== life; });
    // Two different problems are two lines: a drift never hides inside an
    // earlier DNS failure. The same problem again folds.
    const problem = severityOf(e) !== 'info';
    const otherProblem = problem && !!g?.entries.some((x) => severityOf(x) !== 'info' && effectiveAction(x) !== effectiveAction(e));
    // A manual renewal is its own line, so it can be found after the fact.
    const ownLine = e.action === 'cert_renew_requested';
    if (g && t - g.newest <= WINDOW_MS && !(byUser && g.byUser && key !== 'setting') && !clash && !otherProblem && !ownLine) {
      g.entries.unshift(e);
      g.newest = t;
      g.byUser ||= byUser;
      continue;
    }
    const ng: Open = { key: `${key}@${e.id}`, object: objectKey(e), entries: [e], newest: t, byUser };
    groups.push(ng);
    open.set(key, ng);
  }
  groups.sort((a, b) => b.newest - a.newest);
  return groups.map(({ key, object, entries: es }) => {
    const primary = pickPrimary(es);
    const severity = es.reduce<Severity>((s, e) => (RANK[severityOf(e)] > RANK[s] ? severityOf(e) : s), 'info');
    const own = partOf(primary);
    const parts = [...new Set(es.filter((e) => e !== primary).map(partOf).filter((p): p is ActivityPart => !!p && p !== own))];
    const name = es.find((e) => e.entity_type === 'domain' && e.entity_name)?.entity_name
      ?? primary.entity_name ?? es.find((e) => e.entity_name)?.entity_name;
    const repeats = es.length > 1 && es.every((e) => e.action === primary.action && e.details === primary.details);
    return {
      key, object, entries: es, primary, severity, at: es[0].created_at, name: name || undefined, parts,
      more: repeats ? 0 : es.length - 1, repeats, link: linkFor(primary, es),
    };
  });
}

/**
 * Problems of the last day first, then the rest by time; for the Overview
 * preview. Read-only events (a log opened) are left out. A problem stays
 * pulled up until its own counter-event follows (the agent came back, the
 * certificate was issued after all), not just any later event of the object.
 */
export function overviewGroups(groups: ActivityGroup[], max: number, now = Date.now()): ActivityGroup[] {
  const recent = (g: ActivityGroup) => now - new Date(g.at).getTime() < 24 * 3600_000;
  const shown = groups.filter((g) => !g.entries.every(isAccess));
  // groups are newest first: a problem is over when a newer group of the same
  // object holds one of its resolving actions, or the object was removed.
  const resolved = (g: ActivityGroup, i: number) => {
    const ends = RESOLVED_BY[effectiveAction(g.primary)] ?? [];
    return shown.slice(0, i).some((n) => n.object === g.object
      && n.entries.some((e) => ends.includes(effectiveAction(e)) || e.action === 'delete' || e.action === 'deleted'));
  };
  const problems = shown.filter((g, i) => g.severity !== 'info' && recent(g) && !resolved(g, i));
  const rest = shown.filter((g) => !problems.includes(g));
  return [...problems, ...rest].slice(0, max);
}

/** Lower bound for a time-range filter value ("1h", "24h", "7d", "30d"); undefined for all time. */
export function sinceFor(range: string, now = Date.now()): string | undefined {
  const m = /^(\d+)([hd])$/.exec(range);
  if (!m) return undefined;
  const ms = Number(m[1]) * (m[2] === 'h' ? 3600_000 : 86_400_000);
  return new Date(now - ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
}
