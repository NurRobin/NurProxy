// Explicit .ts extension keeps this module loadable by the node test runner (test/activity.test.ts).
import type { AuditLogEntry } from './types.ts';

export type Severity = 'info' | 'warn' | 'error';

/** What a follow-up event touched, listed after the headline: "app4 deleted · certificate, config, DNS". */
export type ActivityPart = 'dns' | 'certificate' | 'config';

// Parts are always named in this order, whatever order the events came in.
const PART_ORDER: ActivityPart[] = ['certificate', 'config', 'dns'];

export interface ActivityGroup {
  key: string;
  /** The object the group is about (see objectKey). */
  object: string;
  /** Newest first. */
  entries: AuditLogEntry[];
  /** The entry the headline is about. */
  primary: AuditLogEntry;
  severity: Severity;
  /**
   * How the line is drawn: the severity, or "warn" for a user action that
   * deserves a second look without being a problem (a private key download).
   * It never counts as a problem.
   */
  tone: Severity;
  /** Newest entry's time. */
  at: string;
  /** Readable subject, when the server could resolve one. */
  name?: string;
  /** The parts the follow-up events touched, in PART_ORDER. */
  parts: ActivityPart[];
  /**
   * Follow-up events that are neither a named part nor the completion of the
   * headline (a teardown's "removed" after "delete"); 0 for identical repeats.
   */
  extra: number;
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
const STANDALONE = new Set(['status_change', 'caddy_state', 'cert_ca_unreachable', 'safe_auto_repair', 'log_tail_start', 'log_tail_stop', 'auto_upgrade', 'backend_down', 'backend_recovered']);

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
  backend_down: ['backend_recovered'],
  // Not webhook_test: a test is audited for an unsaved URL too and says nothing
  // about the stored webhook.
  webhook_delivery_failed: ['webhook_delivered'],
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
  config_push_failed: ['config_push_recovered'],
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
  if (e.action === 'cert_downloaded' && /private key/i.test(e.details ?? '')) return 'cert_key_downloaded';
  if (e.action === 'cert_exported' && /private key included/i.test(e.details ?? '')) return 'cert_key_exported';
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

// Certificate failures that a CA rate limit explains: written next to
// cert_rate_limited by older orchestrators, one problem with it.
const RATE_LIMIT_PAIR = new Set(['cert_rate_limited', 'renew_failed', 'issue_failed']);
// How close a failure and its rate-limit event are to count as one.
const RATE_LIMIT_PAIR_MS = 10_000;

// A user action on a certificate that is its own line and takes nothing in:
// a download or export (above all of the private key), an upload, keeping an upload.
const SEALED = new Set(['cert_downloaded', 'cert_exported', 'cert_imported', 'cert_keep', 'cert_keep_released']);

/** Actions that handed out a private key: they read as a warning. */
export const KEY_HANDED_OUT = new Set(['cert_key_downloaded', 'cert_key_exported']);

// Entries that only complete the headline action and say nothing new: the
// teardown's "removed" after a "delete", an agent's registration before its approval.
const COMPLETES: Record<string, string[]> = { delete: ['deleted'], delete_cascade_requested: ['delete', 'deleted'], adopt: ['register'] };

function pickPrimary(entries: AuditLogEntry[]): AuditLogEntry {
  const worst = entries.reduce((w, e) => (RANK[severityOf(e)] > RANK[severityOf(w)] ? e : w), entries[0]);
  if (severityOf(worst) !== 'info') {
    // A rate limit explains the failure next to it, so it heads the line.
    return entries.find((e) => e.action === 'cert_rate_limited' && severityOf(e) === severityOf(worst)) ?? worst;
  }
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
    case 'system':
      return e.entity_id === 'webhook' ? '/settings#notifications' : undefined;
  }
  return undefined;
}

/** What a backend_down / backend_recovered entry says, read from its details. */
export interface BackendEvent {
  address: string;
  port: number;
  /** The agent that checked. */
  agent: string;
  /** backend_down: why the connection failed. */
  error?: string;
  /** backend_recovered: how long it was down, as written ("4m30s"). */
  downFor?: string;
}

const BACKEND_DOWN_RE = /^(.+):(\d+) unreachable from (.+?): (.*)$/s;
const BACKEND_UP_RE = /^(.+):(\d+) reachable again from (.+?)(?: \(down for ([^)]+)\))?$/;

/** Reads the details of a backend event; undefined when they are not in the known form. */
export function backendEvent(e: Pick<AuditLogEntry, 'action' | 'details'>): BackendEvent | undefined {
  const d = (e.details ?? '').trim();
  if (e.action === 'backend_down') {
    const m = BACKEND_DOWN_RE.exec(d);
    return m ? { address: m[1], port: Number(m[2]), agent: m[3], error: m[4] } : undefined;
  }
  if (e.action === 'backend_recovered') {
    const m = BACKEND_UP_RE.exec(d);
    return m ? { address: m[1], port: Number(m[2]), agent: m[3], downFor: m[4] } : undefined;
  }
  return undefined;
}

/** The name of the API key behind an entry made through the API ("api_key:ci" → "ci"). */
export function apiKeyName(e: Pick<AuditLogEntry, 'actor' | 'source'>): string | undefined {
  if (e.source !== 'api') return undefined;
  return /^api_key:(.+)$/.exec(e.actor ?? '')?.[1];
}

/** From how many trips offline within the window an agent counts as flapping. */
export const FLAP_THRESHOLD = 3;

/** How often an agent went offline in the given audit entries (its own, of the last day). */
export function offlineCount(entries: Pick<AuditLogEntry, 'entity_type' | 'action' | 'details'>[]): number {
  return entries.filter((e) => e.entity_type === 'agent' && effectiveAction(e) === 'went_offline').length;
}

/** The history page filtered to one object, as the audit log names it. */
export function activityLink(entityType: string, entityId: string): string {
  return `/activity?entity_type=${encodeURIComponent(entityType)}&entity_id=${encodeURIComponent(entityId)}`;
}

/**
 * Folds an audit page (newest first) into one line per thing that happened:
 * entries about the same object within a minute of each other become one
 * group, headed by the most severe entry, else by what a person did.
 */
export function groupActivity(all: AuditLogEntry[]): ActivityGroup[] {
  type Open = { key: string; object: string; entries: AuditLogEntry[]; newest: number; byUser: boolean; sealed: boolean };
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
    const rateLimitPair = (x: AuditLogEntry) => RATE_LIMIT_PAIR.has(x.action) && RATE_LIMIT_PAIR.has(e.action)
      && (x.action === 'cert_rate_limited') !== (e.action === 'cert_rate_limited')
      && Math.abs(new Date(x.created_at).getTime() - t) <= RATE_LIMIT_PAIR_MS;
    const otherProblem = problem && !!g?.entries.some((x) => severityOf(x) !== 'info' && effectiveAction(x) !== effectiveAction(e) && !rateLimitPair(x));
    // A manual renewal, a certificate download, upload or keep is its own
    // line, so it can be found after the fact.
    const ownLine = e.action === 'cert_renew_requested' || SEALED.has(e.action);
    // The same certificate action again (three uploads in a row) is one line with a count.
    const sealedRepeat = !!g?.sealed && g.entries.every((x) => effectiveAction(x) === effectiveAction(e));
    const joins = sealedRepeat || (!(byUser && g?.byUser && key !== 'setting') && !clash && !otherProblem && !ownLine && !g?.sealed);
    if (g && t - g.newest <= WINDOW_MS && joins) {
      g.entries.unshift(e);
      g.newest = t;
      g.byUser ||= byUser;
      continue;
    }
    const ng: Open = { key: `${key}@${e.id}`, object: objectKey(e), entries: [e], newest: t, byUser, sealed: SEALED.has(e.action) };
    groups.push(ng);
    open.set(key, ng);
  }
  groups.sort((a, b) => b.newest - a.newest);
  return groups.map(({ key, object, entries: es }) => {
    const primary = pickPrimary(es);
    const severity = es.reduce<Severity>((s, e) => (RANK[severityOf(e)] > RANK[s] ? severityOf(e) : s), 'info');
    const own = partOf(primary);
    const others = es.filter((e) => e !== primary);
    const touched = new Set(others.map(partOf).filter((p): p is ActivityPart => !!p && p !== own));
    const parts = PART_ORDER.filter((p) => touched.has(p));
    const sealed = SEALED.has(primary.action);
    const repeats = es.length > 1 && es.every((e) => effectiveAction(e) === effectiveAction(primary) && (sealed || e.details === primary.details));
    const completes = COMPLETES[primary.action] ?? [];
    const sameProblem = (e: AuditLogEntry) => severityOf(primary) !== 'info' && RATE_LIMIT_PAIR.has(e.action) && RATE_LIMIT_PAIR.has(primary.action);
    const extra = repeats ? 0 : others.filter((e) => !partOf(e) && !completes.includes(e.action) && !sameProblem(e)
      && !(e.action === primary.action && e.details === primary.details)).length;
    const tone = severity === 'info' && KEY_HANDED_OUT.has(effectiveAction(primary)) ? 'warn' : severity;
    return {
      key, object, entries: es, primary, severity, tone, at: es[0].created_at, name: groupName(es, primary), parts,
      extra, repeats, link: linkFor(primary, es),
    };
  });
}

/**
 * The name a group is shown with: the domain's, else the headline's. A domain
 * whose own history only kept its subdomain ("app") takes the full host name
 * from its certificate or config entries ("app.example.com").
 */
function groupName(es: AuditLogEntry[], primary: AuditLogEntry): string | undefined {
  const name = es.find((e) => e.entity_type === 'domain' && e.entity_name)?.entity_name
    ?? primary.entity_name ?? es.find((e) => e.entity_name)?.entity_name;
  if (!name) return undefined;
  if (!name.includes('.')) {
    const full = es.find((e) => e.entity_name?.startsWith(`${name}.`))?.entity_name;
    if (full) return full;
  }
  return name;
}

/**
 * Puts open problems first (an agent that is still offline) and fills up with
 * the newest of the rest; the chosen rows are then shown in time order, so the
 * list reads like a log. Problems only need to be included, their icon marks them.
 */
export function pinProblems(groups: ActivityGroup[], isOpen: (g: ActivityGroup) => boolean, max: number): ActivityGroup[] {
  const pinnedObjects = new Set<string>();
  const pinned: ActivityGroup[] = [];
  for (const g of groups) {
    if (isOpen(g) && !pinnedObjects.has(g.object)) { pinned.push(g); pinnedObjects.add(g.object); }
  }
  const chosen = [...pinned, ...groups.filter((g) => !pinned.includes(g))].slice(0, max);
  return chosen.sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime());
}

/**
 * The Overview preview: problems of the last day are always included, the rest
 * fills up by time, and the rows are shown in time order. Read-only events (a
 * log opened) are left out. A problem stays included until its own
 * counter-event follows (the agent came back, the certificate was issued after
 * all), not just any later event of the object.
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
  const problems = new Set(shown.filter((g, i) => g.severity !== 'info' && recent(g) && !resolved(g, i)));
  return pinProblems(shown, (g) => problems.has(g), max);
}

/** Lower bound for a time-range filter value ("1h", "24h", "7d", "30d"); undefined for all time. */
export function sinceFor(range: string, now = Date.now()): string | undefined {
  const m = /^(\d+)([hd])$/.exec(range);
  if (!m) return undefined;
  const ms = Number(m[1]) * (m[2] === 'h' ? 3600_000 : 86_400_000);
  return new Date(now - ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
}
