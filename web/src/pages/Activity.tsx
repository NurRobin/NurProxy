import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { ChevronRight, CircleAlert, Search, TriangleAlert, X } from 'lucide-react';
import { api } from '../lib/api';
import { apiKeyName, backendEvent, effectiveAction, groupActivity, isAccess, KEY_HANDED_OUT, severityOf, sinceFor, type ActivityGroup, type Severity } from '../lib/activity';
import { latestOnly } from '../lib/latest';
import type { AuditLogEntry } from '../lib/types';
import { usePolling, useTick } from '../lib/usePolling';
import { formatDateTime, formatRelativeTime } from '../lib/utils';
import { formatDay } from '../lib/certificates';
import i18n from '../lib/i18n';
import { cn } from '../lib/cn';
import { Input, Select } from '../components/Field';
import { buttonClass } from '../components/button-styles';
import LoadError, { LoadErrorText } from '../components/LoadError';

const PAGE = 100;
const MAX = 1000;

// Object-type filter → audit entity types.
const TYPES: Record<string, string[]> = {
  domain: ['domain'],
  certificate: ['certificate'],
  config: ['config_artifact'],
  agent: ['agent', 'recovery_diagnostic', 'recovery_operation', 'recovery_plan', 'recovery_helper'],
  server: ['server'],
  dns: ['provider', 'zone'],
  discovery: ['discovery_source'],
  system: ['setting', 'system', 'admin'],
};
// Not an object type: read-only events (logs opened, discovery runs), which the
// other filters leave out.
const ACCESS = 'access';
const RANGES = ['1h', '24h', '7d', '30d', ''] as const;

function humanize(key: string) {
  const s = key.replace(/_/g, ' ').trim();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// Settings whose values carry a unit in the activity log.
const SETTING_UNIT: Record<string, 's' | 'h'> = {
  reconciler_interval: 's', agent_offline_timeout: 's', failover_grace: 's', failover_failback_delay: 's', failover_settle: 's',
  session_expiry_hours: 'h',
};

function settingLabel(t: TFunction, key: string): string {
  return t(`activity.setting.${key}`, { defaultValue: key });
}

/** One setting value in words: "60" becomes "60 s", "true" becomes "on". */
function settingValue(t: TFunction, key: string, v: string): string {
  if (v === '–') return v;
  if (v === 'true' || v === 'false') return t(`activity.change.${v === 'true' ? 'on' : 'off'}`);
  const unit = SETTING_UNIT[key];
  return unit ? `${v} ${unit}` : v;
}

/** "60 → 120" from the server becomes "60 s → 120 s", "true → false" becomes "on → off". */
function settingChangeText(t: TFunction, key: string, details?: string): string {
  const d = (details ?? '').trim();
  if (!d) return '';
  if (d === 'set' || d === 'replaced' || d === 'cleared') return t(`activity.change.${d}`);
  const m = /^(.*) → (.*)$/.exec(d);
  if (!m) return d;
  return `${settingValue(t, key, m[1])} → ${settingValue(t, key, m[2])}`;
}

/**
 * Several changes of one setting in a row as one chain, oldest first:
 * "60 s → 120 s → 60 s". Empty when a change does not say its values.
 */
function settingChain(t: TFunction, key: string, newestFirst: AuditLogEntry[]): string {
  const values: string[] = [];
  for (const e of [...newestFirst].reverse()) {
    const m = /^(.*) → (.*)$/.exec((e.details ?? '').trim());
    if (!m) return '';
    if (values.length === 0) values.push(m[1]);
    values.push(m[2]);
  }
  return values.map((v) => settingValue(t, key, v)).join(' → ');
}

/** "name cf → cf2, token replaced" from the server, in the UI language. */
function providerChangeText(t: TFunction, details?: string): string {
  return (details ?? '').split(', ').filter(Boolean).map((part) => {
    const m = /^name (.*) → (.*)$/.exec(part);
    if (m) return t('activity.change.name', { from: m[1], to: m[2] });
    if (part === 'token replaced') return t('activity.change.token');
    return part;
  }).join(', ');
}

/** What an entry changed, in words, for the entries whose details say so; '' otherwise. */
function changeText(t: TFunction, e: AuditLogEntry): string {
  if (e.entity_type === 'setting' && e.action === 'update') return settingChangeText(t, e.entity_id, e.details);
  if (e.entity_type === 'provider' && e.action === 'update') return providerChangeText(t, e.details);
  return '';
}

/** The agent a server line belongs to, from details written as "<name> (on <agent>)". */
function serverAgent(e: AuditLogEntry): string | undefined {
  if (e.entity_type !== 'server') return undefined;
  return /\(on ([^)]+)\)\s*$/.exec(e.details ?? '')?.[1];
}

/** The discovery source a server was imported from, from "<name> (imported from <source>, <path>)". */
function importSource(e: AuditLogEntry): string | undefined {
  if (e.entity_type !== 'server' || e.action !== 'create') return undefined;
  return /\(imported from ([^,)]+)/.exec(e.details ?? '')?.[1];
}

// Object kinds whose name alone does not say what it is ("pve-dry", "edge1"):
// their lines read "Discovery source pve-dry created". Domains, certificates
// and configs are named by their host, which says it.
const KIND_IN_SUBJECT = new Set(['agent', 'server', 'zone', 'provider', 'discovery_source']);

/** The subject of a line: kind and name, and the agent for a server ("Server app on edge1"). */
function subjectText(t: TFunction, e: AuditLogEntry, name: string | undefined): string {
  if (!name) return t(`overview.entity.${e.entity_type}`, { defaultValue: humanize(e.entity_type) });
  const agent = serverAgent(e);
  if (agent) return t('activity.subject.serverOn', { name, agent });
  if (KIND_IN_SUBJECT.has(e.entity_type)) return t(`activity.subject.${e.entity_type}`, { name });
  return name;
}

/**
 * A point in time from the details, as a day in the reader's own time zone
 * (the same day the Certificate tab shows). Entries written before details
 * carried full timestamps hold a bare UTC date, shown as that date.
 */
function day(stamp: string): string {
  if (/^\d{4}-\d{2}-\d{2}$/.test(stamp)) {
    const d = new Date(`${stamp}T00:00:00Z`);
    return Number.isNaN(d.getTime()) ? stamp : d.toLocaleDateString(i18n.language, { timeZone: 'UTC' });
  }
  return Number.isNaN(Date.parse(stamp)) ? stamp : formatDay(stamp, i18n.language);
}

const STAMP = '(\\d{4}-\\d{2}-\\d{2}(?:T[0-9:.]+(?:Z|[+-]\\d{2}:\\d{2}))?)';
const EXPIRES_RE = new RegExp(`expires ${STAMP}`);
const TAKEOVER_RE = new RegExp(`takes over from ${STAMP}`);

/**
 * What a certificate entry's details add, in the UI language; '' when the
 * line already says everything; undefined for entries this does not know
 * (their raw details are shown as they are).
 */
function certDetailText(t: TFunction, e: AuditLogEntry): string | undefined {
  const d = e.details ?? '';
  const validity = () => {
    const expires = EXPIRES_RE.exec(d)?.[1];
    const from = TAKEOVER_RE.exec(d)?.[1];
    return [
      expires ? t('activity.detail.expires', { date: day(expires) }) : '',
      from ? t('activity.detail.replacedFrom', { date: day(from) }) : /kept/.test(d) ? t('activity.detail.kept') : '',
    ];
  };
  switch (e.action) {
    case 'cert_downloaded':
    case 'cert_exported':
    case 'cert_keep':
    case 'cert_keep_released':
      return '';
    case 'cert_renew_requested':
      return /replacing the uploaded/.test(d) ? t('activity.detail.replacesUpload') : '';
    case 'cert_imported':
      return validity().filter(Boolean).join(' · ');
    case 'cert_adopted': {
      const agent = /adopted from agent (\S+)/.exec(d)?.[1];
      return [agent ? t('activity.detail.adoptedFrom', { agent }) : '', ...validity()].filter(Boolean).join(' · ');
    }
    case 'cert_issued':
    case 'renewed': {
      const m = /^(re-issued|issued) (\d+) name\(s\), pushing to serving agent/.exec(d);
      if (!m) return undefined;
      return [
        t(m[1] === 'issued' ? 'activity.detail.issued' : 'activity.detail.reissued', { count: Number(m[2]) }),
        /wildcard certificate:/.test(d) ? t('activity.detail.wildcardKey') : '',
      ].filter(Boolean).join(' · ');
    }
    case 'deleted': {
      if (e.entity_type !== 'certificate') return undefined;
      const renamed = /^domain renamed to ([^;]+);/.exec(d)?.[1];
      if (renamed) return t('activity.detail.removedAfterRename', { name: renamed });
      return /^removed with domain teardown/.test(d) ? t('activity.detail.removedWithDomain') : undefined;
    }
  }
  return undefined;
}

/**
 * The raw details worth showing under an entry, or '' when they only repeat
 * what the line already says in words: a setting's old → new, a server's
 * agent, a state report ("caddy_running=true"), the object's own name.
 */
function rawDetails(t: TFunction, e: AuditLogEntry): string {
  const d = (e.details ?? '').trim();
  const cert = certDetailText(t, e);
  if (cert !== undefined) return cert;
  if (!d || d === e.entity_name || changeText(t, e) || serverAgent(e) || importSource(e)) return '';
  if (e.action === 'status_change' || e.action === 'caddy_state') return '';
  // The line already names port and agent; what is left is why the connection failed.
  const backend = backendEvent(e);
  if (backend) return backend.error ?? '';
  return d;
}

/** The headline of a group: "app4.sandbox.test deleted", "edge2 went offline", "Reconcile interval: 60 s → 120 s". */
function eventText(t: TFunction, group: ActivityGroup, name: string | undefined): string {
  const e = group.primary;
  if (e.entity_type === 'setting' && e.action === 'update') {
    const settings = group.entries.filter((x) => x.entity_type === 'setting');
    const keys = [...new Set(settings.map((x) => x.entity_id))];
    if (keys.length > 1) return t('activity.ev.setting.updateMany', { names: keys.map((k) => settingLabel(t, k)).join(', ') });
    const change = (settings.length > 1 ? settingChain(t, e.entity_id, settings) : '') || changeText(t, e);
    return change ? `${settingLabel(t, e.entity_id)}: ${change}` : t('activity.ev.setting.update', { name: settingLabel(t, e.entity_id) });
  }
  const subject = subjectText(t, e, name);
  const source = importSource(e);
  if (source) return t('activity.ev.server.imported', { name: subject, source });
  const backend = backendEvent(e);
  if (backend) {
    const line = t(`activity.ev.server.${e.action}`, { name: subject, port: backend.port, agent: backend.agent });
    return backend.downFor ? `${line} · ${t('activity.ev.server.downFor', { duration: backend.downFor })}` : line;
  }
  let action = effectiveAction(e);
  if (e.action === 'backend_down' || e.action === 'backend_recovered') return `${subject}: ${t(`overview.event.${action}`)}`;
  if (action === 'cert_renew_requested' && group.entries.some((x) => x.action === 'renewed' || x.action === 'cert_issued')) action = 'renewed_manual';
  const text = t([`activity.ev.${e.entity_type}.${action}`, `activity.ev.${action}`], { name: subject, defaultValue: '' });
  if (text) return text;
  return `${subject}: ${t(`overview.event.${action}`, { defaultValue: humanize(action) })}`;
}

const SEV_ICON: Record<Severity, { icon: typeof CircleAlert | null; cls: string }> = {
  error: { icon: CircleAlert, cls: 'text-danger-fg' },
  warn: { icon: TriangleAlert, cls: 'text-warning-fg' },
  info: { icon: null, cls: 'text-fg-faint' },
};

function SeverityIcon({ severity }: { severity: Severity }) {
  const { t } = useTranslation();
  const { icon: Icon, cls } = SEV_ICON[severity];
  return (
    <span className={cn('flex h-5 w-5 flex-shrink-0 items-center justify-center', cls)} title={t(`activity.severity.${severity}`)}>
      {Icon ? <Icon className="h-4 w-4" aria-hidden="true" /> : <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />}
      <span className="sr-only">{t(`activity.severity.${severity}`)}</span>
    </span>
  );
}

function absTime(iso: string) {
  return formatDateTime(iso);
}

/** The channel an entry came through, with the key's name for the API ("API · ci"). */
function sourceLabel(t: TFunction, e: AuditLogEntry): string {
  const label = t(`overview.source.${e.source}`, { defaultValue: e.source });
  const key = apiKeyName(e);
  return key ? `${label} · ${key}` : label;
}

/** One single entry behind a group: what happened, to what, when, from where, and the raw details. */
function EntryLine({ entry: e, name, onSource }: { entry: AuditLogEntry; name?: string; onSource?: (source: string) => void }) {
  const { t } = useTranslation();
  const action = effectiveAction(e);
  const change = changeText(t, e);
  const subject = e.entity_type === 'setting'
    ? settingLabel(t, e.entity_id)
    : `${t(`overview.entity.${e.entity_type}`, { defaultValue: humanize(e.entity_type) })}${e.entity_name && e.entity_name !== name ? ` ${e.entity_name}` : ''}`;
  const tone = KEY_HANDED_OUT.has(action) ? 'warn' : severityOf(e);
  const raw = rawDetails(t, e);
  return (
    <li className="text-xs">
      <p className="flex flex-wrap items-center gap-x-2 text-fg-muted">
        <SeverityDot severity={tone} />
        <span className="font-medium text-fg">{t(`overview.event.${action}`, { defaultValue: humanize(action) })}</span>
        <span>{subject}{change ? `: ${change}` : ''}</span>
        <span>· {new Date(e.created_at).toLocaleTimeString()}</span>
        {e.source && (
          <span>· {onSource ? (
            <button type="button" onClick={() => onSource(e.source!)} title={t('activity.bySource.filter')}
              className="rounded underline decoration-border-strong underline-offset-2 hover:text-fg">{sourceLabel(t, e)}</button>
          ) : sourceLabel(t, e)}</span>
        )}
      </p>
      {raw && <p className="mt-0.5 break-words font-mono text-[11px] text-fg-muted">{raw}</p>}
    </li>
  );
}

/** One row per thing that happened; the single entries behind it unfold below. */
export function ActivityRow({ group, onSource }: { group: ActivityGroup; onSource?: (source: string) => void }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const { primary, entries, severity, tone, link, parts, extra, repeats } = group;
  const headline = eventText(t, group, group.name);
  const hasDetails = entries.length > 1 || !!rawDetails(t, primary);
  // A provider change names what changed right in the line.
  const providerChange = primary.entity_type === 'provider' ? changeText(t, primary) : '';
  // What else the group holds, by name: "· certificate, config, DNS". A
  // settings line already names every setting or value it holds.
  const steps = primary.entity_type === 'setting' ? [] : [
    ...parts.map((p) => t(`activity.part.${p}`)),
    ...(extra > 0 ? [t('activity.moreEvents', { count: extra })] : []),
  ];

  return (
    <li className="px-4 py-3">
      <div className="flex items-start gap-3">
        <SeverityIcon severity={tone} />
        <div className="min-w-0 flex-1">
          <p className={cn('break-words text-sm text-fg', severity === 'error' && 'font-medium')}>
            {link ? <Link to={link} className="rounded hover:text-accent hover:underline">{headline}</Link> : headline}
            {providerChange && <span className="text-fg-muted"> · {providerChange}</span>}
            {steps.length > 0 && <span className="text-fg-muted"> · {steps.join(', ')}</span>}
            {repeats && <span className="text-fg-muted tabular-nums"> · {t('overview.repeated', { count: entries.length })}</span>}
          </p>
        </div>
        <time dateTime={group.at} title={absTime(group.at)} className="flex-shrink-0 pt-0.5 text-xs text-fg-muted">{formatRelativeTime(group.at)}</time>
        {hasDetails && (
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            aria-label={t('activity.details')}
            title={t('activity.details')}
            className="-my-1 -mr-2 flex h-7 w-7 flex-shrink-0 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg"
          >
            <ChevronRight className={cn('h-4 w-4 transition-transform', open && 'rotate-90')} aria-hidden="true" />
          </button>
        )}
      </div>
      {open && (
        <ul className="ml-8 mt-2 space-y-1.5 border-l border-border pl-3">
          {entries.map((e) => <EntryLine key={e.id} entry={e} name={group.name} onSource={onSource} />)}
        </ul>
      )}
    </li>
  );
}

function SeverityDot({ severity }: { severity: Severity }) {
  return <span aria-hidden="true" className={cn('h-1.5 w-1.5 rounded-full', severity === 'error' ? 'bg-danger' : severity === 'warn' ? 'bg-warning' : 'bg-fg-faint')} />;
}

export default function Activity() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const problems = params.get('result') === 'error';
  const type = params.get('type') ?? '';
  const range = params.get('range') ?? '';
  const entityType = params.get('entity_type') ?? '';
  const entityId = params.get('entity_id') ?? '';
  const q = params.get('q') ?? '';
  const source = params.get('source') ?? '';
  const [search, setSearch] = useState(q);

  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [lastOk, setLastOk] = useState<string | null>(null);
  // How many entries the list shows; "Load more" raises it and the poll refetches that many.
  const [wanted, setWanted] = useState(PAGE);
  // Only the newest request may fill the list: a slow answer to an older filter is dropped.
  const [latest] = useState(latestOnly);
  useTick(30000);

  // One navigation per change: two setParams calls in a row both start from the
  // same URL, so the second would bring back what the first removed.
  const patchParams = useCallback((patch: Record<string, string>) => {
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      for (const [key, value] of Object.entries(patch)) {
        if (value) next.set(key, value); else next.delete(key);
      }
      return next;
    }, { replace: true });
  }, [setParams]);
  const setParam = useCallback((key: string, value: string) => patchParams({ [key]: value }), [patchParams]);

  // Typing filters after a short pause, so each keystroke is not a request.
  useEffect(() => {
    if (search === q) return;
    const id = setTimeout(() => setParam('q', search.trim()), 300);
    return () => clearTimeout(id);
  }, [search, q, setParam]);

  const query = useMemo(() => {
    const p: Record<string, string> = {};
    if (problems) p.result = 'error';
    p.access = type === ACCESS ? 'only' : 'exclude';
    if (entityType) p.entity_type = entityType;
    else if (TYPES[type]) p.entity_type = TYPES[type].join(',');
    if (entityId) p.entity_id = entityId;
    if (q) p.q = q;
    if (source) p.source = source;
    return p;
  }, [problems, type, entityType, entityId, q, source]);

  // A new filter starts from the first page again.
  const queryKey = `${JSON.stringify(query)} ${range}`;
  const [shownKey, setShownKey] = useState(queryKey);
  if (shownKey !== queryKey) {
    setShownKey(queryKey);
    setWanted(PAGE);
    setLoaded(false);
  }

  const fetchLog = useCallback(async () => {
    try {
      // "Last hour" counts from now on every fetch, not from when the filter was chosen.
      const since = sinceFor(range);
      const res = await latest(api.getAuditLog({ ...query, ...(since ? { since } : {}), limit: String(wanted), offset: '0' }));
      // An older orchestrator ignores ?access, so the filter is applied here as well.
      const list = res.entries ?? [];
      // Under "Only problems" a line shows and counts only problem entries,
      // also when an orchestrator sends the info entries around them.
      const kept = type === ACCESS ? list.filter(isAccess) : list.filter((e) => !isAccess(e));
      setEntries(problems ? kept.filter((e) => severityOf(e) !== 'info') : kept);
      setTotal(res.total);
      setError(null);
      setLastOk(new Date().toISOString());
    } catch (err) {
      setError(err);
    } finally {
      setLoaded(true);
    }
  }, [latest, query, range, wanted, type, problems]);
  usePolling(fetchLog, 30000, { topics: ['audit'] });

  const loadingMore = loaded && entries.length < Math.min(wanted, total);

  const groups = useMemo(() => groupActivity(entries), [entries]);
  const filtered = problems || !!type || !!range || !!q || !!entityId || !!source;
  const objectName = entityId ? (entries.find((e) => e.entity_id === entityId && e.entity_name)?.entity_name ?? entityId) : '';

  const clearAll = () => { setSearch(''); setParams(new URLSearchParams(), { replace: true }); };

  return (
    <div className="space-y-5">
      <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('activity.title')}</h1>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          aria-pressed={problems}
          onClick={() => setParam('result', problems ? '' : 'error')}
          className={cn(
            'inline-flex min-h-9 items-center gap-1.5 rounded-lg border px-3 text-sm font-medium transition-colors',
            problems ? 'border-danger-border bg-danger-soft text-danger-fg' : 'border-border bg-surface text-fg-muted hover:text-fg',
          )}
        >
          <CircleAlert className="h-4 w-4" aria-hidden="true" />{t('activity.problemsOnly')}
        </button>
        <Select controlSize="sm" aria-label={t('activity.typeLabel')} value={entityType ? '' : type} onChange={(e) => setParam('type', e.target.value)} className="w-auto">
          <option value="">{t('activity.type.all')}</option>
          {[...Object.keys(TYPES), ACCESS].map((k) => <option key={k} value={k}>{t(`activity.type.${k}`)}</option>)}
        </Select>
        <Select controlSize="sm" aria-label={t('activity.rangeLabel')} value={range} onChange={(e) => setParam('range', e.target.value)} className="w-auto">
          {RANGES.map((r) => <option key={r} value={r}>{t(`activity.range.${r || 'all'}`)}</option>)}
        </Select>
        <div className="relative min-w-0 basis-full sm:flex-1 sm:basis-48">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted" aria-hidden="true" />
          <Input controlSize="sm" type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t('activity.search')} aria-label={t('activity.search')} className="pl-9" />
        </div>
      </div>

      {(entityId || source) && (
        <p className="flex flex-wrap items-center gap-2 text-sm text-fg-muted">
          {entityId && (
            <span className="inline-flex items-center gap-1 rounded-full bg-accent-soft px-2.5 py-0.5 font-medium text-accent">
              {t('activity.only', { name: objectName })}
              <button type="button" onClick={() => patchParams({ entity_id: '', entity_type: '' })} aria-label={t('activity.clearObject')} className="-mr-1 rounded-full p-0.5 hover:bg-accent/10">
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </span>
          )}
          {source && (
            <span className="inline-flex items-center gap-1 rounded-full bg-accent-soft px-2.5 py-0.5 font-medium text-accent">
              {t('activity.bySource.chip', { source: t(`overview.source.${source}`, { defaultValue: source }) })}
              <button type="button" onClick={() => setParam('source', '')} aria-label={t('activity.bySource.clear')} className="-mr-1 rounded-full p-0.5 hover:bg-accent/10">
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </span>
          )}
        </p>
      )}

      {!loaded ? (
        <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>
      ) : error && !lastOk ? (
        <LoadError error={error} onRetry={() => void fetchLog()} what={t('activity.title')} />
      ) : (
        <>
          {error != null && (
            <p role="status" className="text-sm text-fg-muted">
              <LoadErrorText error={error} /> · {t('attention.lastUpdate', { time: formatRelativeTime(lastOk ?? '') })}
            </p>
          )}
          {groups.length === 0 ? (
            <div className="rounded-xl border border-dashed border-border px-6 py-10 text-center text-sm text-fg-muted">
              <p>{filtered ? t('activity.noMatch') : t('activity.empty')}</p>
              {filtered && <button type="button" onClick={clearAll} className={buttonClass('secondary', 'sm', 'mt-3')}>{t('activity.reset')}</button>}
            </div>
          ) : (
            <div className={cn('overflow-hidden rounded-xl border border-border bg-surface shadow-card', error != null && 'opacity-60')}>
              <ul className="divide-y divide-border">
                {groups.map((g) => <ActivityRow key={g.key} group={g} onSource={(src) => setParam('source', src)} />)}
              </ul>
              {entries.length < total && entries.length < MAX && (
                <button
                  type="button"
                  onClick={() => setWanted((w) => Math.min(w + PAGE, MAX))}
                  disabled={loadingMore}
                  className="flex min-h-11 w-full items-center justify-center border-t border-border text-sm font-medium text-accent transition-colors hover:bg-surface-2 disabled:opacity-60"
                >
                  {loadingMore ? t('common.loading') : t('activity.loadMore')}
                </button>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
