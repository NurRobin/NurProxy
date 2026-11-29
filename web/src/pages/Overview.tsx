import { useState, useCallback } from 'react';
import i18n from '../lib/i18n';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { CircleCheck, TriangleAlert } from 'lucide-react';
import { api } from '../lib/api';
import { usePolling } from '../lib/usePolling';
import type { Agent, Domain, AuditLogEntry } from '../lib/types';
import { formatRelativeTime } from '../lib/utils';
import { isDegraded } from '../lib/status';
import { cn } from '../lib/cn';
import { buttonClass } from '../components/button-styles';
import { AgentHealthBadge } from '../components/StatusBadge';
import EmptyState from '../components/EmptyState';

function seen(date?: string) {
  return date ? formatRelativeTime(date) : i18n.t('time.never');
}

/** The API already reports versions as "v0.5.1"; only add the prefix when it is missing. */
function formatVersion(v: string) {
  return /^v\d/i.test(v) ? v : `v${v}`;
}

const sectionLabel = 'mb-3 text-xs font-semibold uppercase tracking-wider text-fg-muted';

// How many activity rows show before "show more"; the log itself loads a few dozen.
const ACTIVITY_PREVIEW = 6;
const ACTIVITY_FETCH = '30';

export default function Overview() {
  const { t } = useTranslation();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [auditLog, setAuditLog] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [updatedAt, setUpdatedAt] = useState<string | null>(null);
  const [stale, setStale] = useState(false);

  const fetchData = useCallback(async () => {
    try {
      const [a, d, log] = await Promise.all([
        api.listAgents(),
        api.listDomains(),
        api.getAuditLog({ limit: ACTIVITY_FETCH }),
      ]);
      setAgents(a);
      setDomains(d);
      setAuditLog(log.entries ?? []);
      setUpdatedAt(new Date().toISOString());
      setStale(false);
    } catch {
      setStale(true); // surface the outage instead of showing stale data as fresh
    } finally {
      setLoading(false);
    }
  }, []);

  usePolling(fetchData, 30000);

  if (loading) {
    return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('overview.title')}</h1>
          <p className="mt-1 text-sm text-fg-muted">
            {updatedAt && !stale ? t('overview.updated', { time: seen(updatedAt) }) : t('overview.glance')}
            {stale && <span className="text-danger-fg"> · {t('overview.staleNote')}</span>}
          </p>
        </div>
        <Link to="/domains" className={buttonClass('primary')}>{t('overview.newDomain')}</Link>
      </div>

      <HealthSummary agents={agents} domains={domains} />

      {/* Agents */}
      {agents.length === 0 ? (
        <EmptyState
          title={t('overview.noAgents')}
          description={t('overview.noAgentsBody')}
          action={<Link to="/agents" className={buttonClass('primary')}>{t('overview.connectAgent')}</Link>}
        />
      ) : (
        <section>
          <h2 className={sectionLabel}>{t('overview.agents')}</h2>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {agents.map((agent) => (
              <Link
                key={agent.id}
                to={`/agents?agent=${agent.id}`}
                className="group rounded-xl border border-border bg-surface p-4 shadow-card transition-colors hover:border-border-strong"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="truncate font-medium text-fg">{agent.name}</p>
                    <p className="truncate text-sm text-fg-muted">{agent.fqdn}</p>
                  </div>
                  <AgentHealthBadge agent={agent} />
                </div>
                <p className="mt-3 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs text-fg-muted">
                  <span className="whitespace-nowrap">{t('overview.seen', { time: seen(agent.last_seen) })}</span>
                  {agent.version && <span className="whitespace-nowrap"><span aria-hidden="true">· </span><span className="font-mono">{formatVersion(agent.version)}</span></span>}
                  {agent.public_ip && <span className="whitespace-nowrap"><span aria-hidden="true">· </span><span className="font-mono">{agent.public_ip}</span></span>}
                </p>
              </Link>
            ))}
          </div>
        </section>
      )}

      {auditLog.length > 0 && <ActivityFeed entries={auditLog} agents={agents} />}
    </div>
  );
}

/**
 * One-panel health summary: a headline (all normal / N need attention) plus
 * links to whatever needs a look. Shared by the Classic overview and the
 * Workbench topology so both shells surface the same warnings.
 */
export function HealthSummary({ agents, domains }: { agents: Agent[]; domains: Domain[] }) {
  const { t } = useTranslation();
  const count = (arr: { status: string }[], s: string) => arr.filter((x) => x.status === s).length;
  const errors = count(agents, 'error') + count(domains, 'error');
  const offline = count(agents, 'offline');
  const pendingAgents = count(agents, 'pending');
  // A degraded agent is connected (status adopted) but reporting an operational
  // error or a failed §12 permission self-test — e.g. existing-mode nginx it
  // can't reload. Status alone misses these. isDegraded already excludes
  // offline/error agents, so offline is not double-counted.
  const degraded = agents.filter(isDegraded).length;
  const problemCount = errors + offline + degraded;
  const healthy = problemCount === 0;

  const chip = 'inline-flex min-h-9 items-center rounded-lg px-3 py-1.5 text-sm font-medium';

  return (
    <section className="rounded-xl border border-border bg-surface p-4 shadow-card">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
        <div className="flex items-center gap-3">
          <span className={cn('flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-full', healthy ? 'bg-success-soft text-success-fg' : 'bg-warning-soft text-warning-fg')}>
            {healthy ? <CircleCheck className="h-5 w-5" /> : <TriangleAlert className="h-5 w-5" />}
          </span>
          <div>
            <p className="font-medium text-fg">
              {healthy ? t('overview.allNormal') : t('overview.attention', { count: problemCount })}
            </p>
            <p className="text-sm text-fg-muted">
              {t('overview.summary', { agents: t('counts.agents', { count: agents.length }), domains: t('counts.domains', { count: domains.length }) })}
              {pendingAgents > 0 && <> · {t('overview.awaiting', { count: pendingAgents })}</>}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          {errors > 0 && (
            <Link to="/domains" className={cn(chip, 'bg-danger-soft text-danger-fg hover:brightness-105')}>
              {t('overview.errorsLink', { count: errors })}
            </Link>
          )}
          {degraded > 0 && (
            <Link to="/agents" className={cn(chip, 'bg-warning-soft text-warning-fg hover:brightness-105')}>
              {t('overview.degradedLink', { count: degraded })}
            </Link>
          )}
          {offline > 0 && (
            <Link to="/agents" className={cn(chip, 'bg-surface-2 text-fg-muted hover:text-fg')}>
              {t('overview.offlineLink', { count: offline })}
            </Link>
          )}
          {pendingAgents > 0 && (
            <Link to="/agents" className={cn(chip, 'bg-warning-soft text-warning-fg hover:brightness-105')}>
              {t('overview.reviewPending', { count: pendingAgents })}
            </Link>
          )}
        </div>
      </div>
    </section>
  );
}

// ---- recent activity ----

interface ActivityRow { entry: AuditLogEntry; repeat: number }

/** Folds runs of identical events (e.g. the same agent reporting the same proxy state) into one row. */
function groupRuns(entries: AuditLogEntry[]): ActivityRow[] {
  const rows: ActivityRow[] = [];
  for (const e of entries) {
    const prev = rows[rows.length - 1];
    if (prev && prev.entry.action === e.action && prev.entry.entity_type === e.entity_type
      && prev.entry.entity_id === e.entity_id && (prev.entry.details ?? '') === (e.details ?? '')) {
      prev.repeat++;
    } else {
      rows.push({ entry: e, repeat: 1 });
    }
  }
  return rows;
}

/** "a_record_created" → "A record created", for events without a translation. */
function humanize(key: string) {
  const s = key.replace(/_/g, ' ').trim();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function ActivityFeed({ entries, agents }: { entries: AuditLogEntry[]; agents: Agent[] }) {
  const { t } = useTranslation();
  const [expanded, setExpanded] = useState(false);
  const rows = groupRuns(entries);
  const visible = expanded ? rows : rows.slice(0, ACTIVITY_PREVIEW);
  const hidden = rows.length - ACTIVITY_PREVIEW;

  const subject = (e: AuditLogEntry) => {
    if (e.entity_type === 'agent') {
      const a = agents.find((x) => x.id === e.entity_id);
      if (a) return a.name;
    }
    return t(`overview.entity.${e.entity_type}`, { defaultValue: humanize(e.entity_type) });
  };

  return (
    <section>
      <h2 className={sectionLabel}>{t('overview.recentActivity')}</h2>
      <div className="overflow-hidden rounded-xl border border-border bg-surface shadow-card">
        <ul className="divide-y divide-border">
          {visible.map(({ entry, repeat }) => (
            <li key={entry.id} className="flex items-start gap-3 px-4 py-3">
              {entry.source ? <SourceBadge source={entry.source} /> : <span className="w-16 flex-shrink-0" />}
              <div className="min-w-0 flex-1">
                <p className="text-sm text-fg">
                  <span className="font-medium">{t(`overview.event.${entry.action}`, { defaultValue: humanize(entry.action) })}</span>
                  <span className="text-fg-muted"> · {subject(entry)}</span>
                  {repeat > 1 && <span className="ml-1.5 rounded bg-surface-2 px-1.5 py-0.5 text-xs font-medium tabular-nums text-fg-muted">{t('overview.repeated', { count: repeat })}</span>}
                </p>
                {entry.details && (
                  <p className="mt-0.5 truncate text-xs text-fg-muted" title={entry.details}>{entry.details}</p>
                )}
              </div>
              <time dateTime={entry.created_at} className="flex-shrink-0 pt-0.5 text-xs text-fg-muted">{seen(entry.created_at)}</time>
            </li>
          ))}
        </ul>
        {hidden > 0 && (
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            aria-expanded={expanded}
            className="flex min-h-11 w-full items-center justify-center border-t border-border text-sm font-medium text-accent transition-colors hover:bg-surface-2"
          >
            {expanded ? t('overview.showLess') : t('overview.showMore', { count: hidden })}
          </button>
        )}
      </div>
    </section>
  );
}

// Source chips stay neutral so color keeps meaning "state"; only simulated
// (dry-run) events borrow the banner's amber. Fixed width keeps the text column straight.
const SOURCE_STYLES: Record<string, string> = {
  dryrun: 'bg-warning-soft text-warning-fg',
};

function SourceBadge({ source }: { source: string }) {
  const { t } = useTranslation();
  const cls = SOURCE_STYLES[source] ?? 'bg-surface-2 text-fg-muted';
  return (
    <span className={cn('mt-px inline-flex w-16 flex-shrink-0 justify-center truncate rounded px-1 py-0.5 text-[11px] font-semibold', cls)}>
      {t(`overview.source.${source}`, { defaultValue: source })}
    </span>
  );
}
