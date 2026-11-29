import { useState, useCallback } from 'react';
import i18n from '../lib/i18n';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { CircleCheck, CloudOff, TriangleAlert } from 'lucide-react';
import { api } from '../lib/api';
import { usePolling, useTick } from '../lib/usePolling';
import { useAttention, refreshAttention } from '../lib/attention';
import type { Agent, AuditLogEntry } from '../lib/types';
import { formatRelativeTime, formatVersion } from '../lib/utils';
import { cn } from '../lib/cn';
import { buttonClass } from '../components/button-styles';
import { AgentHealthBadge, AttentionChips } from '../components/StatusBadge';
import EmptyState from '../components/EmptyState';

function seen(date?: string) {
  return date ? formatRelativeTime(date) : i18n.t('time.never');
}

const sectionLabel = 'mb-3 text-xs font-semibold uppercase tracking-wider text-fg-muted';

// How many activity rows show before "show more"; the log itself loads a few dozen.
const ACTIVITY_PREVIEW = 6;
const ACTIVITY_FETCH = '30';

export default function Overview() {
  const { t } = useTranslation();
  const { agents, loaded, lastOk, failing } = useAttention();
  const [auditLog, setAuditLog] = useState<AuditLogEntry[]>([]);

  const fetchLog = useCallback(async () => {
    try {
      const log = await api.getAuditLog({ limit: ACTIVITY_FETCH });
      setAuditLog(log.entries ?? []);
    } catch { /* the health summary already reports an unreachable orchestrator */ }
  }, []);

  usePolling(fetchLog, 30000);

  if (!loaded) {
    return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('overview.title')}</h1>
        <Link to="/domains" className={buttonClass('primary')}>{t('overview.newDomain')}</Link>
      </div>

      <HealthSummary />

      {/* Nothing ever loaded: the summary says why; an empty "connect an agent" state would lie. */}
      {lastOk && (agents.length === 0 ? (
        <EmptyState
          title={t('overview.noAgents')}
          description={t('overview.noAgentsBody')}
          action={<Link to="/agents" className={buttonClass('primary')}>{t('overview.connectAgent')}</Link>}
        />
      ) : (
        <section className={cn(failing && 'opacity-60')}>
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
      ))}

      {auditLog.length > 0 && <ActivityFeed entries={auditLog} agents={agents} />}
    </div>
  );
}

/**
 * One-panel health summary: a headline (all normal / N need attention /
 * status unknown) plus links to whatever needs a look. Reads the shared
 * attention store, so Classic, Workbench and Spreadsheet show the same counts
 * as the nav badges and the tab title.
 */
export function HealthSummary({ hideWhenEmpty = false }: { hideWhenEmpty?: boolean }) {
  const { t } = useTranslation();
  const { agents, domains, attention: a, loaded, lastOk, failing } = useAttention();
  useTick(failing ? 5000 : 30000);
  if (!loaded || (hideWhenEmpty && !failing && agents.length === 0)) return null;

  const healthy = !failing && a.total === 0;
  const severe = a.domainErrors + a.agentsOffline + a.agentErrors + a.applyFailed > 0;
  const tone = failing ? 'bg-surface-2 text-fg-muted' : healthy ? 'bg-success-soft text-success-fg' : severe ? 'bg-danger-soft text-danger-fg' : 'bg-warning-soft text-warning-fg';
  const Icon = failing ? CloudOff : healthy ? CircleCheck : TriangleAlert;

  return (
    <section className="rounded-xl border border-border bg-surface p-4 shadow-card">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
        <div className="flex min-w-0 items-center gap-3" role="status">
          <span className={cn('flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-full', tone)}>
            <Icon className="h-5 w-5" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <p className="font-medium text-fg">
              {failing ? t('attention.statusUnknown') : healthy ? t('overview.allNormal') : t('overview.attention', { count: a.total })}
            </p>
            <p className="text-sm text-fg-muted">
              {failing
                ? (lastOk ? t('attention.lastUpdate', { time: formatRelativeTime(lastOk) }) : t('attention.noData'))
                : <>
                    {t('overview.summary', { agents: t('counts.agents', { count: agents.length }), domains: t('counts.domains', { count: domains.length }) })}
                    {lastOk && <> · {t('overview.updated', { time: formatRelativeTime(lastOk) })}</>}
                  </>}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {failing && (
            <button type="button" onClick={() => void refreshAttention()} className={buttonClass('secondary', 'sm')}>{t('common.retry')}</button>
          )}
          {!failing && a.pendingAgents > 0 && (
            <Link to="/agents" className="inline-flex min-h-9 items-center rounded-lg bg-warning-soft px-3 py-1.5 text-sm font-medium text-warning-fg hover:brightness-105">
              {t('overview.reviewPending', { count: a.pendingAgents })}
            </Link>
          )}
          <AttentionChips attention={a} dim={failing} />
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
