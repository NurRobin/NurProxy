import { useState, useCallback } from 'react';
import i18n from '../lib/i18n';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { CircleCheck, CloudOff, Plug, TriangleAlert } from 'lucide-react';
import { api } from '../lib/api';
import { usePolling, useTick } from '../lib/usePolling';
import { useAttention, refreshAttention } from '../lib/attention';
import type { AuditLogEntry } from '../lib/types';
import { groupActivity, overviewGroups } from '../lib/activity';
import { ActivityRow } from './Activity';
import { LoadErrorText } from '../components/LoadError';
import { formatRelativeTime, formatVersion } from '../lib/utils';
import { cn } from '../lib/cn';
import { buttonClass } from '../components/button-styles';
import { AgentHealthBadge, AttentionChips } from '../components/StatusBadge';

function seen(date?: string) {
  return date ? formatRelativeTime(date) : i18n.t('time.never');
}

const sectionLabel = 'mb-3 text-xs font-semibold uppercase tracking-wider text-fg-muted';

// Enough entries for five grouped lines (a domain delete alone writes four or five).
const ACTIVITY_FETCH = '60';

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

      {/* Nothing ever loaded: the summary says why. No agents: the summary is the empty state. */}
      {lastOk && agents.length > 0 && (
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
      )}

      {auditLog.length > 0 && <ActivityPreview entries={auditLog} />}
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
  const { agents, domains, attention: a, loaded, lastOk, failing, error } = useAttention();
  useTick(failing ? 5000 : 30000);
  if (!loaded || (hideWhenEmpty && !failing && agents.length === 0)) return null;

  // Nothing to be healthy about yet: say so, with the one thing to do.
  if (!failing && a.notSetUp) {
    return (
      <section className="rounded-xl border border-border bg-surface p-4 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
          <div className="flex min-w-0 items-center gap-3" role="status">
            <span className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-full bg-surface-2 text-fg-muted">
              <Plug className="h-5 w-5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <p className="font-medium text-fg">{t('attention.notSetUp')}</p>
              <p className="text-sm text-fg-muted">{t('overview.noAgentsBody')}</p>
            </div>
          </div>
          <Link to="/agents?add=1" className={buttonClass('primary', 'sm')}>{t('overview.connectAgent')}</Link>
        </div>
      </section>
    );
  }

  const healthy = !failing && a.total === 0;
  const tone = failing ? 'bg-surface-2 text-fg-muted' : healthy ? 'bg-success-soft text-success-fg' : a.severe ? 'bg-danger-soft text-danger-fg' : 'bg-warning-soft text-warning-fg';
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
                ? <><LoadErrorText error={error} /> · {lastOk ? t('attention.lastUpdate', { time: formatRelativeTime(lastOk) }) : t('attention.noData')}</>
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

// Grouped lines on the Overview; everything else is one click away on /activity.
const ACTIVITY_PREVIEW = 5;

function ActivityPreview({ entries }: { entries: AuditLogEntry[] }) {
  const { t } = useTranslation();
  const groups = overviewGroups(groupActivity(entries), ACTIVITY_PREVIEW);
  if (groups.length === 0) return null;
  return (
    <section>
      <div className="mb-3 flex items-baseline justify-between gap-3">
        <h2 className={cn(sectionLabel, 'mb-0')}>{t('overview.recentActivity')}</h2>
        <Link to="/activity" className="text-sm font-medium text-accent hover:underline">{t('activity.all')}</Link>
      </div>
      <div className="overflow-hidden rounded-xl border border-border bg-surface shadow-card">
        <ul className="divide-y divide-border">
          {groups.map((g) => <ActivityRow key={g.key} group={g} />)}
        </ul>
      </div>
    </section>
  );
}
