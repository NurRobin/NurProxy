import { useState, useCallback, useMemo } from 'react';
import i18n from '../lib/i18n';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { BellOff, CircleCheck, CircleHelp, CloudOff, Plug, TriangleAlert } from 'lucide-react';
import { api } from '../lib/api';
import { usePolling, useTick } from '../lib/usePolling';
import { useAttention, refreshAttention, openProblemRefs } from '../lib/attention';
import type { Agent, AuditLogEntry } from '../lib/types';
import { groupActivity, pinProblems, type ActivityGroup } from '../lib/activity';
import { approveLink, pendingName, problemRank } from '../lib/recovery-ui';
import { upgradeActive } from '../lib/upgrade';
import { ActivityRow } from './Activity';
import { LoadErrorText } from '../components/LoadError';
import { formatRelativeTime, formatVersion } from '../lib/utils';
import { cn } from '../lib/cn';
import { buttonClass } from '../components/button-styles';
import { AttentionChips } from '../components/StatusBadge';
import { AgentStateBadge } from '../components/AgentStateBadge';

function seen(date?: string) {
  return date ? formatRelativeTime(date) : i18n.t('time.never');
}

const sectionLabel = 'mb-3 text-xs font-semibold uppercase tracking-wider text-fg-muted';

// Enough entries for five grouped lines (a domain delete alone writes four or five).
const ACTIVITY_FETCH = '60';

// From this many agents on, healthy ones fold into one line so problems stay on top.
const FOLD_AGENTS_FROM = 8;

/** Needs a look on the overview: anything but a healthy or merely outdated agent. */
function needsLook(a: Agent): boolean {
  return a.status === 'pending' || problemRank(a) < 4;
}

/** The version is noise while every agent runs the orchestrator's; show it only when it differs or changes. */
function versionWorthShowing(a: Agent): boolean {
  return a.version_status === 'outdated' || a.version_status === 'ahead' || upgradeActive(a.upgrade);
}

export default function Overview() {
  const { t } = useTranslation();
  const { agents, loaded, lastOk, failing, attention } = useAttention();
  const [auditLog, setAuditLog] = useState<AuditLogEntry[]>([]);
  const [showAllAgents, setShowAllAgents] = useState(false);

  const fetchLog = useCallback(async () => {
    try {
      const log = await api.getAuditLog({ limit: ACTIVITY_FETCH });
      setAuditLog(log.entries ?? []);
    } catch { /* the health summary already reports an unreachable orchestrator */ }
  }, []);

  usePolling(fetchLog, 30000, { topics: ['audit'] });

  if (!loaded) {
    return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('overview.title')}</h1>
        {/* Without an approved agent a domain has nowhere to go: the setup step leads, this follows. */}
        <Link to="/domains?new=1" className={buttonClass(attention.notSetUp ? 'secondary' : 'primary')}>{t('overview.newDomain')}</Link>
      </div>

      <HealthSummary />

      {/* Nothing ever loaded: the summary says why. No agents: the summary is the empty state. */}
      {lastOk && agents.length > 0 && (
        <AgentCards agents={agents} dim={failing} showAll={showAllAgents} onShowAll={() => setShowAllAgents(true)} />
      )}

      {auditLog.length > 0 && <ActivityPreview entries={auditLog} />}
    </div>
  );
}

/**
 * Agents as cards, problems first. A larger fleet shows only the agents that
 * need a look and folds the healthy rest into one "N healthy · show all" line.
 */
function AgentCards({ agents, dim, showAll, onShowAll }: { agents: Agent[]; dim: boolean; showAll: boolean; onShowAll: () => void }) {
  const { t } = useTranslation();
  const sorted = [...agents].sort((x, y) => Number(needsLook(y)) - Number(needsLook(x)) || problemRank(x) - problemRank(y) || x.name.localeCompare(y.name));
  const fold = !showAll && agents.length >= FOLD_AGENTS_FROM;
  const shown = fold ? sorted.filter(needsLook) : sorted;
  const hidden = agents.length - shown.length;
  return (
    <section className={cn(dim && 'opacity-60')}>
      <h2 className={sectionLabel}>{t('overview.agents')}</h2>
      {shown.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {shown.map((agent) => (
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
                <AgentStateBadge agent={agent} />
              </div>
              <p className="mt-3 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs text-fg-muted">
                <span className="whitespace-nowrap">{t('overview.seen', { time: seen(agent.last_seen) })}</span>
                {agent.version && versionWorthShowing(agent) && <span className="whitespace-nowrap"><span aria-hidden="true">· </span><span className="font-mono">{formatVersion(agent.version)}</span></span>}
                {agent.public_ip && <span className="whitespace-nowrap"><span aria-hidden="true">· </span><span className="font-mono">{agent.public_ip}</span></span>}
              </p>
            </Link>
          ))}
        </div>
      )}
      {fold && hidden > 0 && (
        <p className={cn('flex flex-wrap items-center gap-x-2 text-sm text-fg-muted', shown.length > 0 && 'mt-3')}>
          <span className="inline-flex items-center gap-1.5"><span className="h-1.5 w-1.5 rounded-full bg-success" aria-hidden="true" />{t('overview.healthyAgents', { count: hidden })}</span>
          <span aria-hidden="true">·</span>
          <button type="button" onClick={onShowAll} className="font-medium text-accent hover:underline">{t('overview.showAllAgents')}</button>
        </p>
      )}
    </section>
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
    const pendingAgent = a.pendingAgentId ? agents.find((x) => x.id === a.pendingAgentId) : undefined;
    const action = pendingAgent
      ? { to: approveLink(pendingAgent.id), label: t('overview.approveAgent', { name: pendingName(pendingAgent) }) }
      : a.pendingAgents > 0
        ? { to: '/agents', label: t('overview.reviewPending', { count: a.pendingAgents }) }
        : { to: '/agents?add=1', label: t('overview.connectAgent') };
    return (
      <section className="rounded-xl border border-border bg-surface p-4 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
          <div className="flex min-w-0 items-center gap-3" role="status">
            <span className="flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-full bg-surface-2 text-fg-muted">
              <Plug className="h-5 w-5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <p className="font-medium text-fg">{t('attention.notSetUp')}</p>
              <p className="text-sm text-fg-muted">{a.pendingAgents > 0 ? t('overview.waitingApproval', { count: a.pendingAgents }) : t('overview.noAgentsBody')}</p>
            </div>
          </div>
          <Link to={action.to} className={buttonClass('primary', 'sm')}>{action.label}</Link>
        </div>
      </section>
    );
  }

  const pendingOne = a.pendingAgentId ? agents.find((x) => x.id === a.pendingAgentId) : undefined;
  const quiet = !failing && a.total === 0;
  // A source that did not load may hide a problem: no open problem is then not "all normal".
  const incomplete = quiet && a.missing.length > 0;
  // Only acknowledged problems left: quiet, but not "all normal".
  const onlyAcked = quiet && !incomplete && a.acknowledged > 0;
  const healthy = quiet && !incomplete;
  // Acknowledged is amber, not neutral: the problem is still there.
  const tone = failing || incomplete ? 'bg-surface-2 text-fg-muted' : onlyAcked ? 'bg-warning-soft text-warning-fg' : healthy ? 'bg-success-soft text-success-fg' : a.severe ? 'bg-danger-soft text-danger-fg' : 'bg-warning-soft text-warning-fg';
  const Icon = failing ? CloudOff : incomplete ? CircleHelp : onlyAcked ? BellOff : healthy ? CircleCheck : TriangleAlert;

  return (
    <section className="rounded-xl border border-border bg-surface p-4 shadow-card">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
        <div className="flex min-w-0 items-center gap-3" role="status">
          <span className={cn('flex h-9 w-9 flex-shrink-0 items-center justify-center rounded-full', tone)}>
            <Icon className="h-5 w-5" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <p className="font-medium text-fg">
              {failing ? t('attention.statusUnknown') : incomplete ? t('attention.incomplete') : onlyAcked ? t('overview.onlyAcked', { count: a.acknowledged }) : healthy ? t('overview.allNormal') : t('overview.attention', { count: a.total })}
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
            <Link to={a.pendingAgentId ? approveLink(a.pendingAgentId) : '/agents'} className="inline-flex min-h-9 items-center rounded-lg bg-warning-soft px-3 py-1.5 text-sm font-medium text-warning-fg hover:brightness-105">
              {pendingOne ? t('overview.approveAgent', { name: pendingName(pendingOne) }) : t('overview.reviewPending', { count: a.pendingAgents })}
            </Link>
          )}
          <AttentionChips attention={a} dim={failing} acknowledge={!failing} />
        </div>
      </div>
    </section>
  );
}

// ---- recent activity ----

// Grouped lines on the Overview; everything else is one click away on /activity.
const ACTIVITY_PREVIEW = 5;

// Looking at something is not news: these stay on /activity.
const READ_ONLY_ACTIONS = new Set(['log_tail_start', 'log_tail_stop', 'discovery_run', 'webhook_test']);

/**
 * The preview's lines: the latest problem event of every object that still has
 * an open problem (from the live attention state, so an unrelated later event
 * never hides it), then everything else, newest first.
 */
function previewGroups(groups: ActivityGroup[], open: Set<string>, max: number): ActivityGroup[] {
  const isOpen = (g: ActivityGroup) => g.severity !== 'info' && g.entries.some((e) => open.has(`${e.entity_type}:${e.entity_id}`));
  return pinProblems(groups, isOpen, max);
}

function ActivityPreview({ entries }: { entries: AuditLogEntry[] }) {
  const { t } = useTranslation();
  const snap = useAttention();
  const { agents, domains, artifacts, serverAgent, certificates, diagnostics, servers } = snap;
  const open = useMemo(
    () => openProblemRefs({ agents, domains, artifacts, serverAgent, certificates, diagnostics, servers }),
    [agents, domains, artifacts, serverAgent, certificates, diagnostics, servers],
  );
  const groups = previewGroups(groupActivity(entries.filter((e) => !READ_ONLY_ACTIONS.has(e.action))), open, ACTIVITY_PREVIEW);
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
