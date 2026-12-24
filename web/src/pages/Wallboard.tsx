import { useTranslation } from 'react-i18next';
import { CloudOff } from 'lucide-react';
import { formatRelativeTime } from '../lib/utils';
import { useTick } from '../lib/usePolling';
import { useAttention, servingServer } from '../lib/attention';
import { agentHealth, cannotApply, proxyDown, tunnelDown, domainBackend, domainServing, effectiveDomainStatus, healthMeta, type AgentHealth } from '../lib/status';
import { approveLink, pendingName } from '../lib/recovery-ui';
import { cn } from '../lib/cn';
import { AttentionChips } from '../components/StatusBadge';
import { LoadErrorText } from '../components/LoadError';
import { Link } from 'react-router-dom';
import { buttonClass } from '../components/button-styles';

const count = (arr: { status: string }[], s: string) => arr.filter((x) => x.status === s).length;

// Problems first, so a wall of healthy agents never pushes the one that matters off screen.
const HEALTH_ORDER: Record<AgentHealth, number> = { error: 0, offline: 1, degraded: 2, pending: 3, online: 4 };

export default function Wallboard() {
  const { t } = useTranslation();
  const { agents, domains: stored, serverAgent, servers, attention: a, loaded, lastOk, failing, error } = useAttention();
  useTick(5000);

  if (!loaded) return <div className="flex h-[60vh] items-center justify-center text-fg-muted">{t('wallboard.loading')}</div>;

  const health = agents.map(agentHealth);
  const online = health.filter((h) => h === 'online' || h === 'degraded').length;
  // A missing source or an acknowledged problem is not "all normal", even with nothing else open.
  const incomplete = a.total === 0 && a.missing.length > 0;
  const onlyAcked = a.total === 0 && !incomplete && a.acknowledged > 0;
  const healthy = a.total === 0 && !a.notSetUp && !incomplete && !onlyAcked;
  const pendingAgent = a.pendingAgentId ? agents.find((x) => x.id === a.pendingAgentId) : undefined;
  // What each domain shows: a domain on a down agent is "not served", however its own status reads.
  const byId = new Map(agents.map((x) => [x.id, x]));
  const serverById = new Map(servers.map((x) => [x.id, x]));
  const domains = stored.map((d) => ({ ...d, status: effectiveDomainStatus(d, domainServing(d, (sid) => byId.get(serverAgent[sid] ?? '')), domainBackend(d, (sid) => serverById.get(sid))) }));
  // Served, only edits do not arrive: still counted as active.
  const active = count(domains, 'active') + count(domains, 'not_applied');
  // Domains each agent that cannot serve was carrying: what is actually down right now.
  const serving = new Map<string, number>();
  for (const d of stored) {
    const owner = serverAgent[servingServer(d)];
    if (owner && d.status !== 'deleting') serving.set(owner, (serving.get(owner) ?? 0) + 1);
  }
  const severe = a.severe;

  const sorted = agents
    .map((agent, i) => ({ agent, h: health[i] }))
    .sort((x, y) => HEALTH_ORDER[x.h] - HEALTH_ORDER[y.h] || x.agent.name.localeCompare(y.agent.name));

  let banner: { tone: string; dot: string; title: string };
  if (failing) {
    banner = { tone: 'border-border-strong bg-surface-2', dot: 'bg-fg-faint', title: t('attention.statusUnknown') };
  } else if (a.notSetUp) {
    banner = { tone: 'border-border bg-surface', dot: 'bg-fg-faint', title: t('attention.notSetUp') };
  } else if (incomplete) {
    banner = { tone: 'border-border-strong bg-surface-2', dot: 'bg-fg-faint', title: t('attention.incomplete') };
  } else if (onlyAcked) {
    banner = { tone: 'border-warning-border bg-warning-soft', dot: 'bg-warning', title: t('overview.onlyAcked', { count: a.acknowledged }) };
  } else if (healthy) {
    banner = { tone: 'border-success-border bg-success-soft', dot: 'bg-success', title: t('wallboard.allNormal') };
  } else if (severe) {
    banner = { tone: 'border-danger-border bg-danger-soft', dot: 'bg-danger animate-pulse', title: t('wallboard.attention', { count: a.total }) };
  } else {
    banner = { tone: 'border-warning-border bg-warning-soft', dot: 'bg-warning', title: t('wallboard.attention', { count: a.total }) };
  }

  return (
    <div className="space-y-5">
      <div className={cn('flex flex-wrap items-center gap-x-4 gap-y-2 rounded-2xl border p-5', banner.tone)}>
        {failing ? <CloudOff className="h-6 w-6 flex-shrink-0 text-fg-muted" aria-hidden="true" /> : <span className={cn('h-4 w-4 flex-shrink-0 rounded-full', banner.dot)} />}
        <div className="min-w-0 flex-1" role={failing ? 'alert' : 'status'}>
          <p className="font-display text-2xl font-bold tracking-tight text-fg">{banner.title}</p>
          <p className="text-sm text-fg-muted">
            {failing
              ? <><LoadErrorText error={error} /> · {lastOk ? t('attention.lastUpdate', { time: formatRelativeTime(lastOk) }) : t('attention.noData')}</>
              : a.notSetUp ? (a.pendingAgents > 0 ? t('overview.waitingApproval', { count: a.pendingAgents }) : t('overview.noAgentsBody'))
              // Domains are counted once, in their tile below.
              : t('wallboard.summaryAgents', { online, count: agents.length })}
          </p>
        </div>
        {!failing && a.notSetUp && (
          pendingAgent ? <Link to={approveLink(pendingAgent.id)} className={buttonClass('primary')}>{t('overview.approveAgent', { name: pendingName(pendingAgent) })}</Link>
            : a.pendingAgents > 0 ? <Link to="/agents" className={buttonClass('primary')}>{t('overview.reviewPending', { count: a.pendingAgents })}</Link>
              : <Link to="/agents?add=1" className={buttonClass('primary')}>{t('overview.connectAgent')}</Link>
        )}
        {lastOk && !failing && !a.notSetUp && (
          <p className="text-xs text-fg-muted">{t('wallboard.updated', { time: formatRelativeTime(lastOk) })}</p>
        )}
        {(a.total > 0 || a.acknowledged > 0 || (!failing && a.missing.length > 0)) && (
          <div className="basis-full sm:pl-8"><AttentionChips attention={a} dim={failing} size="lg" acknowledge={!failing} /></div>
        )}
      </div>

      {/* Dimmed while the data is stale, so nobody reads old tiles as live; hidden if nothing ever loaded. */}
      {lastOk && <div className={cn('grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4', failing && 'opacity-60 grayscale')}>
        {/* Aggregate tile first, so it stays in the same spot however many agents follow. */}
        <div className="rounded-2xl border border-border bg-surface p-5 shadow-card">
          <p className="text-lg font-semibold text-fg">{t('wallboard.domains')}</p>
          <p className="mt-4 font-display text-3xl font-bold tabular-nums tracking-tight text-fg">
            {active}<span className="text-lg font-medium text-fg-muted">{t('wallboard.ofActive', { total: domains.length })}</span>
          </p>
          <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-sm text-fg-muted">
            {count(domains, 'pending') > 0 && <span className="text-warning-fg">{t('wallboard.pending', { count: count(domains, 'pending') })}</span>}
            {count(domains, 'not_served') > 0 && <span className="text-danger-fg">{t('wallboard.notServed', { count: count(domains, 'not_served') })}</span>}
            {count(domains, 'error') > 0 && <span className="text-danger-fg">{t('wallboard.error', { count: count(domains, 'error') })}</span>}
            {count(domains, 'degraded') > 0 && <span className="text-warning-fg">{t('wallboard.limited', { count: count(domains, 'degraded') })}</span>}
            {count(domains, 'not_applied') > 0 && <span className="text-warning-fg">{t('wallboard.notApplied', { count: count(domains, 'not_applied') })}</span>}
            {count(domains, 'deleting') > 0 && <span>{t('wallboard.deleting', { count: count(domains, 'deleting') })}</span>}
          </div>
        </div>

        {sorted.map(({ agent, h }) => {
          const m = healthMeta(h);
          const down = h === 'offline' || h === 'error' ? (serving.get(agent.id) ?? 0) : 0;
          return (
            <div key={agent.id} className={cn('rounded-2xl border bg-surface p-5 shadow-card', h === 'online' ? 'border-border' : h === 'error' || h === 'offline' ? 'border-danger-border' : 'border-warning-border')}>
              <div className="flex items-center gap-2.5">
                <span className={cn('h-3 w-3 flex-shrink-0 rounded-full', m.dot, m.pulse && 'animate-pulse')} />
                <p className="min-w-0 truncate text-lg font-semibold text-fg">{agent.name}</p>
              </div>
              <p className="mt-0.5 truncate pl-5.5 font-mono text-xs text-fg-muted">{agent.fqdn}</p>
              <p className={cn('mt-4 font-display text-3xl font-bold tracking-tight', m.text)}>{proxyDown(agent) ? t('wallboard.proxyDown') : tunnelDown(agent) ? t('attention.tunnelDownShort') : cannotApply(agent) ? t('attention.cantApplyShort') : t(`wallboard.health.${h}`)}</p>
              {down > 0 && <p className="mt-1 text-sm font-medium text-danger-fg">{t('attention.affected', { count: down })}</p>}
              <p className="mt-1 text-sm text-fg-muted">
                {t('wallboard.lastSeen', { time: agent.last_seen ? formatRelativeTime(agent.last_seen) : t('time.neverLower') })}
                {agent.public_ip && <> · <span className="font-mono text-xs">{agent.public_ip}</span></>}
              </p>
            </div>
          );
        })}
      </div>}
    </div>
  );
}
