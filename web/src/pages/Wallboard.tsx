import { useState, useCallback, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { CloudOff } from 'lucide-react';
import { api } from '../lib/api';
import type { Agent, Domain } from '../lib/types';
import { formatRelativeTime } from '../lib/utils';
import { usePolling } from '../lib/usePolling';
import { agentHealth, healthMeta, type AgentHealth } from '../lib/status';
import { cn } from '../lib/cn';

const count = (arr: { status: string }[], s: string) => arr.filter((x) => x.status === s).length;

// Problems first, so a wall of healthy agents never pushes the one that matters off screen.
const HEALTH_ORDER: Record<AgentHealth, number> = { error: 0, offline: 1, degraded: 2, pending: 3, online: 4 };

/** Re-renders every `ms` so relative times ("12s ago") keep moving between polls. */
function useTick(ms: number) {
  const [, setN] = useState(0);
  useEffect(() => {
    const id = setInterval(() => setN((n) => n + 1), ms);
    return () => clearInterval(id);
  }, [ms]);
}

export default function Wallboard() {
  const { t } = useTranslation();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [lastOk, setLastOk] = useState<string | null>(null);
  const [failing, setFailing] = useState(false);

  const fetchData = useCallback(async () => {
    try {
      const [a, d] = await Promise.all([api.listAgents(), api.listDomains()]);
      setAgents(a); setDomains(d);
      setLastOk(new Date().toISOString());
      setFailing(false);
    } catch {
      // Keep the last good data on screen but never present it as current:
      // a board that reads "all normal" while the API is down is worse than none.
      setFailing(true);
    } finally {
      setLoaded(true);
    }
  }, []);

  usePolling(fetchData, 30000);
  useTick(5000);

  if (!loaded) return <div className="flex h-[60vh] items-center justify-center text-fg-muted">{t('wallboard.loading')}</div>;

  const health = agents.map(agentHealth);
  const online = health.filter((h) => h === 'online' || h === 'degraded').length;
  const errs = count(agents, 'error') + count(domains, 'error');
  const offline = count(agents, 'offline');
  const degraded = health.filter((h) => h === 'degraded').length;
  const attention = errs + offline + degraded;
  const healthy = attention === 0 && agents.length > 0;
  const active = count(domains, 'active');

  const sorted = agents
    .map((a, i) => ({ a, h: health[i] }))
    .sort((x, y) => HEALTH_ORDER[x.h] - HEALTH_ORDER[y.h] || x.a.name.localeCompare(y.a.name));

  let banner: { tone: string; dot: string; title: string };
  if (failing) {
    banner = { tone: 'border-danger-border bg-danger-soft', dot: 'bg-danger', title: t('wallboard.unreachable') };
  } else if (agents.length === 0) {
    banner = { tone: 'border-border bg-surface', dot: 'bg-fg-faint', title: t('wallboard.noAgents') };
  } else if (healthy) {
    banner = { tone: 'border-success-border bg-success-soft', dot: 'bg-success', title: t('wallboard.allNormal') };
  } else {
    banner = { tone: 'border-danger-border bg-danger-soft', dot: 'bg-danger animate-pulse', title: t('wallboard.attention', { count: attention }) };
  }

  return (
    <div className="space-y-5">
      <div className={cn('flex flex-wrap items-center gap-x-4 gap-y-2 rounded-2xl border p-5', banner.tone)}>
        {failing ? <CloudOff className="h-6 w-6 flex-shrink-0 text-danger-fg" aria-hidden="true" /> : <span className={cn('h-4 w-4 flex-shrink-0 rounded-full', banner.dot)} />}
        <div className="min-w-0 flex-1" role={failing ? 'alert' : 'status'}>
          <p className="font-display text-2xl font-bold tracking-tight text-fg">{banner.title}</p>
          <p className="text-sm text-fg-muted">
            {failing
              ? (lastOk ? t('wallboard.unreachableSince', { time: formatRelativeTime(lastOk) }) : t('wallboard.unreachableNever'))
              : t('wallboard.summaryOnline', { online, agents: agents.length, active, domains: domains.length })}
          </p>
        </div>
        {lastOk && !failing && (
          <p className="text-xs text-fg-muted">{t('wallboard.updated', { time: formatRelativeTime(lastOk) })}</p>
        )}
      </div>

      {/* Dimmed while the data is stale, so nobody reads old tiles as live; hidden if nothing ever loaded. */}
      {lastOk && <div className={cn('grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4', failing && 'opacity-60 grayscale')}>
        {/* Aggregate tile first, so it stays in the same spot however many agents follow. */}
        <div className="rounded-2xl border border-border bg-surface p-5 shadow-card">
          <p className="text-lg font-semibold text-fg">{t('wallboard.domains')}</p>
          <p className="mt-0.5 text-xs text-fg-muted">{t('counts.domains', { count: domains.length })}</p>
          <p className="mt-4 font-display text-3xl font-bold tabular-nums tracking-tight text-fg">
            {active}<span className="text-lg font-medium text-fg-muted">{t('wallboard.ofActive', { total: domains.length })}</span>
          </p>
          <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-sm text-fg-muted">
            {count(domains, 'pending') > 0 && <span className="text-warning-fg">{t('wallboard.pending', { count: count(domains, 'pending') })}</span>}
            {count(domains, 'error') > 0 && <span className="text-danger-fg">{t('wallboard.error', { count: count(domains, 'error') })}</span>}
            {count(domains, 'deleting') > 0 && <span>{t('wallboard.deleting', { count: count(domains, 'deleting') })}</span>}
          </div>
        </div>

        {sorted.map(({ a, h }) => {
          const m = healthMeta(h);
          return (
            <div key={a.id} className={cn('rounded-2xl border bg-surface p-5 shadow-card', h === 'online' ? 'border-border' : h === 'error' ? 'border-danger-border' : h === 'offline' ? 'border-border-strong' : 'border-warning-border')}>
              <div className="flex items-center gap-2.5">
                <span className={cn('h-3 w-3 flex-shrink-0 rounded-full', m.dot, m.pulse && 'animate-pulse')} />
                <p className="min-w-0 truncate text-lg font-semibold text-fg">{a.name}</p>
              </div>
              <p className="mt-0.5 truncate pl-5.5 font-mono text-xs text-fg-muted">{a.fqdn}</p>
              <p className={cn('mt-4 font-display text-3xl font-bold tracking-tight', m.text)}>{t(`wallboard.health.${h}`)}</p>
              <p className="mt-1 text-sm text-fg-muted">
                {t('wallboard.lastSeen', { time: a.last_seen ? formatRelativeTime(a.last_seen) : t('time.neverLower') })}
                {a.public_ip && <> · <span className="font-mono text-xs">{a.public_ip}</span></>}
              </p>
            </div>
          );
        })}
      </div>}
    </div>
  );
}
