import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { Link } from 'react-router-dom';
import { Bell, BellOff, RotateCw } from 'lucide-react';
import { acknowledge as acknowledgeProblem, missingSources, refreshAttention, unacknowledge, type Attention } from '../lib/attention';
import { cn } from '../lib/cn';
import { statusMeta, agentHealth, healthMeta, isKnownStatus } from '../lib/status';
import type { Agent } from '../lib/types';

export default function StatusBadge({ status, degraded = false }: { status: string; degraded?: boolean }) {
  const { t } = useTranslation();
  const m = statusMeta(status);
  // A status this build has no label for is shown as-is, never relabelled.
  const label = isKnownStatus(status) ? t(`status.${status}`) : t('status.unknown', { status });
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ${m.badge}`}>
        <span className={`h-1.5 w-1.5 rounded-full ${m.dot} ${m.pulse ? 'animate-pulse' : ''}`} />
        {label}
      </span>
      {/* Degraded is orthogonal to status: the agent is connected (e.g. adopted)
          but constrained — shown as a separate warning chip, never overriding the
          status itself. */}
      {degraded && status !== 'degraded' && (
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-full bg-warning-soft px-2.5 py-0.5 text-xs font-medium text-warning-fg">
          <span className="h-1.5 w-1.5 rounded-full bg-warning" />
          {t('status.degraded')}
        </span>
      )}
    </span>
  );
}

const HEALTH_BADGE = {
  online: 'bg-success-soft text-success-fg',
  degraded: 'bg-warning-soft text-warning-fg',
  pending: 'bg-warning-soft text-warning-fg',
  error: 'bg-danger-soft text-danger-fg',
  offline: 'bg-danger-soft text-danger-fg',
} as const;

const HEALTH_LABEL = {
  online: 'status.online',
  degraded: 'status.degraded',
  pending: 'status.pending',
  error: 'status.error',
  offline: 'status.offline',
} as const;

/**
 * Operational state of an agent (online / limited / offline / ...). Use this
 * where people scan for problems; "adopted" is the enrolment state and reads
 * the same on every healthy agent.
 */
export function AgentHealthBadge({ agent }: { agent: Agent }) {
  const { t } = useTranslation();
  const health = agentHealth(agent);
  const m = healthMeta(health);
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ${HEALTH_BADGE[health]}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${m.dot} ${m.pulse ? 'animate-pulse' : ''}`} />
      {t(HEALTH_LABEL[health])}
    </span>
  );
}

// The border keeps a chip visible on a banner of its own tone (wallboard).
const CHIP_TONE = {
  danger: 'border-danger-border bg-danger-soft text-danger-fg',
  warning: 'border-warning-border bg-warning-soft text-warning-fg',
  acked: 'border-border bg-surface-2 text-fg-muted',
} as const;

const CHIP_SIZE = {
  md: 'min-h-9 px-3 py-1.5 text-sm',
  lg: 'min-h-11 px-4 py-2 text-base',
} as const;

type Chip = { key: string; count: number; to: string; tone: 'danger' | 'warning'; label: string };

/** One chip per kind of problem, worst first, each with the page where it is fixed. Keys are attentionParts keys. */
function attentionChipList(a: Attention, t: TFunction): Chip[] {
  const chips: Chip[] = [];
  const agentLink = (id: string | undefined, fallback: string) => (id ? `/agents?agent=${encodeURIComponent(id)}` : fallback);
  const add = (key: string, count: number, to: string, tone: Chip['tone'], label: string) => { if (count > 0) chips.push({ key, count, to, tone, label }); };
  add('ca', a.caUnreachable ? 1 : 0, '/certificates', 'danger', t('attention.caUnreachable'));
  const offline = t('attention.agentsOffline', { count: a.agentsOffline });
  add('agents-offline', a.agentsOffline, agentLink(a.offlineAgentId, '/agents?status=offline'), 'danger',
    a.affectedDomains ? `${offline} · ${t('attention.affected', { count: a.affectedDomains })}` : offline);
  const stopped = t('attention.proxyDown', { count: a.agentsProxyDown });
  add('proxy-down', a.agentsProxyDown, agentLink(a.proxyDownAgentId, '/agents?status=error'), 'danger',
    a.proxyDownDomains ? `${stopped} · ${t('attention.affected', { count: a.proxyDownDomains })}` : stopped);
  const tunnels = t('attention.tunnelDown', { count: a.agentsTunnelDown });
  add('tunnel-down', a.agentsTunnelDown, agentLink(a.tunnelDownAgentId, '/agents?status=error'), 'danger',
    a.tunnelDownDomains ? `${tunnels} · ${t('attention.affected', { count: a.tunnelDownDomains })}` : tunnels);
  add('domain-errors', a.domainErrors, '/domains?status=error', 'danger', t('attention.domainErrors', { count: a.domainErrors }));
  add('agent-errors', a.agentErrors, '/agents?status=error', 'danger', t('attention.agentErrors', { count: a.agentErrors }));
  // Only open findings: land on the agent's recovery section, not its header.
  add('agent-problems', a.agentsWithIssues, a.issueAgentId ? `${agentLink(a.issueAgentId, '')}#agent-recovery` : '/agents?status=error', 'danger',
    a.agentsWithIssues === 1 ? t('attention.issues', { count: a.issues }) : t('attention.agentsWithIssues', { count: a.agentsWithIssues }));
  add('certs', a.certProblems, '/certificates?filter=problems', a.certsBroken > 0 ? 'danger' : 'warning', t('attention.certProblems', { count: a.certProblems }));
  add('apply-failed', a.applyFailed, a.applyFailedId ? `/config?artifact=${encodeURIComponent(a.applyFailedId)}` : '/config', 'danger', t('attention.applyFailed', { count: a.applyFailed }));
  const backends = t('attention.backendsDown', { count: a.backendsDown });
  add('backends-down', a.backendsDown, '/servers?status=unreachable', 'danger',
    a.backendDownDomains ? `${backends} · ${t('servers.domainCount', { count: a.backendDownDomains })}` : backends);
  add('cant-apply', a.agentsCantApply, agentLink(a.cantApplyAgentId, '/agents?status=degraded'), 'warning', t('attention.cantApply', { count: a.agentsCantApply }));
  add('stream-down', a.agentsStreamDown, agentLink(a.streamDownAgentId, '/agents'), 'warning', t('agentConnection.attention', { count: a.agentsStreamDown }));
  add('ipv6-only', a.agentsIPv6Only, agentLink(a.ipv6OnlyAgentId, '/agents'), 'warning',
    a.ipv6OnlyDomains ? `${t('anchorFamilies.attention', { count: a.agentsIPv6Only })} · ${t('servers.domainCount', { count: a.ipv6OnlyDomains })}` : t('anchorFamilies.attention', { count: a.agentsIPv6Only }));
  add('acme-email', a.noAcmeEmail ? 1 : 0, '/settings#tls', 'warning', t('attention.noAcmeEmail'));
  add('certs-expiring', a.certsExpiring, '/certificates?filter=expiring', 'warning', t('attention.certsExpiring', { count: a.certsExpiring }));
  add('domains-limited', a.domainDegraded, '/domains?status=degraded', 'warning', t('attention.domainDegraded', { count: a.domainDegraded }));
  add('agents-limited', a.agentsDegraded, '/agents?status=degraded', 'warning', t('attention.agentsDegraded', { count: a.agentsDegraded }));
  add('drifted', a.drifted, '/config?drift=1', 'warning', t('attention.drifted', { count: a.drifted }));
  add('dns-cleanup', a.dnsCleanupFailing > 0 ? 1 : 0, '/settings#system', 'warning', t('attention.dnsCleanupFailing', { count: a.dnsCleanupFailing }));
  add('discovery', a.discoveryFailing, '/servers', 'warning', t('attention.discoveryFailing', { count: a.discoveryFailing }));
  add('notifications', a.notifyFailing ? 1 : 0, '/settings#notifications', 'warning', t('attention.notifyFailing'));
  return chips;
}

/**
 * One link per kind of problem, worst first, each opening the filtered list
 * where it can be fixed. Domain and agent problems stay separate chips so the
 * link always lands on the right page. With `acknowledge`, each chip can be
 * acknowledged for 24 h by this viewer: it stays listed, greyed, and leaves
 * the headline, the badges and the tab title.
 */
export function AttentionChips({ attention: a, dim = false, size = 'md', acknowledge = false }: { attention: Attention; dim?: boolean; size?: keyof typeof CHIP_SIZE; acknowledge?: boolean }) {
  const { t } = useTranslation();
  const chips = attentionChipList(a, t);
  // While the whole poll fails the surface already says "status unknown" and offers the retry.
  const notLoaded = a.unknown ? '' : missingSources(a, t);
  if (chips.length === 0 && !notLoaded) return null;
  return (
    <ul className={cn('flex flex-wrap gap-2', dim && 'opacity-60')}>
      {notLoaded && (
        <li className="inline-flex">
          <button
            type="button"
            onClick={() => void refreshAttention()}
            title={t('common.retry')}
            className={cn('inline-flex items-center gap-2 rounded-lg border text-left font-medium hover:brightness-105', CHIP_SIZE[size], CHIP_TONE.acked)}
          >
            <span>{t('attention.notLoaded', { what: notLoaded })}</span>
            <RotateCw className="h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" />
            <span className="sr-only">{t('common.retry')}</span>
          </button>
        </li>
      )}
      {chips.map((c) => {
        const isAcked = a.ackedKeys.includes(c.key);
        return (
          <li key={c.key} className="inline-flex">
            <Link
              to={c.to}
              className={cn(
                'inline-flex items-center border font-medium transition-[filter] hover:brightness-105',
                acknowledge ? 'rounded-l-lg' : 'rounded-lg',
                CHIP_SIZE[size], CHIP_TONE[isAcked ? 'acked' : c.tone],
              )}
            >
              {c.label}<span aria-hidden="true">&nbsp;→</span>
            </Link>
            {acknowledge && (
              <button
                type="button"
                onClick={() => (isAcked ? unacknowledge(c.key) : acknowledgeProblem(c.key))}
                title={isAcked ? t('attention.ackUndo') : t('attention.ack')}
                aria-label={`${isAcked ? t('attention.ackUndo') : t('attention.ack')}: ${c.label}`}
                className={cn('inline-flex min-h-9 w-9 items-center justify-center rounded-r-lg border border-l-0 hover:brightness-105', CHIP_TONE[isAcked ? 'acked' : c.tone])}
              >
                {isAcked ? <Bell className="h-3.5 w-3.5" aria-hidden="true" /> : <BellOff className="h-3.5 w-3.5" aria-hidden="true" />}
              </button>
            )}
          </li>
        );
      })}
    </ul>
  );
}
