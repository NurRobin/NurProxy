import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { Link } from 'react-router-dom';
import type { Attention } from '../lib/attention';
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
} as const;

const CHIP_SIZE = {
  md: 'min-h-9 px-3 py-1.5 text-sm',
  lg: 'min-h-11 px-4 py-2 text-base',
} as const;

/** One chip per kind of problem, worst first, each with the page where it is fixed. */
function attentionChipList(a: Attention, t: TFunction) {
  const chips: { key: string; to: string; tone: keyof typeof CHIP_TONE; label: string }[] = [];
  const agentLink = (id: string | undefined, fallback: string) => (id ? `/agents?agent=${encodeURIComponent(id)}` : fallback);
  if (a.caUnreachable) chips.push({ key: 'ca', to: '/certificates', tone: 'danger', label: t('attention.caUnreachable') });
  if (a.agentsOffline) {
    const label = t('attention.agentsOffline', { count: a.agentsOffline });
    chips.push({ key: 'ao', to: agentLink(a.offlineAgentId, '/agents?status=offline'), tone: 'danger', label: a.affectedDomains ? `${label} · ${t('attention.affected', { count: a.affectedDomains })}` : label });
  }
  if (a.agentsProxyDown) {
    const label = t('attention.proxyDown', { count: a.agentsProxyDown });
    chips.push({ key: 'pd', to: agentLink(a.proxyDownAgentId, '/agents?status=error'), tone: 'danger', label: a.proxyDownDomains ? `${label} · ${t('attention.affected', { count: a.proxyDownDomains })}` : label });
  }
  if (a.domainErrors) chips.push({ key: 'de', to: '/domains?status=error', tone: 'danger', label: t('attention.domainErrors', { count: a.domainErrors }) });
  if (a.agentErrors) chips.push({ key: 'ae', to: '/agents?status=error', tone: 'danger', label: t('attention.agentErrors', { count: a.agentErrors }) });
  if (a.agentsWithIssues) {
    chips.push({
      key: 'ai',
      // Only open findings: land on the agent's recovery section, not its header.
      to: a.issueAgentId ? `${agentLink(a.issueAgentId, '')}#agent-recovery` : '/agents?status=error',
      tone: 'danger',
      label: a.agentsWithIssues === 1 ? t('attention.issues', { count: a.issues }) : t('attention.agentsWithIssues', { count: a.agentsWithIssues }),
    });
  }
  if (a.certsFailing) {
    // Expired ones are not "failed" issuances; once they count, the chip names the whole group.
    const label = a.certsExpired > 0 ? t('attention.certProblems', { count: a.certsFailing }) : t('attention.certsFailing', { count: a.certsFailing });
    chips.push({ key: 'cf', to: '/certificates?filter=problems', tone: 'danger', label });
  }
  if (a.applyFailed) chips.push({ key: 'af', to: a.applyFailedId ? `/config?artifact=${encodeURIComponent(a.applyFailedId)}` : '/config', tone: 'danger', label: t('attention.applyFailed', { count: a.applyFailed }) });
  if (a.noAcmeEmail) chips.push({ key: 'em', to: '/settings#tls', tone: 'warning', label: t('attention.noAcmeEmail') });
  if (a.certsExpiring) chips.push({ key: 'ce', to: '/certificates?filter=expiring', tone: 'warning', label: t('attention.certsExpiring', { count: a.certsExpiring }) });
  if (a.domainDegraded) chips.push({ key: 'dd', to: '/domains?status=degraded', tone: 'warning', label: t('attention.domainDegraded', { count: a.domainDegraded }) });
  if (a.agentsDegraded) chips.push({ key: 'ad', to: '/agents?status=degraded', tone: 'warning', label: t('attention.agentsDegraded', { count: a.agentsDegraded }) });
  if (a.drifted) chips.push({ key: 'dr', to: '/config?drift=1', tone: 'warning', label: t('attention.drifted', { count: a.drifted }) });
  if (a.dnsCleanupFailing) chips.push({ key: 'dc', to: '/settings#system', tone: 'warning', label: t('attention.dnsCleanupFailing', { count: a.dnsCleanupFailing }) });
  return chips;
}

/**
 * One link per kind of problem, worst first, each opening the filtered list
 * where it can be fixed. Domain and agent problems stay separate chips so the
 * link always lands on the right page.
 */
export function AttentionChips({ attention: a, dim = false, size = 'md' }: { attention: Attention; dim?: boolean; size?: keyof typeof CHIP_SIZE }) {
  const { t } = useTranslation();
  const chips = attentionChipList(a, t);
  if (chips.length === 0) return null;
  return (
    <ul className={cn('flex flex-wrap gap-2', dim && 'opacity-60')}>
      {chips.map((c) => (
        <li key={c.key}>
          <Link to={c.to} className={cn('inline-flex items-center rounded-lg border font-medium transition-[filter] hover:brightness-105', CHIP_SIZE[size], CHIP_TONE[c.tone])}>
            {c.label}<span aria-hidden="true">&nbsp;→</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}
