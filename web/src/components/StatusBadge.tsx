import { useTranslation } from 'react-i18next';
import { statusMeta, agentHealth, healthMeta } from '../lib/status';
import type { Agent } from '../lib/types';

const KNOWN = ['active', 'adopted', 'pending', 'error', 'offline', 'deleting'];

export default function StatusBadge({ status, degraded = false }: { status: string; degraded?: boolean }) {
  const { t } = useTranslation();
  const m = statusMeta(status);
  const key = KNOWN.includes(status) ? status : 'offline';
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium ${m.badge}`}>
        <span className={`h-1.5 w-1.5 rounded-full ${m.dot} ${m.pulse ? 'animate-pulse' : ''}`} />
        {t(`status.${key}`)}
      </span>
      {/* Degraded is orthogonal to status: the agent is connected (e.g. adopted)
          but constrained — shown as a separate warning chip, never overriding the
          status itself. */}
      {degraded && (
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
  offline: 'bg-surface-2 text-fg-muted',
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
