import { useTranslation } from 'react-i18next';
import type { Agent } from '../lib/types';
import { agentProblem, proxyDown } from '../lib/recovery-ui';
import { cn } from '../lib/cn';
import { cannotApply, tunnelDown } from '../lib/status';

const TONE_BADGE = { ok: 'bg-success-soft text-success-fg', warning: 'bg-warning-soft text-warning-fg', danger: 'bg-danger-soft text-danger-fg' } as const;
const TONE_DOT = { ok: 'bg-success', warning: 'bg-warning', danger: 'bg-danger' } as const;

/**
 * The one word for an agent's state, coloured like its dot in the agent list:
 * offline, "Proxy stopped", "Tunnel down" and open issues red, limited and pending yellow.
 * The agent list, its detail and the Overview cards all use it, so a state has
 * the same name everywhere.
 */
export function AgentStateBadge({ agent, className }: { agent: Agent; className?: string }) {
  const { t } = useTranslation();
  const p = agentProblem(agent);
  let tone: 'ok' | 'warning' | 'danger' = 'ok';
  let label = t('status.online');
  if (agent.status === 'pending') { tone = 'warning'; label = t('status.pending'); }
  else if (p === 'offline') { tone = 'danger'; label = t('status.offline'); }
  else if (p === 'error') {
    tone = 'danger';
    label = proxyDown(agent) ? t('agents.state.proxyDown') : tunnelDown(agent) ? t('attention.tunnelDownShort') : agent.status === 'error' ? t('status.error') : t('agents.state.issues');
  }
  else if (p === 'degraded') { tone = 'warning'; label = cannotApply(agent) ? t('attention.cantApplyShort') : t('status.degraded'); }
  return (
    <span className={cn('inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium', TONE_BADGE[tone], className)}>
      <span className={cn('h-1.5 w-1.5 rounded-full', TONE_DOT[tone], agent.status === 'pending' && 'animate-pulse')} aria-hidden="true" />
      {label}
    </span>
  );
}

export default AgentStateBadge;
