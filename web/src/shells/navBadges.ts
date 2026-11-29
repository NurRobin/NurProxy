import { useTranslation } from 'react-i18next';
import { useAttention } from '../lib/attention';

export interface NavBadgeInfo {
  count: number | '?';
  tone: 'danger' | 'warning' | 'neutral';
  /** Spoken / tooltip text naming what the number counts. */
  label: string;
}

/**
 * Nav badges keyed by route: only things that need a look, from the shared
 * attention counts. While the status is unknown, the Overview entry carries a
 * "?" so every shell shows it on every page.
 */
export function useNavBadges(): Record<string, NavBadgeInfo> {
  const { t } = useTranslation();
  const { attention: a } = useAttention();
  const badges: Record<string, NavBadgeInfo> = {};
  const join = (parts: (string | false)[]) => parts.filter(Boolean).join(', ');

  if (a.unknown) badges['/'] = { count: '?', tone: 'neutral', label: t('attention.statusUnknown') };

  const agentCount = a.agentsOffline + a.agentsProxyDown + a.agentErrors + a.agentsWithIssues + a.agentsDegraded + a.pendingAgents;
  if (agentCount > 0) {
    badges['/agents'] = {
      count: agentCount,
      tone: a.agentsOffline + a.agentsProxyDown + a.agentErrors + a.agentsWithIssues > 0 ? 'danger' : 'warning',
      label: join([
        a.agentsOffline > 0 && t('attention.agentsOffline', { count: a.agentsOffline }),
        a.agentsProxyDown > 0 && t('attention.proxyDown', { count: a.agentsProxyDown }),
        a.agentErrors > 0 && t('attention.agentErrors', { count: a.agentErrors }),
        a.agentsWithIssues > 0 && t('attention.agentsWithIssues', { count: a.agentsWithIssues }),
        a.agentsDegraded > 0 && t('attention.agentsDegraded', { count: a.agentsDegraded }),
        a.pendingAgents > 0 && t('overview.awaiting', { count: a.pendingAgents }),
      ]),
    };
  }

  const domainCount = a.domainErrors + a.domainDegraded;
  if (domainCount > 0) {
    badges['/domains'] = {
      count: domainCount,
      tone: a.domainErrors > 0 ? 'danger' : 'warning',
      label: join([
        a.domainErrors > 0 && t('attention.domainErrors', { count: a.domainErrors }),
        a.domainDegraded > 0 && t('attention.domainDegraded', { count: a.domainDegraded }),
      ]),
    };
  }

  const certCount = a.certsFailing + a.certsExpiring + (a.caUnreachable ? 1 : 0);
  if (certCount > 0) {
    badges['/certificates'] = {
      count: certCount,
      tone: a.certsFailing > 0 || a.caUnreachable ? 'danger' : 'warning',
      label: join([
        a.caUnreachable && t('attention.caUnreachable'),
        a.certsFailing > 0 && t('attention.certsFailing', { count: a.certsFailing }),
        a.certsExpiring > 0 && t('attention.certsExpiring', { count: a.certsExpiring }),
      ]),
    };
  }

  const configCount = a.drifted + a.applyFailed;
  if (configCount > 0) {
    badges['/config'] = {
      count: configCount,
      tone: a.applyFailed > 0 ? 'danger' : 'warning',
      label: join([
        a.applyFailed > 0 && t('attention.applyFailed', { count: a.applyFailed }),
        a.drifted > 0 && t('attention.drifted', { count: a.drifted }),
      ]),
    };
  }

  const settingsCount = (a.noAcmeEmail ? 1 : 0) + a.dnsCleanupFailing;
  if (settingsCount > 0) {
    badges['/settings'] = {
      count: settingsCount,
      tone: 'warning',
      label: join([
        a.noAcmeEmail && t('attention.noAcmeEmail'),
        a.dnsCleanupFailing > 0 && t('attention.dnsCleanupFailing', { count: a.dnsCleanupFailing }),
      ]),
    };
  }
  return badges;
}
