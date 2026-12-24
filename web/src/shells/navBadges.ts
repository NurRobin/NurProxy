import { useTranslation } from 'react-i18next';
import { attentionParts, missingSources, useAttention } from '../lib/attention';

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
  // Counts per problem kind, without what this viewer acknowledged.
  const parts = new Map(attentionParts(a).filter((p) => !a.ackedKeys.includes(p.key)).map((p) => [p.key, p] as const));
  const n = (key: string) => parts.get(key)?.count ?? 0;
  const red = (...keys: string[]) => keys.some((k) => parts.get(k)?.severe);
  const join = (parts: (string | false)[]) => parts.filter(Boolean).join(', ');

  if (a.unknown) badges['/'] = { count: '?', tone: 'neutral', label: t('attention.statusUnknown') };
  else if (a.missing.length > 0) badges['/'] = { count: '?', tone: 'neutral', label: `${t('attention.incomplete')} · ${t('attention.notLoaded', { what: missingSources(a, t) })}` };

  const agentKeys = ['agents-offline', 'proxy-down', 'tunnel-down', 'agent-errors', 'agent-problems', 'cant-apply', 'stream-down', 'ipv6-only', 'agents-limited'];
  const agentCount = agentKeys.reduce((sum, k) => sum + n(k), 0) + a.pendingAgents;
  if (agentCount > 0) {
    badges['/agents'] = {
      count: agentCount,
      tone: red(...agentKeys) ? 'danger' : 'warning',
      label: join([
        n('agents-offline') > 0 && t('attention.agentsOffline', { count: a.agentsOffline }),
        n('proxy-down') > 0 && t('attention.proxyDown', { count: a.agentsProxyDown }),
        n('tunnel-down') > 0 && t('attention.tunnelDown', { count: a.agentsTunnelDown }),
        n('agent-errors') > 0 && t('attention.agentErrors', { count: a.agentErrors }),
        n('agent-problems') > 0 && t('attention.agentsWithIssues', { count: a.agentsWithIssues }),
        n('cant-apply') > 0 && t('attention.cantApply', { count: a.agentsCantApply }),
        n('stream-down') > 0 && t('agentConnection.attention', { count: a.agentsStreamDown }),
        n('ipv6-only') > 0 && t('anchorFamilies.attention', { count: a.agentsIPv6Only }),
        n('agents-limited') > 0 && t('attention.agentsDegraded', { count: a.agentsDegraded }),
        a.pendingAgents > 0 && t('overview.awaiting', { count: a.pendingAgents }),
      ]),
    };
  }

  const domainCount = n('domain-errors') + n('domains-limited');
  if (domainCount > 0) {
    badges['/domains'] = {
      count: domainCount,
      tone: n('domain-errors') > 0 ? 'danger' : 'warning',
      label: join([
        n('domain-errors') > 0 && t('attention.domainErrors', { count: a.domainErrors }),
        n('domains-limited') > 0 && t('attention.domainDegraded', { count: a.domainDegraded }),
      ]),
    };
  }

  const serverCount = n('backends-down') + n('discovery');
  if (serverCount > 0) {
    badges['/servers'] = {
      count: serverCount,
      tone: n('backends-down') > 0 ? 'danger' : 'warning',
      label: join([
        n('backends-down') > 0 && [t('attention.backendsDown', { count: a.backendsDown }), a.backendDownDomains > 0 && t('servers.domainCount', { count: a.backendDownDomains })].filter(Boolean).join(' · '),
        n('discovery') > 0 && t('attention.discoveryFailing', { count: a.discoveryFailing }),
      ]),
    };
  }

  // The same number the Certificates page shows under "Problems" (+ the CA and
  // what expires soon, each named in the label).
  const certCount = n('certs') + n('certs-expiring') + n('ca');
  if (certCount > 0) {
    badges['/certificates'] = {
      count: certCount,
      tone: red('certs', 'ca') ? 'danger' : 'warning',
      label: join([
        n('ca') > 0 && t('attention.caUnreachable'),
        n('certs') > 0 && t('attention.certProblems', { count: a.certProblems }),
        n('certs-expiring') > 0 && t('attention.certsExpiring', { count: a.certsExpiring }),
      ]),
    };
  }

  const configCount = n('drifted') + n('apply-failed');
  if (configCount > 0) {
    badges['/config'] = {
      count: configCount,
      tone: n('apply-failed') > 0 ? 'danger' : 'warning',
      label: join([
        n('apply-failed') > 0 && t('attention.applyFailed', { count: a.applyFailed }),
        n('drifted') > 0 && t('attention.drifted', { count: a.drifted }),
      ]),
    };
  }

  // Problems, not records: two failing DNS cleanups are one thing to fix.
  const settingsCount = n('acme-email') + n('dns-cleanup') + n('notifications');
  if (settingsCount > 0) {
    badges['/settings'] = {
      count: settingsCount,
      tone: 'warning',
      label: join([
        n('acme-email') > 0 && t('attention.noAcmeEmail'),
        n('dns-cleanup') > 0 && t('attention.dnsCleanupFailing', { count: a.dnsCleanupFailing }),
        n('notifications') > 0 && t('attention.notifyFailing'),
      ]),
    };
  }
  return badges;
}
