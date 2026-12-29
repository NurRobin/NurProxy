import type { Agent } from './types';
import { dnsModeKey } from './tunnel.ts';

/** The rows the topology inspector shows for an agent. */
export function agentRows(t: (key: string) => string, agent: Agent, lastSeen: string, servers: number): [string, string][] {
  return [
    [t('topology.rowFqdn'), agent.fqdn], [t('agents.dnsMode'), t(dnsModeKey(agent.dns_mode))], [t('agents.ip'), agent.public_ip || '—'],
    [t('agents.version'), agent.version || '—'], [t('agents.lastSeen'), lastSeen], [t('nav.servers'), String(servers)],
  ];
}
