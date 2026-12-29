import type { Agent } from './types';

/** Which address records an agent's anchor gets: A and AAAA, A only, AAAA only. */
export type AnchorFamilies = 'both' | 'v4' | 'v6';

/** The agent's families; an orchestrator that predates the field publishes both. */
export function anchorFamilies(agent: Pick<Agent, 'anchor_families'>): AnchorFamilies {
  return agent.anchor_families ?? 'both';
}

/**
 * The anchor is (or, once an address is reported, will be) reachable over
 * IPv6 only: the families are v6, or they allow both and the agent reports an
 * IPv6 but no IPv4. Visitors without IPv6 then cannot reach its domains.
 * Pending agents have no anchor yet, and a tunnel edge has none at all.
 */
export function anchorIPv6Only(agent: Pick<Agent, 'status' | 'anchor_families' | 'public_ip' | 'public_ip6'> & { dns_mode?: string }): boolean {
  if (agent.status === 'pending' || agent.dns_mode === 'tunnel') return false;
  const families = anchorFamilies(agent);
  if (families === 'v6') return true;
  return families === 'both' && !agent.public_ip && !!agent.public_ip6;
}
