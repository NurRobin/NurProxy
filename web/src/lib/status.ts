/**
 * Single source of truth for entity status presentation (badge + topology dot).
 * Keeps StatusBadge and the topology node dots from drifting apart.
 */
export type Status = 'active' | 'adopted' | 'pending' | 'error' | 'offline' | 'deleting' | 'degraded';

export interface StatusMeta {
  label: string;
  /** badge background + foreground classes */
  badge: string;
  /** solid dot background class */
  dot: string;
  /** whether the dot should pulse (transient states) */
  pulse: boolean;
}

const META: Record<Status, StatusMeta> = {
  active:   { label: 'Active',   badge: 'bg-success-soft text-success-fg', dot: 'bg-success',  pulse: false },
  adopted:  { label: 'Adopted',  badge: 'bg-success-soft text-success-fg', dot: 'bg-success',  pulse: false },
  pending:  { label: 'Pending',  badge: 'bg-warning-soft text-warning-fg', dot: 'bg-warning',  pulse: true },
  error:    { label: 'Error',    badge: 'bg-danger-soft text-danger-fg',   dot: 'bg-danger',   pulse: false },
  // Offline means "not serving": it reads as a fault, not as a quiet grey.
  offline:  { label: 'Offline',  badge: 'bg-danger-soft text-danger-fg',   dot: 'bg-danger',   pulse: false },
  deleting: { label: 'Deleting', badge: 'bg-info-soft text-info-fg',       dot: 'bg-info',     pulse: true },
  // Domain serves, but with options dropped (e.g. plain HTTP until a cert exists).
  degraded: { label: 'Limited',  badge: 'bg-warning-soft text-warning-fg', dot: 'bg-warning',  pulse: false },
};

// A status this build does not know yet: neutral, never "Offline" or green.
const UNKNOWN: StatusMeta = { label: 'Unknown', badge: 'bg-surface-2 text-fg-muted', dot: 'bg-fg-faint', pulse: false };

export function isKnownStatus(status: string): status is Status {
  return Object.prototype.hasOwnProperty.call(META, status);
}

export function statusMeta(status: string): StatusMeta {
  return isKnownStatus(status) ? META[status] : UNKNOWN;
}

/**
 * isDegraded reports whether an agent is connected but not fully healthy: it has
 * an operational error, or its §12 permission self-test failed (e.g. existing-mode
 * nginx it can read+write but cannot reload). This is orthogonal to status —
 * a degraded agent is still 'adopted' — so the UI shows it alongside the status
 * badge rather than overriding it. Reading/serving keeps working; only pushing
 * changes live is constrained.
 */
export function isDegraded(agent: {
  status?: string;
  last_error?: string;
  proxy_permissions?: { checked?: boolean; ok?: boolean };
}): boolean {
  if (agent.status === 'offline' || agent.status === 'error') return false; // own state
  if (agent.last_error) return true;
  const p = agent.proxy_permissions;
  return !!(p?.checked && !p.ok);
}

/**
 * Operational health of an agent, as an operator reads it: is it serving right
 * now? Lifecycle states like "adopted" say nothing about that, so boards and
 * graph dots show this instead of the raw status.
 */
export type AgentHealth = 'online' | 'degraded' | 'offline' | 'error' | 'pending';

export function agentHealth(agent: Parameters<typeof isDegraded>[0]): AgentHealth {
  switch (agent.status) {
    case 'error': return 'error';
    case 'offline': return 'offline';
    case 'pending': return 'pending';
  }
  return isDegraded(agent) ? 'degraded' : 'online';
}

export interface HealthMeta {
  /** solid dot background class */
  dot: string;
  pulse: boolean;
  /** text color class for a headline showing this state */
  text: string;
}

const HEALTH_META: Record<AgentHealth, HealthMeta> = {
  online:   { dot: 'bg-success',  pulse: false, text: 'text-success-fg' },
  degraded: { dot: 'bg-warning',  pulse: false, text: 'text-warning-fg' },
  pending:  { dot: 'bg-warning',  pulse: true,  text: 'text-warning-fg' },
  error:    { dot: 'bg-danger',   pulse: false, text: 'text-danger-fg' },
  offline:  { dot: 'bg-danger',   pulse: false, text: 'text-danger-fg' },
};

export function healthMeta(health: AgentHealth): HealthMeta {
  return HEALTH_META[health];
}
