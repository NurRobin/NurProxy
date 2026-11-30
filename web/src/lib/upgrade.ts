import type { Agent, AgentUpgrade, AgentUpgradeState, UpgradeRollout } from './types';

const ACTIVE_STATES: ReadonlySet<AgentUpgradeState> = new Set(['requested', 'downloading', 'installed', 'restarting']);

/** True while an upgrade has not reached done, failed or rolled_back. */
export function upgradeActive(upgrade: AgentUpgrade | undefined | null): boolean {
  return !!upgrade && ACTIVE_STATES.has(upgrade.state);
}

/** True for a release version with a pre-release suffix such as -rc.1 or -beta.2. */
export function isPrerelease(version: string | undefined | null): boolean {
  return !!version && /^v?\d+\.\d+\.\d+-[0-9A-Za-z.-]+$/.test(version.trim());
}

export type UpgradeTone = 'progress' | 'success' | 'danger';

export function upgradeTone(state: AgentUpgradeState): UpgradeTone {
  if (ACTIVE_STATES.has(state)) return 'progress';
  return state === 'done' ? 'success' : 'danger';
}

export type UpgradeAvailability =
  | { allowed: true }
  | { allowed: false; reason: 'unsupported'; detail?: string }
  | { allowed: false; reason: 'in_progress' | 'not_adopted' };

/**
 * Whether the dashboard should offer a manual upgrade. An agent that never
 * reported self_update (older build) is still offered the button; the server
 * then answers with the actual reason.
 */
export function upgradeAvailability(agent: Agent): UpgradeAvailability {
  if (agent.status === 'pending') return { allowed: false, reason: 'not_adopted' };
  if (upgradeActive(agent.upgrade)) return { allowed: false, reason: 'in_progress' };
  if (agent.self_update && !agent.self_update.supported) {
    return { allowed: false, reason: 'unsupported', detail: agent.self_update.reason };
  }
  return { allowed: true };
}

/** Agents that a bulk "upgrade all outdated" rollout would pick up. */
export function outdatedAgents(agents: Agent[]): Agent[] {
  return agents.filter((a) => a.status !== 'pending' && a.version_status === 'outdated');
}

export function rolloutRunning(rollout: UpgradeRollout | null | undefined): boolean {
  return rollout?.state === 'running';
}

/** The agent cannot replace itself (package, container ...): it is updated on its host. */
export function updateOnHost(agent: Pick<Agent, 'self_update'>): boolean {
  return !!agent.self_update && !agent.self_update.supported;
}

/**
 * The command that updates a package-installed agent on its host, or null
 * when there is no single command (container, unknown install).
 */
export function hostUpdateCommand(agent: Pick<Agent, 'self_update'>): string | null {
  switch (agent.self_update?.install_kind) {
    case 'deb': return 'sudo apt update && sudo apt install --only-upgrade nurproxy-agent';
    case 'rpm': return 'sudo dnf upgrade nurproxy-agent';
    case 'homebrew': return 'brew upgrade nurproxy-agent';
    default: return null;
  }
}

/** A failed rollout step's error in plain parts: "did not come back healthy within 3 min, rolled back". */
export type UpgradeErrorInfo =
  | { kind: 'unhealthy'; minutes: number; rolledBack: boolean }
  | { kind: 'other'; text: string };

/**
 * Reads the upgrade error the orchestrator relays ("upgrade rolled_back: the
 * new agent did not report healthy within 3m0s", "rolled back: health proof
 * missing after 3m0s") and strips the state prefix the row already shows.
 */
export function upgradeErrorInfo(raw: string): UpgradeErrorInfo {
  const text = raw.trim();
  const rolledBack = /rolled[ _]back/i.test(text);
  const m = /(?:did not report healthy within|health proof missing after)\s+(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?/i.exec(text);
  if (m && (m[1] || m[2] || m[3])) {
    const secs = Number(m[1] ?? 0) * 3600 + Number(m[2] ?? 0) * 60 + Number(m[3] ?? 0);
    return { kind: 'unhealthy', minutes: Math.max(1, Math.round(secs / 60)), rolledBack };
  }
  return { kind: 'other', text: text.replace(/^(agent \S+: )?upgrade (failed|rolled_back):\s*/i, '') };
}
