import type { TFunction } from 'i18next';
import { api } from './api';
import type { ToastContextValue } from '../components/toast-context';
import type { ConfigChange } from './diff';

/** How a staged config change ended up on the host, as far as it is known yet. */
export type ApplyOutcome = 'live' | 'failed' | 'offline' | 'pending';

// Versions whose outcome a caller already reported, by artifact id. The Config
// page's poll skips its own "applied" toast for them, so one change makes one toast.
const reported = new Map<string, number>();

/** Whether the outcome of this artifact version was already reported to the user. */
export function outcomeReported(artifactId: string, version: number): boolean {
  return (reported.get(artifactId) ?? 0) >= version;
}

/**
 * Waits until the agent confirmed (or refused) a staged version, polling the
 * artifact. An offline agent is not waited for. Gives up after timeoutMs and
 * reports "pending": the change stays staged and applies on the next ACK.
 */
export async function waitForApply(
  artifactId: string,
  version: number,
  { agentOffline = false, timeoutMs = 10_000, intervalMs = 1_000 }: { agentOffline?: boolean; timeoutMs?: number; intervalMs?: number } = {},
): Promise<ApplyOutcome> {
  reported.set(artifactId, Math.max(version, reported.get(artifactId) ?? 0));
  if (agentOffline) return 'offline';
  const until = Date.now() + timeoutMs;
  for (;;) {
    try {
      const a = await api.getArtifact(artifactId);
      if (a.live_version >= version && a.apply_state === 'live') return 'live';
      if (a.apply_state === 'apply_failed') return 'failed';
    } catch {
      // A failed poll is no outcome; try again until the deadline.
    }
    if (Date.now() >= until) return 'pending';
    await new Promise((r) => setTimeout(r, intervalMs));
  }
}

/** The one toast for a config change: "Version 3 saved · live on edge1". */
export function toastOutcome(toast: ToastContextValue, t: TFunction, what: string, agent: string, outcome: ApplyOutcome): void {
  const text = t(`config.outcome.${outcome}`, { what, agent });
  if (outcome === 'live') toast.success(text);
  else if (outcome === 'failed') toast.error(text);
  else toast.push(text, 'info');
}

/** What a config change does, in words: "port 3000 → 3001, Force HTTPS on". */
export function changeText(changes: ConfigChange[], t: TFunction): string {
  return changes.map((c) => {
    switch (c.kind) {
      case 'port': return t('config.change.port', { from: c.from, to: c.to });
      case 'upstream': return t('config.change.upstream', { from: c.from, to: c.to });
      case 'forceHttps': return t(c.on ? 'config.change.forceHttpsOn' : 'config.change.forceHttpsOff');
      case 'basicAuth': return t(c.on ? 'config.change.basicAuthOn' : 'config.change.basicAuthOff');
      case 'ipRules': return t('config.change.ipRules');
      case 'headers': return t('config.change.headers');
    }
    return '';
  }).filter(Boolean).join(', ');
}
