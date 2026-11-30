// Pure rules behind the session and failover timing fields on the Settings page.

/** The session durations offered, in hours. */
export const SESSION_HOURS = [8, 24, 168, 720] as const;

/** The offered durations plus the current one when it is none of them (set through the API), ascending. */
export function sessionChoices(current: number): number[] {
  const hours: number[] = [...SESSION_HOURS];
  if (Number.isInteger(current) && current > 0 && !hours.includes(current)) hours.push(current);
  return hours.sort((a, b) => a - b);
}

/** The audit retentions offered, in days; 0 keeps every entry. */
export const AUDIT_RETENTION_DAYS = [30, 90, 180, 365, 0] as const;

/** The offered retentions plus the current one when it is none of them (set through the API); "unlimited" stays last. */
export function retentionChoices(current: number): number[] {
  const days: number[] = AUDIT_RETENTION_DAYS.filter((d) => d > 0);
  if (Number.isInteger(current) && current > 0 && !days.includes(current)) days.push(current);
  return [...days.sort((a, b) => a - b), 0];
}

export const FAILOVER_KEYS = ['failover_grace', 'failover_failback', 'failover_failback_delay', 'failover_settle'] as const;
export type FailoverKey = typeof FAILOVER_KEYS[number];

/** A setting as it takes effect: the stored value, else the default; undefined when neither is known. */
export function effectiveSetting(key: string, stored: Record<string, string>, defaults: Record<string, string> = {}): string | undefined {
  const v = stored[key]?.trim();
  return v ? v : defaults[key];
}

/**
 * Whether the failover timings are worth showing: only when a domain can fail
 * over at all, or when someone changed a value (so it can be found and undone).
 */
export function failoverTimingsShown(hasBackups: boolean, stored: Record<string, string>, defaults: Record<string, string> = {}): boolean {
  if (hasBackups) return true;
  return FAILOVER_KEYS.some((k) => {
    const v = stored[k]?.trim();
    return !!v && defaults[k] !== undefined && v !== defaults[k];
  });
}

/** Seconds from an agent's last heartbeat until its domains move to a backup; undefined while a part is not a number. */
export function failoverAfter(offlineTimeout: string | undefined, grace: string | undefined): number | undefined {
  const a = Number(offlineTimeout?.trim());
  const b = Number(grace?.trim());
  if (!offlineTimeout?.trim() || !grace?.trim() || !Number.isFinite(a) || !Number.isFinite(b) || a < 0 || b < 0) return undefined;
  return a + b;
}

/**
 * A form's fields after the stored values changed under it (another section
 * was saved, a reload came in). A field follows its new stored value only when
 * the viewer has not edited it, or when what they typed already means that
 * value (an emptied field stands for the default). Anything else they typed
 * stays. Returns `values` itself when nothing stored changed.
 */
export function followStored<K extends string>(
  keys: readonly K[],
  values: Record<K, string>,
  seen: Record<K, string>,
  baseline: Record<K, string>,
  defaults: Record<string, string> = {},
): Record<K, string> {
  let out = values;
  for (const k of keys) {
    if (baseline[k] === seen[k]) continue;
    const untouched = values[k] === seen[k];
    const means = values[k].trim() || defaults[k] || '';
    if ((untouched || means === baseline[k]) && values[k] !== baseline[k]) {
      if (out === values) out = { ...values };
      out[k] = baseline[k];
    }
  }
  return out;
}

/** The API's limits for the timing settings, in seconds. */
export const SECONDS_RANGE: Record<string, [number, number]> = {
  agent_offline_timeout: [10, 86400],
  failover_grace: [0, 86400],
  failover_failback_delay: [0, 86400],
  failover_settle: [0, 86400],
};

/** Whether a typed value is a whole number of seconds within the key's limits. */
export function secondsValid(key: string, value: string): boolean {
  const range = SECONDS_RANGE[key];
  if (!range) return true;
  const raw = value.trim();
  const n = Number(raw);
  return /^\d+$/.test(raw) && n >= range[0] && n <= range[1];
}
