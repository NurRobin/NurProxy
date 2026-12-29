// Form logic for DNS provider settings. The orchestrator describes each
// provider type (GET /providers/types); the dashboard builds its forms from
// that description and has no code of its own for any provider.

export interface ProviderConfigField {
  key: string;
  label: string;
  secret: boolean;
  required: boolean;
  help?: string;
  placeholder?: string;
}

export interface ProviderType {
  id: string;
  name: string;
  description?: string;
  supports_proxied: boolean;
  config_fields: ProviderConfigField[];
  permissions: string[];
  /** Zones can be listed; false means the operator types zone names in. */
  lists_zones: boolean;
  /** A domain may sit on the zone apex (Cloudflare flattens the CNAME). */
  apex_cname: boolean;
  /** Shortest TTL in seconds the provider accepts; short TTLs are raised to it. */
  min_ttl?: number;
  setup_url?: string;
  help_page?: string;
}

export type ConfigValues = Record<string, string>;

/** TTL NurProxy wants for records that must move fast (DDNS anchors, failover). */
export const FAST_DNS_TTL = 60;

/**
 * The TTL fast-moving records get on this provider when its minimum is above
 * the short TTL NurProxy asks for, or null when the short TTL is accepted.
 */
export function raisedFastTTL(type: ProviderType): number | null {
  const min = type.min_ttl ?? 0;
  return min > FAST_DNS_TTL ? min : null;
}

/** Empty values for every field, or the stored non-secret ones when editing. */
export function initialValues(type: ProviderType, stored: Record<string, unknown> = {}): ConfigValues {
  const out: ConfigValues = {};
  for (const f of type.config_fields) {
    const v = f.secret ? undefined : stored[f.key];
    out[f.key] = v === undefined || v === null ? '' : String(v);
  }
  return out;
}

/**
 * The first required field that is still empty, or null. When editing, secret
 * fields may stay empty: the server keeps the stored value.
 */
export function missingField(type: ProviderType, values: ConfigValues, editing = false): ProviderConfigField | null {
  for (const f of type.config_fields) {
    if (!f.required || (editing && f.secret)) continue;
    if (!(values[f.key] ?? '').trim()) return f;
  }
  return null;
}

/**
 * The config object to send. Values are trimmed; when editing, an empty secret
 * is sent as "" so the server keeps the stored one, and nothing else changes.
 */
export function buildConfig(type: ProviderType, values: ConfigValues): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of type.config_fields) {
    const v = (values[f.key] ?? '').trim();
    if (v || f.secret) out[f.key] = v;
  }
  return out;
}

/** Whether an edit form differs from what is stored. */
export function configChanged(type: ProviderType, values: ConfigValues, stored: Record<string, unknown>): boolean {
  const start = initialValues(type, stored);
  return type.config_fields.some((f) => (values[f.key] ?? '').trim() !== (start[f.key] ?? '').trim());
}

export type ZoneParse = { zones: string[]; invalid: string[] };

/**
 * Zone names typed by hand, one per line or separated by commas or spaces:
 * lower-cased, without a trailing dot, duplicates dropped. A name needs at
 * least two labels of letters, digits and hyphens; anything else is invalid.
 * The server checks again.
 */
export function parseZoneNames(text: string): ZoneParse {
  const zones: string[] = [];
  const invalid: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    if (!raw) continue;
    const name = raw.toLowerCase().replace(/\.$/, '');
    const labels = name.split('.');
    const ok = labels.length >= 2 && name.length <= 253 && labels.every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l));
    if (!ok) { if (!invalid.includes(raw)) invalid.push(raw); continue; }
    if (!zones.includes(name)) zones.push(name);
  }
  return { zones, invalid };
}

/** One zone of a POST /zones/batch answer. */
export interface ZoneResult {
  id: string;
  name: string;
  existing?: boolean;
  /** Set when the zone belongs to another provider than the one asked for: it was not added there. */
  provider_id?: string;
  provider_name?: string;
}

/** Zones that stay with another provider, whose name they are listed under. */
export type KeptZones = { provider: string; zones: string[] };

/** The zones of a batch answer that were not added because another provider has them, by that provider. */
export function keptZones(results: readonly ZoneResult[]): KeptZones[] {
  const byProvider = new Map<string, KeptZones>();
  for (const z of results) {
    if (!z.provider_id) continue;
    const kept = byProvider.get(z.provider_id) ?? { provider: z.provider_name || z.provider_id, zones: [] };
    kept.zones.push(z.name);
    byProvider.set(z.provider_id, kept);
  }
  return [...byProvider.values()];
}

/** How many zones keptZones names. */
export function keptCount(kept: readonly KeptZones[]): number {
  return kept.reduce((n, k) => n + k.zones.length, 0);
}

/** The calls addProviderWithZones makes, so it can run without a server. */
export interface ProviderZoneCalls {
  createProvider: (data: { type: string; name: string; config: unknown }) => Promise<{ id: string; name: string }>;
  createZonesBatch: (data: { provider_id: string; zones: Array<{ external_id: string; name: string }> }) => Promise<ZoneResult[]>;
  deleteProvider: (id: string) => Promise<unknown>;
}

/** A provider an earlier attempt stored whose zones then failed. */
export type PendingProvider = { id: string; name: string; key: string };

/**
 * Stores a new provider and its zones. The zones can still be refused after
 * the provider is stored (a manual zone's write test, for example while a new
 * PowerDNS zone is not served yet), so a failed zone request removes the
 * provider again: a retry or a closed dialog never leaves a provider without
 * zones that holds the secret. Only when that removal fails is the provider
 * kept in `pending.current`, and a retry with the same type and config reuses
 * it instead of storing another one.
 *
 * Zones another provider already has stay there (`kept`). When that is all of
 * them, the new provider would have none, so it is removed as well and `id` is
 * null.
 */
export async function addProviderWithZones(
  calls: ProviderZoneCalls,
  pending: { current: PendingProvider | null },
  req: { type: string; name: string; config: Record<string, string>; zones: Array<{ external_id: string; name: string }> },
): Promise<{ id: string | null; name: string; kept: KeptZones[] }> {
  const key = JSON.stringify({ type: req.type, config: req.config });
  let provider = pending.current?.key === key ? pending.current : null;
  if (!provider) {
    const created = await calls.createProvider({ type: req.type, name: req.name, config: req.config });
    provider = { id: created.id, name: created.name, key };
  }
  pending.current = null;
  const stored = provider;
  const removeAgain = async () => {
    try {
      await calls.deleteProvider(stored.id);
    } catch {
      pending.current = stored;
    }
  };
  let kept: KeptZones[];
  try {
    kept = keptZones(await calls.createZonesBatch({ provider_id: stored.id, zones: req.zones }));
  } catch (err) {
    await removeAgain();
    throw err;
  }
  if (keptCount(kept) === req.zones.length) {
    await removeAgain();
    return { id: null, name: stored.name, kept };
  }
  return { id: stored.id, name: stored.name, kept };
}
