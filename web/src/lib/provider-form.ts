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
