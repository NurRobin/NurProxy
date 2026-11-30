import type { BasicAuth, ProxyConfig } from './types';

/** One editable response header row. */
export interface HeaderRow {
  key: string;
  value: string;
}

/**
 * The Access tab's form state. Numbers and lists are kept as typed text so the
 * form can show what the user wrote next to its error.
 */
export interface AccessDraft {
  authEnabled: boolean;
  authUser: string;
  /** A newly typed password; empty keeps the stored one when passwordSet. */
  authPassword: string;
  /** The server already stores a password for this domain. */
  passwordSet: boolean;
  /**
   * "Copy from domain…" picked a domain with a password: on save the API
   * takes that domain's stored hash (the hash never reaches the browser).
   * A typed password wins over it.
   */
  passwordFrom?: { id: number; fqdn: string };
  /** One IP or CIDR range per line. */
  allowlist: string;
  blocklist: string;
  hsts: boolean;
  /** The stored HSTS value, kept as long as the toggle stays on. */
  hstsValue: string;
  /** Response headers other than HSTS. */
  headers: HeaderRow[];
  rateLimit: string;
  timeoutRead: string;
  timeoutWrite: string;
  timeoutIdle: string;
}

type AccessKey = 'basic_auth' | 'ip_allowlist' | 'ip_blocklist' | 'custom_response_headers' | 'rate_limit' | 'timeout_read' | 'timeout_write' | 'timeout_idle';

/** The proxy_config keys the Access tab changed; null clears a field. */
export type AccessPatch = { [K in AccessKey]?: ProxyConfig[K] | null };

export const HSTS_HEADER = 'Strict-Transport-Security';
/** One year, without includeSubDomains, so other hosts of the zone are not affected. */
export const HSTS_DEFAULT = 'max-age=31536000';

export const MAX_RATE_LIMIT = 100000;
export const MAX_TIMEOUT = 86400;
/** bcrypt reads only the first 72 bytes of a password. */
export const MAX_PASSWORD_BYTES = 72;

const isHsts = (name: string) => name.toLowerCase() === HSTS_HEADER.toLowerCase();
const numText = (n: number | undefined) => (n ? String(n) : '');

export function accessDraftFromConfig(pc: ProxyConfig | undefined): AccessDraft {
  const auth = pc?.basic_auth ?? null;
  const headers = pc?.custom_response_headers ?? {};
  const hstsKey = Object.keys(headers).find(isHsts);
  return {
    authEnabled: !!auth,
    authUser: auth?.username ?? '',
    authPassword: '',
    passwordSet: !!auth?.password_set,
    allowlist: (pc?.ip_allowlist ?? []).join('\n'),
    blocklist: (pc?.ip_blocklist ?? []).join('\n'),
    hsts: hstsKey !== undefined,
    hstsValue: hstsKey !== undefined ? headers[hstsKey] : HSTS_DEFAULT,
    headers: Object.entries(headers).filter(([k]) => !isHsts(k)).map(([key, value]) => ({ key, value })),
    rateLimit: numText(pc?.rate_limit),
    timeoutRead: numText(pc?.timeout_read),
    timeoutWrite: numText(pc?.timeout_write),
    timeoutIdle: numText(pc?.timeout_idle),
  };
}

/** Splits list text into entries: one per line (commas and spaces work too). */
export function parseList(text: string): string[] {
  return text.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
}

function validIPv4(s: string): boolean {
  const parts = s.split('.');
  return parts.length === 4 && parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}

function validIPv6(s: string): boolean {
  if (!s.includes(':') || !/^[0-9a-fA-F:.]+$/.test(s)) return false;
  try {
    new URL(`http://[${s}]/`);
    return true;
  } catch {
    return false;
  }
}

/** Accepts an IPv4/IPv6 address or a CIDR range, like the API does. */
export function validIpOrCidr(entry: string): boolean {
  const [ip, prefix, ...rest] = entry.split('/');
  if (rest.length > 0) return false;
  const v4 = validIPv4(ip);
  if (!v4 && !validIPv6(ip)) return false;
  if (prefix === undefined) return true;
  return /^\d{1,3}$/.test(prefix) && Number(prefix) <= (v4 ? 32 : 128);
}

/** The entries of a list that are not an IP or CIDR range. */
export function invalidIpEntries(text: string): string[] {
  return parseList(text).filter((e) => !validIpOrCidr(e));
}

function responseHeaders(d: AccessDraft): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of d.headers) if (h.key.trim()) out[h.key.trim()] = h.value;
  if (d.hsts) out[HSTS_HEADER] = d.hstsValue.trim() || HSTS_DEFAULT;
  return out;
}

const toNumber = (s: string) => (s.trim() === '' ? 0 : Number(s.trim()));

const sameList = (a: string[], b: string[]) => a.length === b.length && a.every((v, i) => v === b[i]);

function sameMap(a: Record<string, string>, b: Record<string, string>): boolean {
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((k) => Object.hasOwn(b, k) && a[k] === b[k]);
}

/**
 * The proxy_config keys the draft changed compared with the draft the dialog
 * opened with. An emptied field is sent as null so the API clears it; a
 * basic auth without a new password keeps the stored one.
 */
export function accessPatch(draft: AccessDraft, original: AccessDraft): AccessPatch {
  const patch: AccessPatch = {};
  if (!draft.authEnabled) {
    if (original.authEnabled) patch.basic_auth = null;
  } else if (!original.authEnabled || draft.authUser.trim() !== original.authUser.trim() || draft.authPassword !== '' || !!draft.passwordFrom) {
    const auth: BasicAuth = { username: draft.authUser.trim() };
    if (draft.authPassword !== '') auth.password = draft.authPassword;
    patch.basic_auth = auth;
  }
  for (const [key, field] of [['ip_allowlist', 'allowlist'], ['ip_blocklist', 'blocklist']] as const) {
    const next = parseList(draft[field]);
    if (!sameList(next, parseList(original[field]))) patch[key] = next.length > 0 ? next : null;
  }
  const headers = responseHeaders(draft);
  if (!sameMap(headers, responseHeaders(original))) {
    patch.custom_response_headers = Object.keys(headers).length > 0 ? headers : null;
  }
  for (const [key, field] of [['rate_limit', 'rateLimit'], ['timeout_read', 'timeoutRead'], ['timeout_write', 'timeoutWrite'], ['timeout_idle', 'timeoutIdle']] as const) {
    const next = toNumber(draft[field]);
    if (next !== toNumber(original[field])) patch[key] = next || null;
  }
  return patch;
}

export function accessDirty(draft: AccessDraft, original: AccessDraft): boolean {
  return Object.keys(accessPatch(draft, original)).length > 0;
}

/**
 * Which tab of the domain dialog holds the changes: response headers (and
 * HSTS) live on Headers, everything else of the draft on Access.
 */
export function accessDirtyTabs(draft: AccessDraft, original: AccessDraft): { headers: boolean; access: boolean } {
  const keys = Object.keys(accessPatch(draft, original));
  return {
    headers: keys.includes('custom_response_headers'),
    access: keys.some((k) => k !== 'custom_response_headers'),
  };
}

/** The dialog tab an accessErrors / accessErrorFromApi key belongs to. */
export function accessErrorTab(key: string): 'headers' | 'access' {
  return key === 'headers' || key.startsWith('header.') ? 'headers' : 'access';
}

/**
 * The domain whose stored password the API should copy on save, when the
 * draft still relies on it (auth on, no password typed).
 */
export function accessPasswordFrom(draft: AccessDraft): number | undefined {
  return draft.authEnabled && draft.authPassword === '' && draft.passwordFrom ? draft.passwordFrom.id : undefined;
}

/**
 * The Access tab of another domain copied into this draft: password
 * protection, IP lists, rate limit and timeouts. Response headers belong to
 * the Headers tab and stay as they are. The other domain's password comes
 * along by reference (passwordFrom), since the browser never sees a hash.
 */
export function copyAccessFrom(current: AccessDraft, source: ProxyConfig | undefined, from: { id: number; fqdn: string }): AccessDraft {
  const s = accessDraftFromConfig(source);
  return {
    ...current,
    authEnabled: s.authEnabled,
    authUser: s.authUser,
    authPassword: '',
    passwordFrom: s.authEnabled && s.passwordSet ? from : undefined,
    allowlist: s.allowlist,
    blocklist: s.blocklist,
    rateLimit: s.rateLimit,
    timeoutRead: s.timeoutRead,
    timeoutWrite: s.timeoutWrite,
    timeoutIdle: s.timeoutIdle,
  };
}

/** Access settings worth copying: a password, IP lists, a rate limit or timeouts. */
export function hasAccessSettings(pc: ProxyConfig | undefined): boolean {
  return !!pc && (!!pc.basic_auth || (pc.ip_allowlist?.length ?? 0) > 0 || (pc.ip_blocklist?.length ?? 0) > 0
    || !!pc.rate_limit || !!pc.timeout_read || !!pc.timeout_write || !!pc.timeout_idle);
}

/** Who may open the domain is limited: a password or an allow list. */
export function isProtected(pc: ProxyConfig | undefined): boolean {
  return !!pc?.basic_auth || (pc?.ip_allowlist?.length ?? 0) > 0;
}

const headerNameRe = /^[A-Za-z0-9_-]+$/;
// eslint-disable-next-line no-control-regex
const badValueRe = /[\u0000-\u001f\u007f\\]/;

function wholeNumber(s: string, max: number): boolean {
  const v = s.trim();
  return v === '' || (/^\d+$/.test(v) && Number(v) <= max);
}

/**
 * Problems in the draft, keyed by field ("authUser", "allowlist",
 * "header.2" ...). Values are i18n keys under "access."; an empty object means
 * the draft can be saved.
 */
export function accessErrors(draft: AccessDraft): Record<string, string> {
  const errors: Record<string, string> = {};
  if (draft.authEnabled) {
    const user = draft.authUser.trim();
    if (user === '') errors.authUser = 'access.errUserRequired';
    else if (user.includes(':')) errors.authUser = 'access.errUserColon';
    if (draft.authPassword === '' && !draft.passwordSet && !draft.passwordFrom) errors.authPassword = 'access.errPasswordRequired';
    else if (new TextEncoder().encode(draft.authPassword).length > MAX_PASSWORD_BYTES) errors.authPassword = 'access.errPasswordLong';
  }
  if (invalidIpEntries(draft.allowlist).length > 0) errors.allowlist = 'access.errIpList';
  if (invalidIpEntries(draft.blocklist).length > 0) errors.blocklist = 'access.errIpList';
  const seen = new Set<string>(draft.hsts ? [HSTS_HEADER.toLowerCase()] : []);
  draft.headers.forEach((h, i) => {
    const name = h.key.trim();
    if (name === '' && h.value === '') return;
    if (!headerNameRe.test(name)) errors[`header.${i}`] = 'access.errHeaderName';
    else if (seen.has(name.toLowerCase())) errors[`header.${i}`] = 'access.errHeaderDuplicate';
    else if (badValueRe.test(h.value)) errors[`header.${i}`] = 'access.errHeaderValue';
    seen.add(name.toLowerCase());
  });
  if (!wholeNumber(draft.rateLimit, MAX_RATE_LIMIT)) errors.rateLimit = 'access.errRateLimit';
  for (const f of ['timeoutRead', 'timeoutWrite', 'timeoutIdle'] as const) {
    if (!wholeNumber(draft[f], MAX_TIMEOUT)) errors[f] = 'access.errTimeout';
  }
  return errors;
}

const API_FIELDS: Record<string, string> = {
  'basic_auth.username': 'authUser',
  'basic_auth.password': 'authPassword',
  ip_allowlist: 'allowlist',
  ip_blocklist: 'blocklist',
  custom_response_headers: 'headers',
  rate_limit: 'rateLimit',
  timeout_read: 'timeoutRead',
  timeout_write: 'timeoutWrite',
  timeout_idle: 'timeoutIdle',
};

/**
 * Maps a 400 from PUT /domains/{id} that names an access field to an errors
 * entry the panel shows at that field (the value is the API's message).
 * Returns undefined for any other error.
 */
export function accessErrorFromApi(err: unknown): Record<string, string> | undefined {
  const data = (err as { data?: { field?: unknown; error?: unknown } } | null)?.data;
  if (!data || typeof data.field !== 'string' || typeof data.error !== 'string') return undefined;
  const key = API_FIELDS[data.field];
  return key ? { [key]: data.error } : undefined;
}
