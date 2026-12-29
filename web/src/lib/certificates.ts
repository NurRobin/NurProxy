import type { CertificateInfo, CertificateState } from './types';
import { apiRequest } from './api.ts';

/**
 * A certificate as GET /certificates reports it, with the trust and keep
 * fields. Optional so a plain CertificateInfo (older server) still fits.
 */
export interface CertificateView extends CertificateInfo {
  /** Signed by itself (not the dry-run CA): browsers warn. */
  self_signed?: boolean;
  /** A staging certificate left over while the instance orders from production. */
  staging_leftover?: boolean;
  /** Neither staging nor self-signed. */
  trusted?: boolean;
  /** Uploaded/adopted certificate the operator keeps; renewal leaves it alone. */
  keep_imported?: boolean;
  /** Cert-only domains: the agent whose disk cert_path/key_path are on. */
  path_agent?: string;
}

/** Answer of PUT /domains/{id}/certificate. */
export interface CertificateUpload {
  host?: string;
  message: string;
  expires_at: string;
  /** When Let's Encrypt takes over; absent for a kept certificate. */
  renewal_after?: string;
  keep?: boolean;
  warning?: string;
}

/**
 * Uploads a certificate for a domain. keep=true stops renewal from replacing
 * it. A server from before keep-at-upload ignores the field and answers
 * without "keep"; then it is set with a second call, so the result is the same.
 */
export async function uploadCertificate(domainId: number, certPem: string, keyPem: string, keep: boolean): Promise<CertificateUpload> {
  const res = await apiRequest<CertificateUpload>(`/domains/${domainId}/certificate`, {
    method: 'PUT', body: JSON.stringify({ cert_pem: certPem, key_pem: keyPem, keep }),
  });
  if (keep && res.keep !== true) {
    await apiRequest(`/domains/${domainId}/certificate/keep`, { method: 'PUT', body: JSON.stringify({ keep: true }) });
    return { ...res, keep: true, renewal_after: undefined, warning: undefined };
  }
  return res;
}

/**
 * The success toast after an upload: kept, replaced from a future day, or
 * plain (already inside the renewal window, which the warning then explains).
 * A kept upload never names a replacement.
 */
export function uploadToast(res: CertificateUpload, now = Date.now()): { key: string; expires: string; replace?: string } {
  if (res.keep) return { key: 'certs.uploadDoneKept', expires: res.expires_at };
  if (res.renewal_after && Date.parse(res.renewal_after) > now) {
    return { key: 'certs.uploadDoneReplaced', expires: res.expires_at, replace: res.renewal_after };
  }
  return { key: 'certs.uploadDone', expires: res.expires_at };
}

/** Uploaded or adopted: renewing replaces it with a Let's Encrypt certificate. */
export function isImported(c: Pick<CertificateInfo, 'source'>): boolean {
  return c.source === 'imported' || c.source === 'adopted';
}

/** Served, but browsers will not trust it (self-signed). Staging has its own pill and rule (isStagingLeftover). */
export function isUntrusted(c: Pick<CertificateView, 'self_signed' | 'state'>): boolean {
  return !!c.self_signed && c.state !== 'none' && c.state !== 'missing';
}

/**
 * A staging certificate that is still served although the instance is on
 * production: browsers warn, and nothing replaces it before its renewal.
 * While the instance itself runs on staging, such certificates are intended.
 */
export function isStagingLeftover(c: Pick<CertificateView, 'staging_leftover' | 'state'>): boolean {
  return !!c.staging_leftover && c.state !== 'none' && c.state !== 'missing';
}

// Urgency order of the certificate list: what breaks HTTPS now first, then
// what will soon, then what is only untrusted or on its way.
const URGENCY: Record<CertificateState, number> = {
  failed: 0,
  backoff: 0,
  expired: 1,
  missing: 2,
  expiring: 3,
  pending: 5,
  valid: 6,
  none: 7,
};

/** Lower = more urgent. Staging and self-signed certificates sit between expiring and pending. */
export function certUrgency(c: CertificateView): number {
  if (c.state === 'valid' && (c.staging || c.self_signed)) return 4;
  return URGENCY[c.state] ?? 6;
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;

/** Whole days until expiry (negative once expired), or null without an expiry. */
export function daysLeft(c: Pick<CertificateInfo, 'expires_at'>, now = Date.now()): number | null {
  if (!c.expires_at) return null;
  const ms = Date.parse(c.expires_at) - now;
  return ms >= 0 ? Math.floor(ms / MS_PER_DAY) : -Math.ceil(-ms / MS_PER_DAY);
}

/**
 * Most urgent first; within one urgency the earlier expiry day, then the host
 * name. Certificates issued together expire seconds apart; comparing whole
 * days keeps those in name order.
 */
export function sortCertificates<T extends CertificateView>(list: T[]): T[] {
  const day = (c: CertificateInfo) => (c.expires_at ? Math.floor(Date.parse(c.expires_at) / MS_PER_DAY) : Number.MAX_SAFE_INTEGER);
  return [...list].sort((a, b) =>
    certUrgency(a) - certUrgency(b)
    || day(a) - day(b)
    || a.host.localeCompare(b.host, undefined, { numeric: true }));
}

/** States that need the operator (or will soon). */
export function certNeedsAttention(c: CertificateInfo): boolean {
  return c.state === 'failed' || c.state === 'backoff' || c.state === 'expired' || c.state === 'missing' || c.state === 'expiring';
}

export type CertFilter = 'all' | 'problems' | 'expiring' | 'staging' | 'valid';

export function matchesCertFilter(c: CertificateView, f: CertFilter): boolean {
  switch (f) {
    case 'all': return true;
    case 'problems': return c.state === 'failed' || c.state === 'backoff' || c.state === 'expired' || c.state === 'missing' || isUntrusted(c) || isStagingLeftover(c);
    case 'expiring': return c.state === 'expiring';
    case 'staging': return c.staging;
    case 'valid': return c.state === 'valid' && !c.staging && !isUntrusted(c);
  }
}

/**
 * Whether a renewal is due or something is wrong, so "Renew now" earns a
 * labelled button; elsewhere it is an icon. Kept uploads are never due.
 */
type RenewFields = Pick<CertificateView, 'expires_at' | 'renew_after' | 'state' | 'staging' | 'self_signed' | 'keep_imported' | 'source'>;

export function renewDue(c: RenewFields, now = Date.now()): boolean {
  if (!c.expires_at) return true; // first issuance
  if (c.state !== 'valid' || c.staging || isUntrusted(c)) return true;
  return !c.keep_imported && !!c.renew_after && Date.parse(c.renew_after) <= now;
}

/**
 * Days left when renewing now would be early (a valid certificate before its
 * renewal window), otherwise null. Dry-run certificates never reach Let's
 * Encrypt, so they are never early.
 */
export function renewEarlyDays(c: RenewFields, now = Date.now()): number | null {
  if (c.source === 'dryrun' || renewDue(c, now)) return null;
  return daysLeft(c, now);
}

/**
 * The Certificate tab's renew action earns a labelled button only when a
 * renewal is due or the last attempt failed; otherwise it is a quiet text
 * button. Same rule as the list (renewDue), plus a recorded error.
 */
export function renewProminent(c: RenewFields & Pick<CertificateInfo, 'last_error'>, now = Date.now()): boolean {
  return renewDue(c, now) || !!c.last_error;
}

/** Renew now is pointless while the CA holds the host back or nothing is managed. */
export function canRenew(c: CertificateInfo): boolean {
  return c.state !== 'none' && c.state !== 'backoff' && c.domain_ids.length > 0;
}

/** Date as the reader writes it ("22.01.2027" / "1/22/2027"). */
export function formatDay(iso: string, locale?: string): string {
  return new Date(iso).toLocaleDateString(locale);
}

/** A point in time: the clock time when it is today, otherwise date and time. */
export function formatWhen(iso: string, locale?: string, now = new Date()): string {
  const d = new Date(iso);
  const time = d.toLocaleTimeString(locale, { hour: '2-digit', minute: '2-digit' });
  return d.toDateString() === now.toDateString() ? time : `${d.toLocaleDateString(locale)} ${time}`;
}

/** Translation key of a certificate state ("Renewal failed" vs "Issuance failed"). */
export function certStateKey(cert: Pick<CertificateInfo, 'state' | 'expires_at'>): string {
  if (cert.state === 'failed' && !cert.expires_at) return 'certs.state.failedFirst';
  return `certs.state.${cert.state}`;
}

export function certStateLabel(t: (k: string) => string, cert: Pick<CertificateInfo, 'state' | 'expires_at'>): string {
  return t(certStateKey(cert));
}

/** Whether iso lies in the future. */
export function isFuture(iso: string, now = Date.now()): boolean {
  return Date.parse(iso) > now;
}
