import type { CertificateInfo, CertificateState } from './types';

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

/** Lower = more urgent. Staging certificates sit between expiring and pending. */
export function certUrgency(c: CertificateInfo): number {
  if (c.state === 'valid' && c.staging) return 4;
  return URGENCY[c.state] ?? 6;
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;

/** Whole days until expiry (negative once expired), or null without an expiry. */
export function daysLeft(c: Pick<CertificateInfo, 'expires_at'>, now = Date.now()): number | null {
  if (!c.expires_at) return null;
  const ms = Date.parse(c.expires_at) - now;
  return ms >= 0 ? Math.floor(ms / MS_PER_DAY) : -Math.ceil(-ms / MS_PER_DAY);
}

/** Most urgent first; within one urgency the sooner expiry, then the host name. */
export function sortCertificates(list: CertificateInfo[]): CertificateInfo[] {
  const exp = (c: CertificateInfo) => (c.expires_at ? Date.parse(c.expires_at) : Number.MAX_SAFE_INTEGER);
  return [...list].sort((a, b) =>
    certUrgency(a) - certUrgency(b)
    || exp(a) - exp(b)
    || a.host.localeCompare(b.host, undefined, { numeric: true }));
}

/** States that need the operator (or will soon). */
export function certNeedsAttention(c: CertificateInfo): boolean {
  return c.state === 'failed' || c.state === 'backoff' || c.state === 'expired' || c.state === 'missing' || c.state === 'expiring';
}

export type CertFilter = 'all' | 'problems' | 'expiring' | 'staging' | 'valid';

export function matchesCertFilter(c: CertificateInfo, f: CertFilter): boolean {
  switch (f) {
    case 'all': return true;
    case 'problems': return c.state === 'failed' || c.state === 'backoff' || c.state === 'expired' || c.state === 'missing';
    case 'expiring': return c.state === 'expiring';
    case 'staging': return c.staging;
    case 'valid': return c.state === 'valid' && !c.staging;
  }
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
