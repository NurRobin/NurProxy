import i18n from './i18n';
import { clockTime, setClockLocale } from './attention';

/** The dashboard language for dates and times: a German UI writes "22:42", whatever the browser says. */
function lang(): string {
  return i18n.resolvedLanguage || i18n.language || 'en';
}

// Times formatted outside React (the CA banner, problem lines) follow the language switcher too.
setClockLocale(lang());
i18n.on('languageChanged', () => setClockLocale(lang()));

/** "14:20" today, otherwise "28.11., 14:20", in the dashboard language. */
export function formatClock(iso: string): string {
  return clockTime(iso, new Date(), lang());
}

/** Full date and time ("30.11.2026, 22:42"), in the dashboard language. */
export function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString(lang(), { dateStyle: 'medium', timeStyle: 'short' });
}

/**
 * Locale-aware compact relative time (e.g. "5m ago" / "vor 5 Min."). Uses
 * Intl.RelativeTimeFormat keyed to the current language so it follows the
 * language switcher; falls back to en.
 */
export function formatRelativeTime(dateString: string): string {
  const diffSec = Math.round((Date.now() - new Date(dateString).getTime()) / 1000);
  const lang = i18n.resolvedLanguage || 'en';
  // German narrow units ("vor 6 m") are ambiguous; short reads "vor 6 Min.".
  const rtf = new Intl.RelativeTimeFormat(lang, { numeric: 'auto', style: lang.startsWith('de') ? 'short' : 'narrow' });

  const abs = Math.abs(diffSec);
  if (abs < 60) return rtf.format(-diffSec, 'second');
  const min = Math.round(diffSec / 60);
  if (Math.abs(min) < 60) return rtf.format(-min, 'minute');
  const hr = Math.round(min / 60);
  if (Math.abs(hr) < 24) return rtf.format(-hr, 'hour');
  const day = Math.round(hr / 24);
  if (Math.abs(day) < 30) return rtf.format(-day, 'day');
  const mo = Math.round(day / 30);
  if (Math.abs(mo) < 12) return rtf.format(-mo, 'month');
  return rtf.format(-Math.round(mo / 12), 'year');
}

/**
 * domainFqdn renders a domain's full name, honoring the "@" apex sentinel: an
 * apex domain ("@") resolves to the bare zone (e.g. "@" + "example.com" →
 * "example.com") instead of the malformed "@.example.com". An empty zone (still
 * loading) falls back to the raw subdomain.
 */
export function domainFqdn(subdomain: string, zoneName: string): string {
  if (!zoneName) return subdomain;
  return subdomain === '@' ? zoneName : `${subdomain}.${zoneName}`;
}

/** The API already reports versions as "v0.5.1"; only add the prefix when it is missing. */
export function formatVersion(v: string): string {
  return /^v\d/i.test(v) ? v : `v${v}`;
}
