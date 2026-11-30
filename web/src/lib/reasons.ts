import type { TFunction } from 'i18next';

/** A backend reason in plain words: what happened, what to do, where to look. */
export interface Reason { text: string; hint?: string; helpHref?: string }

interface Rule {
  key: string;
  test: RegExp;
  helpHref?: string;
}

// Ordered: the first match wins, so specific causes come before generic ones
// (a rate-limit detail can mention "too many requests" and "429"; an ACME
// challenge failure can contain "unauthorized").
const RULES: Rule[] = [
  { key: 'noAcmeEmail', test: /acme not configured|acme contact email/i, helpHref: '/settings#tls' },
  { key: 'plaintext', test: /plaintext http|no tls certificate issued/i, helpHref: '/help/certificates#no-certificate-yet' },
  { key: 'rateLimit', test: /rate.?limit|too many certificates|ratelimited|\b429\b/i, helpHref: '/help/certificates#rate-limits' },
  { key: 'caUnreachable', test: /cannot reach the acme ca|i\/o timeout|dial tcp|connection refused|no route to host|tls handshake timeout|no such host|network is unreachable/i, helpHref: '/help/certificates#ca-unreachable' },
  // The CA's own verdicts on the challenge, before the provider-auth rule
  // (an ACME "unauthorized" is not a token problem).
  // A wrong value needs a different fix (delete the stale record) than a
  // record that was not visible in time (wait, check the zone).
  { key: 'wrongTxt', test: /incorrect txt/i, helpHref: '/help/certificates#challenge-failed' },
  { key: 'challenge', test: /incorrect txt|no txt record|acme:error:unauthorized|acme:error:dns/i, helpHref: '/help/certificates#challenge-failed' },
  { key: 'noTxt', test: /does not support txt/i },
  { key: 'dnsAuth', test: /\b40[13]\b|forbidden|authentication error|invalid api token|unauthorized|permission/i, helpHref: '/settings#providers' },
  { key: 'challenge', test: /challenge|propagation/i, helpHref: '/help/certificates#challenge-failed' },
  { key: 'recordExists', test: /record.*already exists|already exists.*record|a cname already exists/i },
  { key: 'applyFailed', test: /apply(ing)? failed|failed to apply|route generation failed|proxy settings are invalid/i },
  { key: 'agentOffline', test: /agent is not connected|agent .*offline/i },
  { key: 'certExpired', test: /^certificate expired$/i },
  { key: 'certNotYetValid', test: /certificate is not valid yet/i },
  { key: 'certInRenewWindow', test: /expires within the renew window/i },
  { key: 'certWrongHost', test: /certificate does not cover/i },
  { key: 'keyMismatch', test: /private key does not match/i },
];

// Wrapper prefixes Go errors pick up on their way out ("re-issuing x: tls:
// obtaining certificate for x: ..."); they say nothing to an operator.
const NOISE = /^(re-issuing [^:]+:\s*|saving renewed [^:]+:\s*|tls:\s*|dryrun:\s*|obtaining certificate for [^:]+:\s*|acme:\s*)+/i;

/** Strips Go error wrapping and capitalises the first letter. */
export function cleanReason(raw: string): string {
  const s = raw.trim().replace(NOISE, '').trim();
  return s ? s[0].toUpperCase() + s.slice(1) : s;
}

/**
 * Maps a backend reason (domain error, certificate failure, CA check, adoption
 * refusal) to a translated sentence with a next step. Unknown reasons come back
 * as their own text, cleaned up.
 */
export function describeReason(t: TFunction, raw: string): Reason {
  const rule = RULES.find((r) => r.test.test(raw));
  if (!rule) return { text: cleanReason(raw) };
  const hintKey = `reasons.${rule.key}Hint`;
  const hint = t(hintKey, { defaultValue: '' });
  return {
    text: t(`reasons.${rule.key}`),
    ...(hint ? { hint } : {}),
    ...(rule.helpHref ? { helpHref: rule.helpHref } : {}),
  };
}

/** The rule key a reason maps to, or '' for an unknown one. Used for tests and branching. */
export function reasonKey(raw: string): string {
  return RULES.find((r) => r.test.test(raw))?.key ?? '';
}
