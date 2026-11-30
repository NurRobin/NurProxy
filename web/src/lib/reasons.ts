import type { TFunction } from 'i18next';

/** A backend reason in plain words: what happened, what to do, where to look. */
export interface Reason { text: string; hint?: string; helpHref?: string }

/**
 * Where a reason comes from. The same words mean different things per source:
 * "dial tcp ... i/o timeout" is the CA for a certificate, the provider API for
 * a DNS record, and neither for a config the agent could not write.
 */
export type ReasonKind = 'cert' | 'dns' | 'apply' | 'other';

interface Rule {
  key: string;
  test: RegExp;
  helpHref?: string;
  /** The sources the rule holds for; none means every source. */
  kinds?: ReasonKind[];
}

const NETWORK = /i\/o timeout|dial tcp|connection refused|no route to host|tls handshake timeout|no such host|network is unreachable/i;
const PROVIDER = /cloudflare|dns provider|dns record|dns (update|create|lookup)|\bzone\b/i;

// Ordered: the first match wins, so specific causes come before generic ones
// (a rate-limit detail can mention "too many requests" and "429"; an ACME
// challenge failure can contain "unauthorized").
const RULES: Rule[] = [
  { key: 'noAcmeEmail', test: /acme not configured|acme contact email/i, helpHref: '/settings#tls' },
  { key: 'plaintext', test: /plaintext http|no tls certificate issued/i, helpHref: '/help/certificates#no-certificate-yet' },
  // What the agent reports about its own proxy, before anything that reads like a network or token problem.
  { key: 'applyFailed', test: /apply(ing)? failed|failed to apply|route generation failed|proxy settings are invalid/i },
  { key: 'agentOffline', test: /agent is not connected|agent .*offline/i },
  { key: 'applyPermission', test: /permission denied|operation not permitted|not allowed to|sudo:/i, kinds: ['apply'] },
  { key: 'rateLimit', test: /rate.?limit|too many certificates|ratelimited|\b429\b/i, helpHref: '/help/certificates#rate-limits', kinds: ['cert', 'dns'] },
  { key: 'caUnreachable', test: /cannot reach the acme ca/i, helpHref: '/help/certificates#ca-unreachable' },
  // A network error names no culprit: with the provider in the text (or on a DNS record) it is the DNS API, on a certificate otherwise the CA.
  { key: 'dnsUnreachable', test: NETWORK, helpHref: '/settings#providers', kinds: ['dns'] },
  { key: 'caUnreachable', test: NETWORK, helpHref: '/help/certificates#ca-unreachable', kinds: ['cert'] },
  // The CA's own verdicts on the challenge, before the provider-auth rule
  // (an ACME "unauthorized" is not a token problem).
  // A wrong value needs a different fix (delete the stale record) than a
  // record that was not visible in time (wait, check the zone).
  { key: 'wrongTxt', test: /incorrect txt/i, helpHref: '/help/certificates#challenge-failed' },
  { key: 'challenge', test: /incorrect txt|no txt record|acme:error:unauthorized|acme:error:dns/i, helpHref: '/help/certificates#challenge-failed' },
  { key: 'noTxt', test: /does not support txt/i },
  { key: 'dnsAuth', test: /\b40[13]\b|forbidden|authentication error|invalid api token|unauthorized|permission/i, helpHref: '/settings#providers', kinds: ['cert', 'dns'] },
  { key: 'challenge', test: /challenge|propagation/i, helpHref: '/help/certificates#challenge-failed', kinds: ['cert', 'dns'] },
  { key: 'recordExists', test: /record.*already exists|already exists.*record|a cname already exists/i },
  { key: 'certExpired', test: /^certificate expired$/i },
  { key: 'certNotYetValid', test: /certificate is not valid yet/i },
  { key: 'certInRenewWindow', test: /expires within the renew window/i },
  { key: 'certWrongHost', test: /certificate does not cover/i },
  { key: 'keyMismatch', test: /private key does not match/i },
];

/**
 * The source a reason without a known origin most likely has (a domain's
 * error can be an apply, a DNS or a certificate failure). 'other' when the
 * text names none: then only the rules that hold everywhere apply.
 */
export function reasonKind(raw: string): ReasonKind {
  if (/acme|certificate|challenge|let'?s ?encrypt|txt record/i.test(raw)) return 'cert';
  if (/\bdns\b|cname|cloudflare|\bzone\b/i.test(raw)) return 'dns';
  if (/config|reload|nginx|caddy|apache|httpd|proxy|route|sudo/i.test(raw)) return 'apply';
  return 'other';
}

function ruleFor(raw: string, kind?: ReasonKind): Rule | undefined {
  let k = kind ?? reasonKind(raw);
  // The DNS provider's API failing during a DNS-01 challenge is still the provider.
  if (k === 'cert' && NETWORK.test(raw) && PROVIDER.test(raw)) k = 'dns';
  return RULES.find((r) => (!r.kinds || r.kinds.includes(k)) && r.test.test(raw));
}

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
 * as their own text, cleaned up. Pass `kind` where the caller knows the source
 * (a certificate's last_error is 'cert', a domain's dns_error is 'dns').
 */
export function describeReason(t: TFunction, raw: string, kind?: ReasonKind): Reason {
  const rule = ruleFor(raw, kind);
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
export function reasonKey(raw: string, kind?: ReasonKind): string {
  return ruleFor(raw, kind)?.key ?? '';
}
