import assert from 'node:assert/strict';
import test from 'node:test';
import { sortCertificates, daysLeft, matchesCertFilter, canRenew } from '../src/lib/certificates.ts';
import { reasonKey, cleanReason, describeReason } from '../src/lib/reasons.ts';
import type { CertificateInfo } from '../src/lib/types.ts';

const now = Date.UTC(2026, 10, 29, 12, 0, 0);
const inDays = (d: number) => new Date(now + d * 86400000 + 3600000).toISOString();
const cert = (host: string, extra: Partial<CertificateInfo> = {}): CertificateInfo => ({
  host, domain_ids: [1], domains: [host], names: [host], is_wildcard: false,
  source: 'acme', issuer: "Let's Encrypt R11", staging: false, state: 'valid', ...extra,
});

test('the list puts what breaks HTTPS first', () => {
  const sorted = sortCertificates([
    cert('valid', { expires_at: inDays(80) }),
    cert('pending', { state: 'pending' }),
    cert('staging', { staging: true, expires_at: inDays(80) }),
    cert('expiring', { state: 'expiring', expires_at: inDays(9) }),
    cert('expired', { state: 'expired', expires_at: inDays(-2) }),
    cert('backoff', { state: 'backoff' }),
    cert('missing', { state: 'missing' }),
  ]).map((c) => c.host);
  assert.deepEqual(sorted, ['backoff', 'expired', 'missing', 'expiring', 'staging', 'pending', 'valid']);
});

test('hosts of the same urgency sort naturally', () => {
  const sorted = sortCertificates([cert('app10.x'), cert('app2.x'), cert('app1.x')]).map((c) => c.host);
  assert.deepEqual(sorted, ['app1.x', 'app2.x', 'app10.x']);
});

test('days left counts whole days and goes negative once expired', () => {
  assert.equal(daysLeft({ expires_at: inDays(12) }, now), 12);
  assert.equal(daysLeft({ expires_at: inDays(-3) }, now), -3);
  assert.equal(daysLeft({}, now), null);
});

test('filters and renew availability', () => {
  assert.ok(matchesCertFilter(cert('a', { state: 'backoff' }), 'problems'));
  assert.ok(!matchesCertFilter(cert('a', { state: 'expiring' }), 'problems'));
  assert.ok(matchesCertFilter(cert('a', { staging: true }), 'staging'));
  assert.ok(!matchesCertFilter(cert('a', { staging: true }), 'valid'));
  assert.ok(!canRenew(cert('a', { state: 'backoff' })));
  assert.ok(!canRenew(cert('a', { domain_ids: [] })));
  assert.ok(canRenew(cert('a', { state: 'failed' })));
});

test('backend reasons map to known causes', () => {
  const cases: [string, string][] = [
    ['served over plaintext HTTP — no TLS certificate issued yet; force_https not enforced', 'plaintext'],
    ['tls: ACME not configured — set the ACME contact email in Settings to enable certificate issuance', 'noAcmeEmail'],
    ['re-issuing a.x: tls: obtaining certificate for a.x: tls: ACME rate limited: too many certificates (5) already issued', 'rateLimit'],
    ['tls: ACME rate limited: dryrun: simulated rate limit — too many certificates already issued for this name set', 'rateLimit'],
    ['orchestrator cannot reach the ACME CA: dial tcp 172.65.32.248:443: i/o timeout', 'caUnreachable'],
    ['Get "https://acme-v02.api.letsencrypt.org/directory": dial tcp: i/o timeout', 'caUnreachable'],
    ['cloudflare: creating TXT record: 403 Forbidden', 'dnsAuth'],
    ['acme: error: 403 :: urn:ietf:params:acme:error:unauthorized :: Incorrect TXT record', 'challenge'],
    ['tls: dryrun: simulated DNS-01 challenge failure for a.x', 'challenge'],
    ['a DNS record for a.x already exists that does not match the desired CNAME', 'recordExists'],
    ['route generation failed: bad upstream', 'applyFailed'],
    ['certificate expired', 'certExpired'],
    ['something new happened', ''],
  ];
  for (const [raw, key] of cases) assert.equal(reasonKey(raw), key, raw);
});

test('unknown reasons are cleaned, not translated', () => {
  assert.equal(cleanReason('re-issuing a.x: tls: obtaining certificate for a.x: boom'), 'Boom');
  const t = ((k: string, o?: { defaultValue?: string }) => (o && 'defaultValue' in o ? o.defaultValue : `T:${k}`)) as never;
  assert.deepEqual(describeReason(t, 'odd failure'), { text: 'Odd failure' });
  assert.equal(describeReason(t, 'certificate expired').text, 'T:reasons.certExpired');
});
