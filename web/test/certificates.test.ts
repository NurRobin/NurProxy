import assert from 'node:assert/strict';
import test from 'node:test';
import { sortCertificates, daysLeft, matchesCertFilter, canRenew, renewDue, renewEarlyDays, renewProminent, isImported, isStagingLeftover, uploadToast, type CertificateView } from '../src/lib/certificates.ts';
import { reasonKey, cleanReason, describeReason } from '../src/lib/reasons.ts';

const now = Date.UTC(2026, 10, 29, 12, 0, 0);
const inDays = (d: number) => new Date(now + d * 86400000 + 3600000).toISOString();
const cert = (host: string, extra: Partial<CertificateView> = {}): CertificateView => ({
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
    ['acme: error: 403 :: urn:ietf:params:acme:error:unauthorized :: Incorrect TXT record', 'wrongTxt'],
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

test('same expiry day sorts by name, a later day after', () => {
  const sameDay = (minutes: number) => new Date(Date.UTC(2027, 1, 27, 10, minutes)).toISOString();
  const sorted = sortCertificates([
    cert('zz-b', { expires_at: sameDay(1) }),
    cert('app2', { expires_at: sameDay(0) }),
    cert('app1', { expires_at: sameDay(5) }),
    cert('early', { expires_at: inDays(20) }),
  ]).map((c) => c.host);
  assert.deepEqual(sorted, ['early', 'app1', 'app2', 'zz-b']);
});

test('self-signed certificates count as problems, not valid', () => {
  const self = cert('s', { self_signed: true, issuer: 'self-signed', expires_at: inDays(80) });
  assert.ok(matchesCertFilter(self, 'problems'));
  assert.ok(!matchesCertFilter(self, 'valid'));
  assert.deepEqual(sortCertificates([cert('v', { expires_at: inDays(80) }), self]).map((c) => c.host), ['s', 'v']);
});

test('renew is labelled only when due, and asks first when early', () => {
  const fresh = cert('fresh', { expires_at: inDays(89), renew_after: inDays(59) });
  assert.equal(renewDue(fresh, now), false);
  assert.equal(renewEarlyDays(fresh, now), 89);
  const inWindow = cert('due', { expires_at: inDays(20), renew_after: inDays(-10) });
  assert.equal(renewDue(inWindow, now), true);
  assert.equal(renewEarlyDays(inWindow, now), null);
  assert.equal(renewDue(cert('f', { state: 'failed', expires_at: inDays(80) }), now), true);
  assert.equal(renewDue(cert('new', { state: 'missing' }), now), true);
  assert.equal(renewEarlyDays(cert('dry', { source: 'dryrun', expires_at: inDays(89), renew_after: inDays(59) }), now), null);
  const kept = cert('kept', { source: 'imported', keep_imported: true, expires_at: inDays(200) });
  assert.equal(renewDue(kept, now), false);
  assert.ok(isImported(kept) && isImported(cert('a', { source: 'adopted' })) && !isImported(fresh));
});

test('a key that does not match its certificate is explained', () => {
  assert.equal(reasonKey('Private key does not match the certificate: tls: private key does not match public key'), 'keyMismatch');
});

test('a kept upload never names a replacement', () => {
  const expires = inDays(60);
  assert.deepEqual(uploadToast({ message: '', expires_at: expires, keep: true, renewal_after: inDays(30) }, now),
    { key: 'certs.uploadDoneKept', expires });
  assert.deepEqual(uploadToast({ message: '', expires_at: expires, renewal_after: inDays(30) }, now),
    { key: 'certs.uploadDoneReplaced', expires, replace: inDays(30) });
  // Already inside the renewal window: the plain toast, the warning explains the rest.
  assert.equal(uploadToast({ message: '', expires_at: inDays(20), renewal_after: inDays(-10) }, now).key, 'certs.uploadDone');
});

test('the tab labels Renew only when it is due or something failed', () => {
  const ok = cert('ok', { expires_at: inDays(80), renew_after: inDays(50) });
  assert.equal(renewProminent(ok, now), false);
  assert.equal(renewProminent({ ...ok, last_error: 'rate limited' }, now), true);
  assert.equal(renewProminent({ ...ok, renew_after: inDays(-1) }, now), true);
  assert.equal(renewProminent({ ...ok, staging: true }, now), true);
  assert.equal(renewProminent({ ...ok, source: 'imported', self_signed: true }, now), true);
  assert.equal(renewProminent({ ...ok, source: 'imported', keep_imported: true, renew_after: undefined }, now), false);
});

test('a staging certificate is a problem only once the instance is on production', () => {
  const intended = cert('s', { staging: true, expires_at: inDays(80) });
  assert.ok(!matchesCertFilter(intended, 'problems'));
  assert.ok(matchesCertFilter(intended, 'staging'));
  const leftover = cert('s', { staging: true, staging_leftover: true, expires_at: inDays(80) });
  assert.ok(matchesCertFilter(leftover, 'problems'));
  assert.ok(matchesCertFilter(leftover, 'staging'));
  assert.ok(!matchesCertFilter(leftover, 'valid'));
  // Nothing is served for a missing certificate, so there is nothing to distrust.
  assert.ok(!isStagingLeftover({ staging_leftover: true, state: 'none' }));
});

test('a wrong TXT value is told apart from a record that was not visible in time', () => {
  assert.equal(reasonKey('acme: error: 403 :: urn:ietf:params:acme:error:unauthorized :: Incorrect TXT record "x" found at _acme-challenge.app.example.com'), 'wrongTxt');
  assert.equal(reasonKey('acme: error: 400 :: urn:ietf:params:acme:error:dns :: No TXT record found at _acme-challenge.app.example.com'), 'challenge');
  assert.equal(reasonKey('dns-01 propagation timed out'), 'challenge');
});
