import assert from 'node:assert/strict';
import test from 'node:test';
import { reasonKey, reasonKind } from '../src/lib/reasons.ts';

test('an agent that may not write its config is not a DNS token problem', () => {
  const raw = 'writing temp config "/etc/nginx/conf.d/.np-app.conf.tmp": permission denied';
  assert.equal(reasonKind(raw), 'apply');
  assert.equal(reasonKey(raw), 'applyPermission');
});

test('a network error is blamed on whoever was being called', () => {
  const cases: [string, Parameters<typeof reasonKey>[1], string][] = [
    ['DNS update failed for app.example.com: Get "https://api.cloudflare.com/client/v4/zones": dial tcp 104.16.1.1:443: i/o timeout', 'dns', 'dnsUnreachable'],
    ['DNS update failed for app.example.com: dial tcp 104.16.1.1:443: i/o timeout', undefined, 'dnsUnreachable'],
    ['tls: obtaining certificate for a.example.com: acme: dial tcp 172.65.32.248:443: i/o timeout', 'cert', 'caUnreachable'],
    ['re-issuing a.example.com: cannot reach the ACME CA', 'cert', 'caUnreachable'],
    // DNS-01: the provider API fails while a certificate is issued.
    ['tls: obtaining certificate for a.example.com: cloudflare: creating TXT: dial tcp: lookup api.cloudflare.com: no such host', 'cert', 'dnsUnreachable'],
    // No hint who was called: left as it is instead of guessing the CA.
    ['dial tcp 10.0.0.9:8443: connection refused', undefined, ''],
    ['custom proxy: reload failed: dial tcp 127.0.0.1:2019: connection refused', undefined, ''],
  ];
  for (const [raw, kind, want] of cases) assert.equal(reasonKey(raw, kind), want, raw);
});

test('auth failures need a provider or certificate context', () => {
  assert.equal(reasonKey('DNS create failed for CNAME a.example.com -> edge1.example.com: 403 Forbidden', 'dns'), 'dnsAuth');
  assert.equal(reasonKey('DNS create failed for CNAME a.example.com -> edge1.example.com: Authentication error'), 'dnsAuth');
  assert.equal(reasonKey('acme:error:unauthorized: incorrect TXT record', 'cert'), 'wrongTxt');
  assert.equal(reasonKey('acme:error:unauthorized: no TXT record found', 'cert'), 'challenge');
  assert.equal(reasonKey('custom proxy: config test failed: exit status 1: sudo: a password is required'), 'applyPermission');
});

test('apply and agent reasons win over what their detail mentions', () => {
  assert.equal(reasonKey('applying failed: nginx: [emerg] open() "/etc/nginx/x" failed (13: Permission denied)'), 'applyFailed');
  assert.equal(reasonKey('route generation failed: unauthorized header value'), 'applyFailed');
  assert.equal(reasonKey('agent is not connected'), 'agentOffline');
});

test('rules that hold for every source', () => {
  assert.equal(reasonKey('ACME not configured'), 'noAcmeEmail');
  assert.equal(reasonKey('serving plaintext HTTP: no TLS certificate issued'), 'plaintext');
  assert.equal(reasonKey('A CNAME already exists for this name'), 'recordExists');
  assert.equal(reasonKey('too many certificates already issued', 'cert'), 'rateLimit');
  assert.equal(reasonKey('something nobody has seen before'), '');
});
