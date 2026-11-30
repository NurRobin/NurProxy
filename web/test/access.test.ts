import assert from 'node:assert/strict';
import test from 'node:test';
import {
  accessDirty, accessDirtyTabs, accessDraftFromConfig, accessErrorFromApi, accessErrors, accessErrorTab, accessPasswordFrom, accessPatch,
  copyAccessFrom, hasAccessSettings, invalidIpEntries, isProtected, validIpOrCidr, HSTS_DEFAULT,
} from '../src/lib/access.ts';
import type { ProxyConfig } from '../src/lib/types.ts';

const stored: ProxyConfig = {
  basic_auth: { username: 'ops', password_set: true },
  ip_allowlist: ['192.168.1.0/24', '10.0.0.5'],
  custom_response_headers: { 'strict-transport-security': 'max-age=600', 'X-Frame-Options': 'DENY' },
  rate_limit: 20,
  timeout_read: 30,
};

test('a draft from the stored config is clean and has no errors', () => {
  const d = accessDraftFromConfig(stored);
  assert.equal(d.allowlist, '192.168.1.0/24\n10.0.0.5');
  assert.equal(d.hsts, true);
  assert.equal(d.hstsValue, 'max-age=600');
  assert.deepEqual(d.headers, [{ key: 'X-Frame-Options', value: 'DENY' }]);
  assert.equal(accessDirty(d, d), false);
  assert.deepEqual(accessPatch({ ...d }, d), {});
  assert.deepEqual(accessErrors(d), {});
});

test('an empty config gives an empty, valid draft', () => {
  const d = accessDraftFromConfig(undefined);
  assert.equal(d.authEnabled, false);
  assert.equal(d.hstsValue, HSTS_DEFAULT);
  assert.deepEqual(accessErrors(d), {});
});

test('patch carries only changed keys and null for cleared ones', () => {
  const o = accessDraftFromConfig(stored);
  const d = { ...o, allowlist: '', rateLimit: '', timeoutIdle: '120', blocklist: '1.2.3.4, 5.6.7.8' };
  assert.deepEqual(accessPatch(d, o), {
    ip_allowlist: null, ip_blocklist: ['1.2.3.4', '5.6.7.8'], rate_limit: null, timeout_idle: 120,
  });
});

test('basic auth: keep password, change password, turn off', () => {
  const o = accessDraftFromConfig(stored);
  assert.deepEqual(accessPatch({ ...o, authUser: 'admin' }, o), { basic_auth: { username: 'admin' } });
  assert.deepEqual(accessPatch({ ...o, authPassword: 'new' }, o), { basic_auth: { username: 'ops', password: 'new' } });
  assert.deepEqual(accessPatch({ ...o, authEnabled: false }, o), { basic_auth: null });
});

test('new basic auth needs user and password', () => {
  const o = accessDraftFromConfig(undefined);
  const d = { ...o, authEnabled: true };
  assert.deepEqual(accessErrors(d), { authUser: 'access.errUserRequired', authPassword: 'access.errPasswordRequired' });
  assert.deepEqual(accessErrors({ ...d, authUser: 'a:b', authPassword: 'x'.repeat(73) }), { authUser: 'access.errUserColon', authPassword: 'access.errPasswordLong' });
  assert.deepEqual(accessPatch({ ...d, authUser: 'ops', authPassword: 'pw' }, o), { basic_auth: { username: 'ops', password: 'pw' } });
});

test('HSTS toggle writes the header, other rows stay', () => {
  const o = accessDraftFromConfig({ custom_response_headers: { 'X-A': '1' } });
  assert.deepEqual(accessPatch({ ...o, hsts: true }, o), { custom_response_headers: { 'X-A': '1', 'Strict-Transport-Security': HSTS_DEFAULT } });
  assert.deepEqual(accessPatch({ ...o, headers: [] }, o), { custom_response_headers: null });
});

test('header rows are checked', () => {
  const o = accessDraftFromConfig(undefined);
  const errs = accessErrors({
    ...o, hsts: true,
    headers: [{ key: 'X Bad', value: '' }, { key: 'X-A', value: 'a\\b' }, { key: 'strict-transport-security', value: '1' }, { key: '', value: '' }],
  });
  assert.deepEqual(errs, { 'header.0': 'access.errHeaderName', 'header.1': 'access.errHeaderValue', 'header.2': 'access.errHeaderDuplicate' });
});

test('IP entries are validated like the API', () => {
  for (const ok of ['10.0.0.1', '10.0.0.0/8', '0.0.0.0/0', '::1', 'fd00::/8', '2001:db8::1/128']) assert.ok(validIpOrCidr(ok), ok);
  for (const bad of ['10.0.0.300', '10.0.0.0/33', 'all', '010.0.0.1', 'fd00::/129', '1.2.3', 'fe80::1%eth0', '10.0.0.0/8/1']) assert.ok(!validIpOrCidr(bad), bad);
  assert.deepEqual(invalidIpEntries('10.0.0.1\n\n foo \n10.0.0.0/40'), ['foo', '10.0.0.0/40']);
  assert.equal(accessErrors({ ...accessDraftFromConfig(undefined), blocklist: 'foo' }).blocklist, 'access.errIpList');
});

test('numbers must be whole and in range', () => {
  const o = accessDraftFromConfig(undefined);
  assert.deepEqual(accessErrors({ ...o, rateLimit: '-1', timeoutRead: '1.5', timeoutWrite: '90000', timeoutIdle: '60' }), {
    rateLimit: 'access.errRateLimit', timeoutRead: 'access.errTimeout', timeoutWrite: 'access.errTimeout',
  });
});

test('API field errors map to panel fields', () => {
  assert.deepEqual(accessErrorFromApi({ data: { field: 'ip_allowlist', error: 'bad' } }), { allowlist: 'bad' });
  assert.deepEqual(accessErrorFromApi({ data: { field: 'basic_auth.password', error: 'x' } }), { authPassword: 'x' });
  assert.equal(accessErrorFromApi({ data: { error: 'other' } }), undefined);
  assert.equal(accessErrorFromApi(new Error('x')), undefined);
});

test('dirty tabs: response headers count for Headers, the rest for Access', () => {
  const o = accessDraftFromConfig(stored);
  assert.deepEqual(accessDirtyTabs({ ...o, hsts: false }, o), { headers: true, access: false });
  assert.deepEqual(accessDirtyTabs({ ...o, allowlist: '' }, o), { headers: false, access: true });
  assert.equal(accessErrorTab('header.2'), 'headers');
  assert.equal(accessErrorTab('headers'), 'headers');
  assert.equal(accessErrorTab('allowlist'), 'access');
});

test('copy from another domain keeps the response headers and refers to its password', () => {
  const current = accessDraftFromConfig({ custom_response_headers: { 'X-A': '1' }, ip_blocklist: ['1.2.3.4'] });
  const copied = copyAccessFrom(current, stored, { id: 7, fqdn: 'a.example.com' });
  assert.equal(copied.authEnabled, true);
  assert.equal(copied.authUser, 'ops');
  assert.deepEqual(copied.passwordFrom, { id: 7, fqdn: 'a.example.com' });
  assert.equal(copied.allowlist, '192.168.1.0/24\n10.0.0.5');
  assert.equal(copied.blocklist, '');
  assert.equal(copied.rateLimit, '20');
  assert.deepEqual(copied.headers, [{ key: 'X-A', value: '1' }]);
  assert.deepEqual(accessErrors(copied), {});
  assert.equal(accessPasswordFrom(copied), 7);
  assert.deepEqual(accessPatch(copied, current).basic_auth, { username: 'ops' });
  // A typed password wins over the copied one.
  assert.equal(accessPasswordFrom({ ...copied, authPassword: 'x' }), undefined);
});

test('protected means a password or an allow list', () => {
  assert.equal(isProtected(stored), true);
  assert.equal(isProtected({ ip_blocklist: ['1.2.3.4'] }), false);
  assert.equal(isProtected({ ip_allowlist: ['10.0.0.0/8'] }), true);
  assert.equal(isProtected(undefined), false);
  assert.equal(hasAccessSettings({ ip_blocklist: ['1.2.3.4'] }), true);
  assert.equal(hasAccessSettings({ custom_response_headers: { A: 'b' } }), false);
});
