import assert from 'node:assert/strict';
import test from 'node:test';
import { pathRouteEdit, proxyConfigChanges, splitTypedName, switchChanges, wildcardEligible, type ProxyConfigFormEdits } from '../src/lib/proxy-config.ts';
import { domainUpdate, type DomainFormContext, type DomainFormEdits } from '../src/lib/domain-update.ts';
import { accessDraftFromConfig } from '../src/lib/access.ts';
import type { Domain, ProxyConfig } from '../src/lib/types.ts';

const stored = {
  websocket: true,
  max_body_size: '10m',
  custom_request_headers: { 'X-A': '1', 'X-B': '2' },
  tls_policy: 'self-acme',
  basic_auth: { username: 'admin', password: '$2a$10$hash' },
  ip_allowlist: ['10.0.0.0/8'],
} as ProxyConfig;

// The form as openDetail fills it from `stored`, with nothing edited.
const unchanged: ProxyConfigFormEdits = {
  websocket: true,
  force_https: false,
  max_body_size: '10m',
  access_log: '',
  error_log_level: '',
  tls_wildcard: false,
  custom_request_headers: [{ key: 'X-B', value: '2' }, { key: 'X-A', value: '1' }],
};

test('nothing changed sends no proxy_config', () => {
  assert.equal(proxyConfigChanges(stored, unchanged), undefined);
});

test('sends only the changed keys, never hidden settings like basic auth (#163)', () => {
  const body = proxyConfigChanges(stored, { ...unchanged, force_https: true, max_body_size: '20m' });
  assert.deepEqual(body, { force_https: true, max_body_size: '20m' });
});

test('a changed header list is sent whole, trimmed and without blank keys', () => {
  const body = proxyConfigChanges(stored, {
    ...unchanged,
    custom_request_headers: [{ key: ' X-A ', value: '1' }, { key: 'X-C', value: '3' }, { key: '', value: 'x' }],
  });
  assert.deepEqual(body, { custom_request_headers: { 'X-A': '1', 'X-C': '3' } });
});

test('fields emptied by the user are sent as null', () => {
  const body = proxyConfigChanges(stored, { ...unchanged, websocket: false, max_body_size: '', custom_request_headers: [] });
  assert.deepEqual(body, { websocket: false, max_body_size: null, custom_request_headers: null });
});

test('logging settings are sent when changed and cleared back to the host default with null (#150)', () => {
  assert.deepEqual(proxyConfigChanges(stored, { ...unchanged, access_log: 'off', error_log_level: 'crit' }), { access_log: 'off', error_log_level: 'crit' });
  const quiet = { ...stored, access_log: 'off', error_log_level: 'crit' } as ProxyConfig;
  assert.equal(proxyConfigChanges(quiet, { ...unchanged, access_log: 'off', error_log_level: 'crit' }), undefined);
  assert.deepEqual(proxyConfigChanges(quiet, unchanged), { access_log: null, error_log_level: null });
});

test('path routes are sent whole when changed and cleared with null (#89)', () => {
  const routes = [
    { match: 'exact', path: '/api/world', server_id: 's2', port: 80 },
    { match: 'prefix', path: '/media', server_id: 's3', port: 9000, strip_prefix: true },
  ] as NonNullable<ProxyConfig['routes']>;
  const withRoutes = { ...stored, routes } as ProxyConfig;
  const rows = routes.map(pathRouteEdit);
  assert.equal(proxyConfigChanges(withRoutes, { ...unchanged, routes: rows }), undefined);
  assert.equal(proxyConfigChanges(withRoutes, unchanged), undefined, 'a form without the routes tab leaves them alone');

  const added = { match: 'exact' as const, path: ' /x ', server_id: 's2', port: '81', upstream_scheme: 'https', websocket: true, strip_prefix: true };
  assert.deepEqual(proxyConfigChanges(withRoutes, { ...unchanged, routes: [...rows, added] }), {
    routes: [...routes, { match: 'exact', path: '/x', server_id: 's2', port: 81, upstream_scheme: 'https', websocket: true }],
  });
  assert.deepEqual(proxyConfigChanges(withRoutes, { ...unchanged, routes: [] }), { routes: null });
  assert.equal(proxyConfigChanges(stored, { ...unchanged, routes: [{ ...added, path: '' }] }), undefined, 'rows without a path are ignored');
});

test('works without a stored config', () => {
  const empty: ProxyConfigFormEdits = { websocket: false, force_https: false, max_body_size: '', access_log: '', error_log_level: '', tls_wildcard: false, custom_request_headers: [] };
  assert.equal(proxyConfigChanges(undefined, empty), undefined);
  assert.deepEqual(proxyConfigChanges(undefined, { ...empty, websocket: true }), { websocket: true });
});

test('the zone wildcard opt-in is sent when toggled either way (#69)', () => {
  assert.deepEqual(proxyConfigChanges(stored, { ...unchanged, tls_wildcard: true }), { tls_wildcard: true });
  const wild = { ...stored, tls_wildcard: true } as ProxyConfig;
  assert.equal(proxyConfigChanges(wild, { ...unchanged, tls_wildcard: true }), undefined);
  assert.deepEqual(proxyConfigChanges(wild, unchanged), { tls_wildcard: false });
});

test('wildcard eligibility mirrors the orchestrator rules (#69)', () => {
  assert.equal(wildcardEligible('app'), true);
  assert.equal(wildcardEligible('app', 'auto', 'central'), true);
  assert.equal(wildcardEligible('@'), false);
  assert.equal(wildcardEligible(''), false);
  assert.equal(wildcardEligible('app.sub'), false);
  assert.equal(wildcardEligible('app', 'off'), false);
  assert.equal(wildcardEligible('app', 'off', 'central'), true);
  assert.equal(wildcardEligible('app', 'auto', 'self-acme'), false);
});

test('a typed full name picks its zone, longest match first', () => {
  const zones = [{ id: 'z1', name: 'example.com' }, { id: 'z2', name: 'dev.example.com' }];
  assert.deepEqual(splitTypedName('app.example.com', zones), { zoneId: 'z1', sub: 'app' });
  assert.deepEqual(splitTypedName('App.Dev.Example.com', zones), { zoneId: 'z2', sub: 'App' });
  assert.deepEqual(splitTypedName('example.com', zones), { zoneId: 'z1', sub: '@' });
  assert.deepEqual(splitTypedName('a.b.example.com.', zones), { zoneId: 'z1', sub: 'a.b' });
  assert.equal(splitTypedName('app', zones), null);
  assert.equal(splitTypedName('app.example.co', zones), null);
  assert.equal(splitTypedName('xexample.com', zones), null);
});

test('only switches the user changed are saved, a stale one is not sent back', () => {
  const filled = { websocket: false, force_https: true };
  assert.deepEqual(switchChanges(filled, filled), {});
  assert.deepEqual(switchChanges(filled, { websocket: true, force_https: true }), { websocket: true });
  assert.deepEqual(switchChanges(filled, { websocket: false, force_https: false }), { force_https: false });
  // force_https is on at the domain itself, not in proxy_config: an untouched
  // switch must not write it there either.
  assert.equal(proxyConfigChanges(stored, { ...unchanged, websocket: undefined, force_https: undefined, ...switchChanges(filled, filled) }), undefined);
});

const domain = { id: 1, server_id: 's1', port: 8080, proxied: true, websocket: false, force_https: true, proxy_config: stored } as Domain;
const access = accessDraftFromConfig(stored);
const context: DomainFormContext = {
  filledSwitches: { websocket: true, force_https: true }, proxySupported: true, access: { draft: access, baseline: access },
};
const edits: DomainFormEdits = {
  server_id: 's1', port: '8080', upstream_scheme: '', proxied: 'on', websocket: true, force_https: true,
  max_body_size: '10m', access_log: '', error_log_level: '', tls_wildcard: false,
  custom_request_headers: [{ key: 'X-A', value: '1' }, { key: 'X-B', value: '2' }], routes: [],
};

test('the domain save leaves untouched switches out of the whole body', () => {
  assert.deepEqual(domainUpdate(domain, edits, context), {});
  assert.deepEqual(domainUpdate(domain, { ...edits, port: '9090' }, context), { port: 9090 });
  assert.deepEqual(domainUpdate(domain, { ...edits, force_https: false }, context), { force_https: false });
  assert.deepEqual(domainUpdate(domain, { ...edits, websocket: false }, context), { websocket: false, proxy_config: { websocket: false } });
});

test('the domain save sends server, scheme, proxied and access changes', () => {
  assert.deepEqual(domainUpdate(domain, { ...edits, server_id: 's2', upstream_scheme: 'https', proxied: 'off' }, context),
    { server_id: 's2', proxied: false, proxy_config: { upstream_scheme: 'https' } });
  assert.deepEqual(domainUpdate(domain, { ...edits, proxied: 'off' }, { ...context, proxySupported: false }), {});
  const copied = { ...access, authUser: 'ops', passwordFrom: { id: 7, fqdn: 'b.example.com' } };
  const body = domainUpdate(domain, edits, { ...context, access: { draft: copied, baseline: access } });
  assert.equal(body.basic_auth_from, 7);
  assert.deepEqual(Object.keys(body.proxy_config ?? {}), ['basic_auth']);
  // A cert-only domain has no port, scheme or proxied choice to change.
  assert.deepEqual(domainUpdate({ ...domain, cert_only: true }, { ...edits, port: '', upstream_scheme: 'https', proxied: 'off' }, context), {});
});
