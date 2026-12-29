import assert from 'node:assert/strict';
import test from 'node:test';
import {
  clientIPHeaderMissing, dnsModeKey, domainClientIPMissing, hasConnector, isTunnelEdge, subdomainLevels,
  tunnelAccessSaveError, tunnelRefusal, tunnelStatusView, tunnelWarnings, TUNNEL_REFUSAL_CODES,
} from '../src/lib/tunnel.ts';
import { agentRows } from '../src/lib/topology.ts';
import type { Agent } from '../src/lib/types.ts';

test('refusal: tunnel codes are read with hostname and zone, other errors are not', () => {
  assert.equal(tunnelRefusal(undefined), null);
  assert.equal(tunnelRefusal({ error: 'zone not found' }), null);
  assert.equal(tunnelRefusal({ error: 'x', code: 'provider_in_use' }), null);
  const r = tunnelRefusal({ error: 'app.example.com: zone in another account', code: 'tunnel_zone_not_in_account', hostname: 'app.example.com', zone: 'example.com' });
  assert.deepEqual(r, {
    code: 'tunnel_zone_not_in_account', rawCode: 'tunnel_zone_not_in_account', message: 'app.example.com: zone in another account',
    hostname: 'app.example.com', zone: 'example.com', more: [],
  });
});

test('refusal: an unknown tunnel code is "other", the server text stays', () => {
  const r = tunnelRefusal({ error: 'new reason', code: 'tunnel_something_new' });
  assert.equal(r?.code, 'other');
  assert.equal(r?.rawCode, 'tunnel_something_new');
  assert.equal(r?.message, 'new reason');
});

test('refusal: an assignment that refused several domains lists the others', () => {
  const r = tunnelRefusal({
    error: 'a', code: 'tunnel_proxied_required', hostname: 'a.example.com', zone: 'example.com',
    domains: [{ code: 'tunnel_proxied_required', hostname: 'a.example.com' }, { code: 'tunnel_wildcard_unsupported', hostname: '*.example.com' }, 'junk'],
  });
  assert.deepEqual(r?.more, [{ code: 'tunnel_wildcard_unsupported', hostname: '*.example.com' }]);
});

test('every refusal code the orchestrator sends has its own entry', () => {
  for (const code of ['tunnel_zone_not_in_account', 'tunnel_zone_provider_unsupported', 'tunnel_proxied_required',
    'tunnel_force_https_without_tls', 'tunnel_wildcard_unsupported', 'tunnel_failover_unsupported', 'tunnel_provider_in_use',
    'tunnel_provider_account_in_use']) {
    assert.ok((TUNNEL_REFUSAL_CODES as readonly string[]).includes(code), code);
  }
});

test('save error: an account change of an access in use marks its field with that reason', () => {
  const body = { error: 'the account of a tunnel access that carries agent tunnels cannot change', code: 'tunnel_provider_account_in_use', field: 'account_id' };
  assert.deepEqual(tunnelAccessSaveError(body), { field: { key: 'account_id', reason: 'accountInUse' }, accountInUse: true, permission: undefined });
  assert.equal(tunnelRefusal(body)?.code, 'tunnel_provider_account_in_use');
  // Without a field the account field is marked all the same.
  assert.deepEqual(tunnelAccessSaveError({ code: 'tunnel_provider_account_in_use' }).field, { key: 'account_id', reason: 'accountInUse' });
});

test('save error: a missing config field stays "required", a permission is passed on, the rest marks nothing', () => {
  assert.deepEqual(tunnelAccessSaveError({ error: 'api_token is required', config_field: 'api_token' }),
    { field: { key: 'api_token', reason: 'required' }, accountInUse: false, permission: undefined });
  assert.deepEqual(tunnelAccessSaveError({ error: 'x', permission: 'Cloudflare Tunnel: Edit' }),
    { field: undefined, accountInUse: false, permission: 'Cloudflare Tunnel: Edit' });
  assert.deepEqual(tunnelAccessSaveError(undefined), { accountInUse: false });
  assert.deepEqual(tunnelAccessSaveError({ error: 'boom' }), { field: undefined, accountInUse: false, permission: undefined });
});

test('warnings: only well-formed entries', () => {
  assert.deepEqual(tunnelWarnings(null), []);
  assert.deepEqual(tunnelWarnings({ id: 1 }), []);
  assert.deepEqual(tunnelWarnings({ warnings: null }), []);
  const w = { code: 'tunnel_multilevel_subdomain', message: 'm', hostname: 'a.b.example.com', link: 'https://x' };
  assert.deepEqual(tunnelWarnings({ warnings: [w, { code: 1 }, null] }), [w]);
});

test('status: connector missing beats everything, down before the tunnel exists is pending', () => {
  const base = { status: 'active', connector_missing: false, external_id: 't1' };
  assert.deepEqual(tunnelStatusView(base), { key: 'connected', tone: 'ok' });
  assert.deepEqual(tunnelStatusView({ ...base, connector_missing: true }), { key: 'connectorMissing', tone: 'warning' });
  assert.deepEqual(tunnelStatusView({ ...base, status: 'degraded' }), { key: 'degraded', tone: 'warning' });
  assert.deepEqual(tunnelStatusView({ ...base, status: 'error' }), { key: 'error', tone: 'danger' });
  assert.deepEqual(tunnelStatusView({ ...base, status: 'down' }), { key: 'down', tone: 'danger' });
  assert.deepEqual(tunnelStatusView({ ...base, status: 'down', external_id: '' }), { key: 'pending', tone: 'neutral' });
  assert.deepEqual(tunnelStatusView({ ...base, status: 'down', report: { type: 'cloudflare', state: 'starting', connections: 0 } }), { key: 'starting', tone: 'neutral' });
  assert.deepEqual(tunnelStatusView({ ...base, status: 'weird' }), { key: 'unknown', tone: 'neutral' });
});

test('tunnel edge and connector', () => {
  assert.equal(isTunnelEdge({ dns_mode: 'tunnel' }), true);
  assert.equal(isTunnelEdge({ dns_mode: 'static' }), false);
  assert.equal(isTunnelEdge(null), false);
  assert.equal(hasConnector({ features: ['backend_probes', 'tunnel_cloudflared'] }), true);
  assert.equal(hasConnector({}), false);
});

test('client IP: only a known missing capability counts', () => {
  assert.equal(clientIPHeaderMissing(null), false);
  assert.equal(clientIPHeaderMissing({ status: 'adopted' }), false);
  assert.equal(clientIPHeaderMissing({ status: 'pending', proxy_capabilities: {} }), false);
  assert.equal(clientIPHeaderMissing({ status: 'adopted', proxy_capabilities: {} }), true);
  assert.equal(clientIPHeaderMissing({ status: 'adopted', proxy_capabilities: { client_ip_header: false } }), true);
  assert.equal(clientIPHeaderMissing({ status: 'offline', proxy_capabilities: { client_ip_header: true } }), false);
});

test('client IP at a domain: proxied or tunnel edge, not cert-only or raw config', () => {
  const old = { status: 'adopted', proxy_capabilities: { client_ip_header: false } };
  const tunnelOld = { ...old, dns_mode: 'tunnel' };
  const fine = { status: 'adopted', proxy_capabilities: { client_ip_header: true }, dns_mode: 'tunnel' };
  assert.equal(domainClientIPMissing({ proxied: true }, old), true);
  assert.equal(domainClientIPMissing({ proxied: null }, old), false);
  assert.equal(domainClientIPMissing({ proxied: false }, old), false);
  assert.equal(domainClientIPMissing({ proxied: null }, tunnelOld), true);
  assert.equal(domainClientIPMissing({ proxied: true }, fine), false);
  assert.equal(domainClientIPMissing({ proxied: true, cert_only: true }, old), false);
  assert.equal(domainClientIPMissing({ proxied: true, manual_config: true }, old), false);
});

test('subdomain levels', () => {
  assert.equal(subdomainLevels(''), 0);
  assert.equal(subdomainLevels('@'), 0);
  assert.equal(subdomainLevels('app'), 1);
  assert.equal(subdomainLevels('a.b'), 2);
  assert.equal(subdomainLevels('a.b.'), 2);
});

test('texts: every refusal has title, explanation and next step in both languages; the wiki page is listed', async () => {
  const { default: en } = await import('../src/locales/en.json', { with: { type: 'json' } });
  const { default: de } = await import('../src/locales/de.json', { with: { type: 'json' } });
  const { TOPICS } = await import('../src/lib/wiki.ts');
  const slugs = TOPICS.map((x) => x.slug);
  for (const [lang, d] of [['en', en], ['de', de]] as const) {
    const refusals = d.tunnel.refusal as Record<string, { title?: string; body?: string; next?: string }>;
    for (const code of TUNNEL_REFUSAL_CODES) {
      const r = refusals[code];
      assert.ok(r?.title && r.body && r.next, `${lang}: tunnel.refusal.${code}`);
    }
    assert.ok(d.tunnel.warning.tunnel_multilevel_subdomain.body, `${lang}: multi-level warning`);
    assert.ok(d.tunnelAccess.accountInUseField, `${lang}: tunnelAccess.accountInUseField`);
    // Same number of lines as the server's tunnel.Info.Permissions, so none falls back to English.
    assert.equal(d.tunnelAccess.types.cloudflare.permissions.length, 4, `${lang}: permissions`);
    for (const key of ['connected', 'degraded', 'down', 'starting', 'pending', 'error', 'connectorMissing', 'unknown']) {
      assert.ok((d.tunnel.state as Record<string, string>)[key], `${lang}: tunnel.state.${key}`);
    }
  }
  assert.ok(slugs.includes('cloudflare-tunnel'), 'wiki page cloudflare-tunnel is not listed');
});

test('the anchor mode label names tunnel edges', () => {
  assert.equal(dnsModeKey('tunnel'), 'tunnel.mode');
  assert.equal(dnsModeKey('ddns'), 'setup.ddns');
  assert.equal(dnsModeKey('static'), 'setup.static');
  assert.equal(dnsModeKey(undefined), 'setup.static');
});

test('the topology inspector shows a tunnel edge as one', () => {
  const agent = { fqdn: 'edge1.example.com', dns_mode: 'tunnel' } as Agent;
  const rows = Object.fromEntries(agentRows((key) => key, agent, 'now', 2));
  assert.equal(rows['agents.dnsMode'], 'tunnel.mode');
  assert.equal(rows['nav.servers'], '2');
});
