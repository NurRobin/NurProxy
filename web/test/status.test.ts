import assert from 'node:assert/strict';
import test from 'node:test';
import { agentHealth, backendApplies, backendState, cannotApply, domainBackend, domainDnsRecord, domainServing, effectiveDomainStatus, domainUrgency } from '../src/lib/status.ts';

const agents = {
  up: { status: 'adopted', caddy_running: true },
  off: { status: 'offline' },
  stopped: { status: 'adopted', caddy_running: false },
  existing: { status: 'adopted', caddy_running: false, proxy_mode: 'existing' },
  tunnelDown: { status: 'adopted', caddy_running: true, tunnel: { status: 'down', down: true } },
  noReload: { status: 'adopted', proxy_mode: 'existing', proxy_permissions: { checked: true, ok: false, can_reload: false } },
};
const of = (sid: string) => (agents as Record<string, { status: string }>)[sid];

test('serving follows the agent of the active server', () => {
  const cases: [string, { server_id: string; active_server_id?: string }, string][] = [
    ['healthy agent', { server_id: 'up' }, 'served'],
    ['offline agent', { server_id: 'off' }, 'agent_offline'],
    ['failed over to a healthy agent', { server_id: 'off', active_server_id: 'up' }, 'served'],
    ['stopped built-in proxy', { server_id: 'stopped' }, 'proxy_down'],
    ['existing-mode proxy has no Caddy flag', { server_id: 'existing' }, 'served'],
    ['tunnel down', { server_id: 'tunnelDown' }, 'tunnel_down'],
    ['unknown server', { server_id: 'nope' }, 'served'],
    ['existing agent without reload right', { server_id: 'noReload' }, 'not_applied'],
  ];
  for (const [name, d, want] of cases) assert.equal(domainServing(d, of), want, name);
});

test('effective status: not served replaces active/limited/pending, keeps error and deleting', () => {
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'agent_offline'), 'not_served');
  assert.equal(effectiveDomainStatus({ status: 'degraded' }, 'proxy_down'), 'not_served');
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'tunnel_down'), 'not_served');
  assert.equal(effectiveDomainStatus({ status: 'error' }, 'proxy_down'), 'error');
  assert.equal(effectiveDomainStatus({ status: 'deleting' }, 'agent_offline'), 'deleting');
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'served'), 'active');
  assert.ok(domainUrgency('not_served') < domainUrgency('degraded'));
  assert.ok(domainUrgency('degraded') < domainUrgency('active'));
});

test('agent health: a stopped built-in proxy is an error', () => {
  assert.equal(agentHealth(agents.stopped), 'error');
  assert.equal(agentHealth(agents.tunnelDown), 'error');
  assert.equal(agentHealth(agents.existing), 'online');
  assert.equal(agentHealth(agents.up), 'online');
});

test('an agent that cannot reload its host proxy keeps serving, but changes are not applied', () => {
  assert.equal(cannotApply(agents.noReload), true);
  assert.equal(cannotApply(agents.existing), false);
  const tooLarge = { status: 'adopted', caddy_running: true, config_too_large: { bytes: 5 << 20, limit: 4 << 20, since: '' } };
  assert.equal(cannotApply(tooLarge), true);
  assert.equal(agentHealth(tooLarge), 'degraded');
  assert.equal(cannotApply({ ...tooLarge, status: 'offline' }), false);
  assert.equal(cannotApply({ ...agents.noReload, proxy_mode: 'built-in' }), false);
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'not_applied'), 'not_applied');
  // An error or a limited domain says more than "not applied".
  assert.equal(effectiveDomainStatus({ status: 'error' }, 'not_applied'), 'error');
  assert.equal(effectiveDomainStatus({ status: 'degraded' }, 'not_applied'), 'degraded');
  assert.ok(domainUrgency('not_applied') < domainUrgency('active'));
});

test('a server without probes is unknown, never reachable', () => {
  const ok = { ok: true }, down = { ok: false };
  const cases: [string, { probes?: { ok: boolean }[] }, boolean, string][] = [
    ['every port answers', { probes: [ok, ok] }, true, 'ok'],
    ['one port does not', { probes: [ok, down] }, true, 'down'],
    ['older agent: no probes at all', {}, true, 'unknown'],
    ['agent checks, but not this server yet', { probes: [] }, true, 'unknown'],
    ['nothing uses the server', { probes: [] }, false, 'unused'],
    ['nothing uses the server, older agent', {}, false, 'unused'],
  ];
  for (const [name, server, inUse, want] of cases) assert.equal(backendState(server, inUse), want, name);
});

const probed = (sid: string) => ({
  s1: { probes: [{ port: 9000, ok: false, since: '2026-11-30T13:20:00Z' }, { port: 9001, ok: true }] },
  s2: { probes: [{ port: 8080, ok: false }] },
  bare: {},
} as Record<string, { probes?: { port: number; ok: boolean; since?: string }[] }>)[sid];

test('domainBackend finds the unreachable upstream of a domain', () => {
  const base = { server_id: 's1', port: 9000 };
  assert.deepEqual(domainBackend(base, probed), { serverId: 's1', port: 9000, since: '2026-11-30T13:20:00Z' });
  assert.equal(domainBackend({ server_id: 's1', port: 9001 }, probed), undefined, 'reachable port');
  assert.equal(domainBackend({ server_id: 'bare', port: 9000 }, probed), undefined, 'no probes says nothing');
  assert.equal(domainBackend({ server_id: 'gone', port: 9000 }, probed), undefined, 'unknown server');
  assert.equal(domainBackend({ server_id: 's1', active_server_id: 'bare', port: 9000 }, probed), undefined, 'failed over: the active server counts');
  assert.deepEqual(
    domainBackend({ server_id: 's1', port: 9001, proxy_config: { routes: [{ path: '/api', server_id: 's2', port: 8080 }] } }, probed),
    { serverId: 's2', port: 8080, since: undefined, path: '/api' },
  );
  assert.equal(domainBackend({ ...base, proxy_config: { routes: [{ path: '/api', server_id: 's2', port: 8080 }] } }, probed)?.path, undefined, 'the own upstream comes first');
  assert.equal(domainBackend({ ...base, cert_only: true }, probed), undefined, 'cert-only has no upstream');
  assert.equal(domainBackend({ ...base, manual_config: true }, probed), undefined, 'pinned config');
  assert.equal(domainBackend({ ...base, manual_artifact: true }, probed), undefined, 'pinned artifact');
});

test('effective status: an unreachable backend is not served, a route backend limited', () => {
  const own = { serverId: 's1', port: 9000 };
  const route = { serverId: 's2', port: 8080, path: '/api' };
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'served', own), 'not_served');
  assert.equal(effectiveDomainStatus({ status: 'degraded' }, 'served', own), 'not_served');
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'served', route), 'degraded');
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'not_applied', own), 'not_served', 'worse than changes not applied');
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'served', undefined), 'active');
  // The exceptions: something else already is the reason.
  for (const status of ['error', 'pending', 'deleting']) {
    assert.equal(effectiveDomainStatus({ status }, 'served', own), status, status);
    assert.equal(backendApplies({ status }, 'served', own), false, status);
  }
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'agent_offline', route), 'not_served');
  assert.equal(backendApplies({ status: 'active' }, 'agent_offline', own), false, 'agent offline');
  assert.equal(backendApplies({ status: 'active' }, 'proxy_down', own), false, 'proxy stopped');
  assert.equal(backendApplies({ status: 'active' }, 'served', own), true);
});

test('the DNS record of a domain is its CNAME or its apex address records', () => {
  const cases: [string, Parameters<typeof domainDnsRecord>[0], string][] = [
    ['no record', {}, 'none'],
    ['created CNAME', { dns_record_id: 'r1', dns_managed: true }, 'managed'],
    ['adopted CNAME', { dns_record_id: 'r1', dns_managed: false }, 'adopted'],
    ['apex A and AAAA created', { apex_records: [{ managed: true }, { managed: true }] }, 'managed'],
    ['apex with one adopted record', { apex_records: [{ managed: true }, { managed: false }] }, 'adopted'],
    ['apex without records yet', { apex_records: [] }, 'none'],
  ];
  for (const [name, d, want] of cases) assert.equal(domainDnsRecord(d), want, name);
});
