import assert from 'node:assert/strict';
import test from 'node:test';
import { agentHealth, backendState, cannotApply, domainServing, effectiveDomainStatus, domainUrgency } from '../src/lib/status.ts';

const agents = {
  up: { status: 'adopted', caddy_running: true },
  off: { status: 'offline' },
  stopped: { status: 'adopted', caddy_running: false },
  existing: { status: 'adopted', caddy_running: false, proxy_mode: 'existing' },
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
    ['unknown server', { server_id: 'nope' }, 'served'],
    ['existing agent without reload right', { server_id: 'noReload' }, 'not_applied'],
  ];
  for (const [name, d, want] of cases) assert.equal(domainServing(d, of), want, name);
});

test('effective status: not served replaces active/limited/pending, keeps error and deleting', () => {
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'agent_offline'), 'not_served');
  assert.equal(effectiveDomainStatus({ status: 'degraded' }, 'proxy_down'), 'not_served');
  assert.equal(effectiveDomainStatus({ status: 'error' }, 'proxy_down'), 'error');
  assert.equal(effectiveDomainStatus({ status: 'deleting' }, 'agent_offline'), 'deleting');
  assert.equal(effectiveDomainStatus({ status: 'active' }, 'served'), 'active');
  assert.ok(domainUrgency('not_served') < domainUrgency('degraded'));
  assert.ok(domainUrgency('degraded') < domainUrgency('active'));
});

test('agent health: a stopped built-in proxy is an error', () => {
  assert.equal(agentHealth(agents.stopped), 'error');
  assert.equal(agentHealth(agents.existing), 'online');
  assert.equal(agentHealth(agents.up), 'online');
});

test('an agent that cannot reload its host proxy keeps serving, but changes are not applied', () => {
  assert.equal(cannotApply(agents.noReload), true);
  assert.equal(cannotApply(agents.existing), false);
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
