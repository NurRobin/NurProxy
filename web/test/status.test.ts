import assert from 'node:assert/strict';
import test from 'node:test';
import { agentHealth, domainServing, effectiveDomainStatus, domainUrgency } from '../src/lib/status.ts';

const agents = {
  up: { status: 'adopted', caddy_running: true },
  off: { status: 'offline' },
  stopped: { status: 'adopted', caddy_running: false },
  existing: { status: 'adopted', caddy_running: false, proxy_mode: 'existing' },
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
