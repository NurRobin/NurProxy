import assert from 'node:assert/strict';
import test from 'node:test';
import { computeAttention, attentionTitle } from '../src/lib/attention.ts';
import type { Agent, ConfigArtifact, Domain } from '../src/lib/types.ts';

const agent = (id: string, status: Agent['status'], extra: Partial<Agent> = {}) =>
  ({ id, name: id, fqdn: `${id}.test`, status, ...extra }) as Agent;
const domain = (id: number, status: Domain['status'], server_id = 's1', extra: Partial<Domain> = {}) =>
  ({ id, subdomain: `d${id}`, zone_id: 'z', server_id, port: 80, status, ...extra }) as Domain;
const artifact = (id: string, extra: Partial<ConfigArtifact>) =>
  ({ id, agent_id: 'a1', enabled: true, drifted: false, apply_state: 'live', ...extra }) as ConfigArtifact;

const healthy = { agents: [agent('a1', 'adopted')], domains: [domain(1, 'active')], artifacts: [artifact('x', {})] };

test('a healthy fleet needs no attention', () => {
  const a = computeAttention(healthy);
  assert.equal(a.total, 0);
  assert.equal(a.unknown, false);
  assert.equal(attentionTitle(a), 'NurProxy');
});

test('each problem class alone makes the total non-zero', () => {
  const cases: [string, Parameters<typeof computeAttention>[0], keyof ReturnType<typeof computeAttention>][] = [
    ['degraded domain', { ...healthy, domains: [domain(1, 'degraded')] }, 'domainDegraded'],
    ['domain error', { ...healthy, domains: [domain(1, 'error')] }, 'domainErrors'],
    ['offline agent', { ...healthy, agents: [agent('a1', 'offline')] }, 'agentsOffline'],
    ['agent error', { ...healthy, agents: [agent('a1', 'error')] }, 'agentErrors'],
    ['limited agent', { ...healthy, agents: [agent('a1', 'adopted', { last_error: 'reload denied' })] }, 'agentsDegraded'],
    ['drift flag', { ...healthy, artifacts: [artifact('x', { drifted: true })] }, 'drifted'],
    ['drift state', { ...healthy, artifacts: [artifact('x', { apply_state: 'drifted' })] }, 'drifted'],
    ['apply failed', { ...healthy, artifacts: [artifact('x', { apply_state: 'apply_failed' })] }, 'applyFailed'],
  ];
  for (const [name, input, key] of cases) {
    const a = computeAttention(input);
    assert.equal(a[key], 1, name);
    assert.equal(a.total, 1, name);
    assert.equal(attentionTitle(a), '(1) NurProxy', name);
  }
});

test('pending agents, deleting domains and disabled artifacts are not problems', () => {
  const a = computeAttention({
    agents: [agent('a1', 'adopted'), agent('a2', 'pending')],
    domains: [domain(1, 'deleting'), domain(2, 'pending')],
    artifacts: [artifact('x', { enabled: false, drifted: true })],
  });
  assert.equal(a.total, 0);
  assert.equal(a.pendingAgents, 1);
});

test('domains served by an offline agent are counted as affected, following failover', () => {
  const a = computeAttention({
    agents: [agent('a1', 'offline'), agent('a2', 'adopted')],
    domains: [
      domain(1, 'active', 's1'),
      domain(2, 'active', 's1', { active_server_id: 's2' }), // failed over away
      domain(3, 'active', 's2'),
    ],
    artifacts: [],
    serverAgent: { s1: 'a1' },
  });
  assert.equal(a.agentsOffline, 1);
  assert.equal(a.affectedDomains, 1);
  assert.equal(a.total, 1);
});

test('a single failed artifact is linkable, several are not', () => {
  assert.equal(computeAttention({ ...healthy, artifacts: [artifact('x', { apply_state: 'apply_failed' })] }).applyFailedId, 'x');
  assert.equal(computeAttention({ ...healthy, artifacts: [
    artifact('x', { apply_state: 'apply_failed' }), artifact('y', { apply_state: 'apply_failed' }),
  ] }).applyFailedId, undefined);
});

test('a failed poll marks the state unknown, never green', () => {
  const a = computeAttention({ ...healthy, failing: true });
  assert.equal(a.unknown, true);
  assert.equal(attentionTitle(a), '(?) NurProxy');
});
