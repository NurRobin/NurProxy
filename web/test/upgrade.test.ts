import assert from 'node:assert/strict';
import test from 'node:test';
import { hostUpdateCommand, updateOnHost, upgradeErrorInfo, isPrerelease, outdatedAgents, rolloutRunning, upgradeActive, upgradeAvailability, upgradeTone } from '../src/lib/upgrade.ts';
import type { Agent, AgentUpgrade, AgentUpgradeState } from '../src/lib/types.ts';

const upgrade = (state: AgentUpgradeState) => ({ id: 'u1', agent_id: 'a1', state } as AgentUpgrade);
const agent = (extra: Partial<Agent>) => ({ id: 'a1', status: 'adopted', ...extra } as Agent);

test('upgradeActive covers exactly the non-terminal states', () => {
  for (const s of ['requested', 'downloading', 'installed', 'restarting'] as const) assert.equal(upgradeActive(upgrade(s)), true, s);
  for (const s of ['done', 'failed', 'rolled_back'] as const) assert.equal(upgradeActive(upgrade(s)), false, s);
  assert.equal(upgradeActive(undefined), false);
});

test('upgradeTone maps states to progress, success and danger', () => {
  assert.equal(upgradeTone('downloading'), 'progress');
  assert.equal(upgradeTone('done'), 'success');
  assert.equal(upgradeTone('failed'), 'danger');
  assert.equal(upgradeTone('rolled_back'), 'danger');
});

test('upgradeAvailability', () => {
  assert.deepEqual(upgradeAvailability(agent({})), { allowed: true });
  assert.deepEqual(upgradeAvailability(agent({ status: 'pending' })), { allowed: false, reason: 'not_adopted' });
  assert.deepEqual(upgradeAvailability(agent({ upgrade: upgrade('restarting') })), { allowed: false, reason: 'in_progress' });
  assert.deepEqual(upgradeAvailability(agent({ upgrade: upgrade('failed') })), { allowed: true });
  assert.deepEqual(
    upgradeAvailability(agent({ self_update: { supported: false, reason: 'running in a container' } })),
    { allowed: false, reason: 'unsupported', detail: 'running in a container' },
  );
  assert.deepEqual(upgradeAvailability(agent({ self_update: { supported: true } })), { allowed: true });
});

test('outdatedAgents skips pending agents', () => {
  const list = [
    agent({ id: 'a', version_status: 'outdated' }),
    agent({ id: 'b', version_status: 'current' }),
    agent({ id: 'c', status: 'pending', version_status: 'outdated' }),
  ];
  assert.deepEqual(outdatedAgents(list).map((a) => a.id), ['a']);
});

test('rolloutRunning', () => {
  assert.equal(rolloutRunning(null), false);
  assert.equal(rolloutRunning({ state: 'running' } as never), true);
  assert.equal(rolloutRunning({ state: 'failed' } as never), false);
});

test('isPrerelease recognizes -rc and -beta release versions only', () => {
  for (const v of ['1.4.0-rc.1', 'v0.6.0-beta.2']) assert.equal(isPrerelease(v), true, v);
  for (const v of ['1.4.0', 'v1.4.0', 'dev', '', undefined]) assert.equal(isPrerelease(v), false, String(v));
});

test('package installs are updated on the host, with the package manager command', () => {
  const deb = agent({ self_update: { supported: false, install_kind: 'deb' } });
  assert.equal(updateOnHost(deb), true);
  assert.match(hostUpdateCommand(deb) ?? '', /sudo apt install --only-upgrade nurproxy-agent/);
  assert.equal(hostUpdateCommand(agent({ self_update: { supported: false, install_kind: 'container' } })), null);
  assert.equal(updateOnHost(agent({ self_update: { supported: true, install_kind: 'standalone' } })), false);
  assert.equal(updateOnHost(agent({})), false, 'older agents that report nothing are offered the button');
});

test('rollout errors are read once, in plain words', () => {
  assert.deepEqual(upgradeErrorInfo('rolled back: health proof missing after 3m0s'), { kind: 'unhealthy', minutes: 3, rolledBack: true });
  assert.deepEqual(upgradeErrorInfo('upgrade rolled_back: the new agent did not report healthy within 3m0s'), { kind: 'unhealthy', minutes: 3, rolledBack: true });
  assert.deepEqual(upgradeErrorInfo('upgrade failed: download: 404'), { kind: 'other', text: 'download: 404' });
});
