import assert from 'node:assert/strict';
import test from 'node:test';
import { effectiveSetting, failoverAfter, failoverTimingsShown, followStored, retentionChoices, secondsValid, sessionChoices } from '../src/lib/settings-timing.ts';

const defaults = { failover_grace: '30', failover_failback: 'true', failover_failback_delay: '300', failover_settle: '90', agent_offline_timeout: '90' };

test('session choices keep a value set elsewhere', () => {
  assert.deepEqual(sessionChoices(168), [8, 24, 168, 720]);
  assert.deepEqual(sessionChoices(72), [8, 24, 72, 168, 720]);
  assert.deepEqual(sessionChoices(Number.NaN), [8, 24, 168, 720]);
});

test('retention choices keep a value set elsewhere, unlimited last', () => {
  assert.deepEqual(retentionChoices(90), [30, 90, 180, 365, 0]);
  assert.deepEqual(retentionChoices(0), [30, 90, 180, 365, 0]);
  assert.deepEqual(retentionChoices(14), [14, 30, 90, 180, 365, 0]);
  assert.deepEqual(retentionChoices(Number.NaN), [30, 90, 180, 365, 0]);
});

test('a setting takes its stored value, else the default', () => {
  assert.equal(effectiveSetting('failover_grace', { failover_grace: '45' }, defaults), '45');
  assert.equal(effectiveSetting('failover_grace', { failover_grace: ' ' }, defaults), '30');
  assert.equal(effectiveSetting('failover_grace', {}, defaults), '30');
  assert.equal(effectiveSetting('failover_grace', {}), undefined, 'older orchestrator: unknown');
});

test('failover timings show with backups or a changed value', () => {
  const cases: [string, boolean, Record<string, string>, Record<string, string> | undefined, boolean][] = [
    ['no backups, nothing stored', false, {}, defaults, false],
    ['no backups, stored equals default', false, { failover_grace: '30', failover_failback: 'true' }, defaults, false],
    ['no backups, changed value', false, { failover_grace: '60' }, defaults, true],
    ['failback turned off', false, { failover_failback: 'false' }, defaults, true],
    ['a domain has backups', true, {}, defaults, true],
    ['defaults unknown: a stored value alone says nothing', false, { failover_grace: '60' }, undefined, false],
  ];
  for (const [name, backups, stored, defs, want] of cases) assert.equal(failoverTimingsShown(backups, stored, defs), want, name);
});

test('failover happens after offline timeout plus grace', () => {
  assert.equal(failoverAfter('90', '30'), 120);
  assert.equal(failoverAfter('90', '0'), 90);
  assert.equal(failoverAfter('', '30'), undefined);
  assert.equal(failoverAfter('abc', '30'), undefined);
  assert.equal(failoverAfter(undefined, '30'), undefined);
});

test('timing values are whole seconds within the API limits', () => {
  assert.equal(secondsValid('agent_offline_timeout', '5'), false);
  assert.equal(secondsValid('agent_offline_timeout', '10'), true);
  assert.equal(secondsValid('agent_offline_timeout', '86401'), false);
  assert.equal(secondsValid('failover_grace', '0'), true);
  assert.equal(secondsValid('failover_grace', '1.5'), false);
  assert.equal(secondsValid('failover_grace', '-1'), false);
  assert.equal(secondsValid('failover_failback', 'true'), true, 'not a seconds field');
});

test('fields follow a stored change only where the viewer has not typed', () => {
  const keys = ['reconciler_interval', 'agent_offline_timeout', 'failover_grace'] as const;
  const seen = { reconciler_interval: '60', agent_offline_timeout: '90', failover_grace: '30' };
  // Another section was saved: same stored values, the typed interval stays.
  const typed = { ...seen, reconciler_interval: '45' };
  assert.equal(followStored(keys, typed, seen, { ...seen }, defaults), typed);
  // Stored values that changed elsewhere reach untouched fields only.
  assert.deepEqual(
    followStored(keys, typed, seen, { reconciler_interval: '120', agent_offline_timeout: '120', failover_grace: '30' }, defaults),
    { reconciler_interval: '45', agent_offline_timeout: '120', failover_grace: '30' },
  );
  // A partial save: the stored field settles, the refused one keeps its input.
  const partial = { reconciler_interval: '45', agent_offline_timeout: '5', failover_grace: '30' };
  assert.deepEqual(followStored(keys, partial, seen, { ...seen, reconciler_interval: '45' }, defaults), partial);
  // An emptied field saved as its default shows that default again.
  const emptied = { ...seen, failover_grace: '' };
  const before = { ...seen, failover_grace: '45' };
  assert.deepEqual(followStored(keys, emptied, before, seen, defaults), seen);
});
