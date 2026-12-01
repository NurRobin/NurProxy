import assert from 'node:assert/strict';
import test, { mock } from 'node:test';
import { FOLLOW_UP_DELAYS_MS, followUp } from '../src/lib/followUp.ts';

// Lets the awaited load() and the scheduling after it run.
const flush = async () => { for (let i = 0; i < 5; i++) await Promise.resolve(); };

async function advance(ms: number) {
  mock.timers.tick(ms);
  await flush();
}

function setup() {
  mock.timers.enable({ apis: ['setTimeout'] });
  const loads: number[] = [];
  let now = 0;
  const tick = async (ms: number) => { now += ms; await advance(ms); };
  return { loads, load: () => { loads.push(now); }, tick, now: () => now };
}

test('reloads at 250 ms, 750 ms, 1.75 s and 3.75 s, then ends', async (t) => {
  t.after(() => mock.timers.reset());
  const { loads, load, tick } = setup();
  let done = 0;
  followUp(load, { onDone: () => { done++; } });
  await tick(249);
  assert.deepEqual(loads, [], 'nothing before the first gap');
  await tick(1);
  for (let i = 0; i < 40; i++) await tick(100);
  assert.deepEqual(loads, [250, 750, 1750, 3750]);
  assert.equal(done, 1);
  assert.deepEqual([...FOLLOW_UP_DELAYS_MS], [250, 500, 1000, 2000]);
});

test('stops once the expected state is there', async (t) => {
  t.after(() => mock.timers.reset());
  const { loads, load, tick } = setup();
  let settled = false;
  let done = 0;
  followUp(() => { load(); if (loads.length === 2) settled = true; }, { settled: () => settled, onDone: () => { done++; } });
  for (let i = 0; i < 50; i++) await tick(100);
  assert.deepEqual(loads, [300, 800], 'no reload after the one that showed the new state');
  assert.equal(done, 1);
});

test('the first reload happens even if the page already looks settled', async (t) => {
  t.after(() => mock.timers.reset());
  const { loads, load, tick } = setup();
  followUp(load, { settled: () => true });
  for (let i = 0; i < 50; i++) await tick(100);
  assert.deepEqual(loads, [300]);
});

test('cancel stops further reloads and skips onDone', async (t) => {
  t.after(() => mock.timers.reset());
  const { loads, load, tick } = setup();
  let done = 0;
  const cancel = followUp(load, { onDone: () => { done++; } });
  await tick(300);
  cancel();
  for (let i = 0; i < 50; i++) await tick(100);
  assert.deepEqual(loads, [300]);
  assert.equal(done, 0);
});

test('a failing load does not end the sequence', async (t) => {
  t.after(() => mock.timers.reset());
  const { loads, tick, now } = setup();
  followUp(async () => { loads.push(now()); throw new Error('offline'); }, { delays: [100, 100, 100] });
  for (let i = 0; i < 10; i++) await tick(100);
  assert.deepEqual(loads, [100, 200, 300]);
});

test('waits for a slow load before the next gap starts', async (t) => {
  t.after(() => mock.timers.reset());
  mock.timers.enable({ apis: ['setTimeout'] });
  let release: () => void = () => {};
  let calls = 0;
  followUp(() => { calls++; return new Promise<void>((resolve) => { release = resolve; }); }, { delays: [100, 100] });
  await advance(100);
  assert.equal(calls, 1);
  await advance(1000);
  assert.equal(calls, 1, 'no second reload while the first is still loading');
  release();
  await flush();
  await advance(100);
  assert.equal(calls, 2);
});

test('no gaps: ends at once', () => {
  let done = 0;
  let loads = 0;
  followUp(() => { loads++; }, { delays: [], onDone: () => { done++; } });
  assert.equal(done, 1);
  assert.equal(loads, 0);
});
