import assert from 'node:assert/strict';
import test from 'node:test';
import { latestOnly } from '../src/lib/latest.ts';

const later = <T>(ms: number, value: T, fail = false) =>
  new Promise<T>((resolve, reject) => setTimeout(() => (fail ? reject(new Error(String(value))) : resolve(value)), ms));

test('a slow answer to an older request never arrives', async () => {
  const latest = latestOnly();
  const seen: string[] = [];
  void latest(later(30, 'old')).then((v) => seen.push(v));
  void latest(later(5, 'new')).then((v) => seen.push(v));
  await later(60, null);
  assert.deepEqual(seen, ['new']);
});

test('an older request that fails late is dropped as well', async () => {
  const latest = latestOnly();
  const seen: string[] = [];
  void latest(later(30, 'old', true)).catch(() => seen.push('old failed'));
  void latest(later(5, 'new')).then((v) => seen.push(v));
  await later(60, null);
  assert.deepEqual(seen, ['new']);
});

test('the newest request passes its answer and its error through', async () => {
  const latest = latestOnly();
  assert.equal(await latest(later(1, 'only')), 'only');
  await assert.rejects(latest(later(1, 'boom', true)), /boom/);
});

test('two guards do not supersede each other', async () => {
  const a = latestOnly();
  const b = latestOnly();
  const [x, y] = await Promise.all([a(later(10, 'a')), b(later(1, 'b'))]);
  assert.deepEqual([x, y], ['a', 'b']);
});
