import assert from 'node:assert/strict';
import test from 'node:test';
import { formatSpan, spanParts } from '../src/lib/offlineStart.ts';

test('spanParts keeps the two largest units', () => {
  const cases: [number, string][] = [
    [0, '0 second'],
    [-5, '0 second'],
    [42, '42 second'],
    [60, '1 minute'],
    [61, '1 minute 1 second'],
    [3600, '1 hour'],
    [3660, '1 hour 1 minute'],
    [9000, '2 hour 30 minute'],
    [86400, '1 day'],
    [90061, '1 day 1 hour'],
    [86460, '1 day'],
    [12.9, '12 second'],
  ];
  for (const [seconds, want] of cases) {
    const got = spanParts(seconds).map((p) => `${p.value} ${p.unit}`).join(' ');
    assert.equal(got, want, `${seconds} s`);
  }
});

test('formatSpan writes the units in the dashboard language', () => {
  assert.match(formatSpan(9000, 'en'), /^2 hr 30 min$/);
  assert.match(formatSpan(9000, 'de'), /^2 Std\.? 30 Min\.?$/);
});
