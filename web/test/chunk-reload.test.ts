import { test } from 'node:test';
import assert from 'node:assert/strict';
import { shouldReloadForChunkError, RELOAD_GUARD_MS } from '../src/lib/chunk-reload.ts';

test('a failed chunk load reloads unless it would loop or lose edits', () => {
  const now = 1_000_000;
  const cases: Array<[string, number | null, boolean, boolean]> = [
    ['first failure', null, false, true],
    ['failure long after the last reload', now - RELOAD_GUARD_MS, false, true],
    ['failure right after a reload (loop)', now - 1_000, false, false],
    ['unsaved edits on screen', null, true, false],
    ['clock went backwards', now + 5_000, false, true],
  ];
  for (const [name, last, unsaved, want] of cases) {
    assert.equal(shouldReloadForChunkError(now, last, unsaved), want, name);
  }
});
