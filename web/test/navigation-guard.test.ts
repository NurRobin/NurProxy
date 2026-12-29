import assert from 'node:assert/strict';
import test from 'node:test';
import { leavesEdits } from '../src/lib/navigation-guard.ts';

const at = (pathname: string, search = '') => ({ pathname, search });

test('which navigations would throw away a dirty form', () => {
  const cases: [string, ReturnType<typeof at>, ReturnType<typeof at>, string, boolean][] = [
    ['another page', at('/domains', '?edit=5'), at('/agents'), 'PUSH', true],
    ['palette: another domain', at('/domains', '?edit=5'), at('/domains', '?edit=7'), 'PUSH', true],
    ['palette: the list', at('/domains', '?edit=5'), at('/domains'), 'PUSH', true],
    ['palette: new domain', at('/domains', '?edit=5'), at('/domains', '?new=1'), 'PUSH', true],
    ['palette: a domain over the create form', at('/domains'), at('/domains', '?edit=7'), 'PUSH', true],
    ['browser back out of the dialog', at('/domains', '?edit=5'), at('/domains'), 'POP', true],
    ['the page closes its own dialog', at('/domains', '?edit=5'), at('/domains'), 'REPLACE', false],
    ['a tab of the same dialog', at('/domains', '?edit=5'), at('/domains', '?edit=5&tab=access'), 'PUSH', false],
    ['a filter', at('/domains', '?edit=5'), at('/domains', '?edit=5&status=error'), 'PUSH', false],
    ['the same place', at('/domains', '?edit=5'), at('/domains', '?edit=5'), 'PUSH', false],
  ];
  for (const [name, from, to, action, want] of cases) assert.equal(leavesEdits(from, to, action), want, name);
});
