import assert from 'node:assert/strict';
import test from 'node:test';

const { default: de } = await import('../src/locales/de.json', { with: { type: 'json' } });
const { default: en } = await import('../src/locales/en.json', { with: { type: 'json' } });

// The only branch that may exist in German alone: the DNS provider texts
// (ProviderConfigForm.tsx). en.json only overrides a few of them (cloudflare's
// api_token field); everything else falls back to the English description the
// backend sends. The prefix only excuses keys missing from en.json; keys that
// en.json does carry are still checked against de.json.
const DE_ONLY_PREFIXES = ['providerForm.types.'];

/** Every leaf of a locale tree as a dotted key; array entries count by index. */
function flatKeys(tree: unknown, prefix = '', out: string[] = []): string[] {
  if (tree !== null && typeof tree === 'object') {
    for (const [k, v] of Object.entries(tree)) flatKeys(v, prefix ? `${prefix}.${k}` : k, out);
  } else {
    out.push(prefix);
  }
  return out;
}

function parity(deTree: unknown, enTree: unknown) {
  const deKeys = new Set(flatKeys(deTree));
  const enKeys = new Set(flatKeys(enTree));
  const allowed = (k: string) => DE_ONLY_PREFIXES.some((p) => k.startsWith(p));
  return {
    missingInEn: [...deKeys].filter((k) => !enKeys.has(k) && !allowed(k)).sort(),
    missingInDe: [...enKeys].filter((k) => !deKeys.has(k)).sort(),
  };
}

test('flatKeys walks nested objects and arrays', () => {
  assert.deepEqual(flatKeys({ a: { b: 'x', c: ['p', 'q'] }, d: 'y' }), ['a.b', 'a.c.0', 'a.c.1', 'd']);
});

test('parity reports a key that only one language has', () => {
  const r = parity({ a: { b: 'x', c: 'y' } }, { a: { b: 'x', e: 'z' } });
  assert.deepEqual(r.missingInEn, ['a.c']);
  assert.deepEqual(r.missingInDe, ['a.e']);
});

test('parity reports a string in one language that is a branch in the other', () => {
  const r = parity({ a: 'x' }, { a: { b: 'x' } });
  assert.deepEqual(r.missingInEn, ['a']);
  assert.deepEqual(r.missingInDe, ['a.b']);
});

test('only providerForm.types may exist in German alone', () => {
  const r = parity(
    { providerForm: { types: { cloudflare: { name: 'Cloudflare' } } }, tunnelAccess: { types: { x: { name: 'X' } } } },
    {},
  );
  assert.deepEqual(r.missingInEn, ['tunnelAccess.types.x.name']);
  assert.deepEqual(parity({}, { providerForm: { types: { cloudflare: { name: 'Cloudflare' } } } }).missingInDe, [
    'providerForm.types.cloudflare.name',
  ]);
});

test('de.json and en.json have the same keys', () => {
  const r = parity(de, en);
  assert.deepEqual(r.missingInEn, [], `keys in de.json but not en.json:\n  ${r.missingInEn.join('\n  ')}`);
  assert.deepEqual(r.missingInDe, [], `keys in en.json but not de.json:\n  ${r.missingInDe.join('\n  ')}`);
});
