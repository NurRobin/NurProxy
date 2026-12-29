import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import test from 'node:test';
import { addProviderWithZones, keptZones, buildConfig, configChanged, initialValues, missingField, parseZoneNames, raisedFastTTL, type PendingProvider, type ProviderType, type ZoneResult } from '../src/lib/provider-form.ts';

const rfc: ProviderType = {
  id: 'fakedns',
  name: 'Fake',
  supports_proxied: false,
  lists_zones: false,
  apex_cname: false,
  permissions: ['update rights'],
  config_fields: [
    { key: 'server', label: 'Server', secret: false, required: true },
    { key: 'key_name', label: 'Key name', secret: false, required: true },
    { key: 'secret', label: 'Secret', secret: true, required: true },
    { key: 'ttl', label: 'TTL', secret: false, required: false },
  ],
};

test('the form starts from the stored non-secret values, never a secret', () => {
  const v = initialValues(rfc, { server: 'ns1:53', secret: 'leaked', ttl: 300 });
  assert.deepEqual(v, { server: 'ns1:53', key_name: '', secret: '', ttl: '300' });
});

test('every required field is asked for when adding, secrets may stay empty when editing', () => {
  const values = { server: 'ns1:53', key_name: 'k', secret: ' ', ttl: '' };
  assert.equal(missingField(rfc, values)?.key, 'secret');
  assert.equal(missingField(rfc, values, true), null);
  assert.equal(missingField(rfc, { ...values, server: '' }, true)?.key, 'server');
});

test('the config is trimmed, empty optional fields are left out, an empty secret is sent as ""', () => {
  assert.deepEqual(buildConfig(rfc, { server: ' ns1:53 ', key_name: 'k', secret: '', ttl: '' }), { server: 'ns1:53', key_name: 'k', secret: '' });
});

test('an edit counts as a change when a field differs from what is stored', () => {
  const stored = { server: 'ns1:53', key_name: 'k' };
  assert.equal(configChanged(rfc, initialValues(rfc, stored), stored), false);
  assert.equal(configChanged(rfc, { ...initialValues(rfc, stored), secret: 'new' }, stored), true);
  assert.equal(configChanged(rfc, { ...initialValues(rfc, stored), server: 'ns2:53' }, stored), true);
});

test('zones typed by hand are normalised and checked', () => {
  const tests: { input: string; zones: string[]; invalid: string[] }[] = [
    { input: 'Example.ORG.', zones: ['example.org'], invalid: [] },
    { input: 'a.example\nb.example, a.example', zones: ['a.example', 'b.example'], invalid: [] },
    { input: '*.example.org localhost bad_label.org', zones: [], invalid: ['*.example.org', 'localhost', 'bad_label.org'] },
    { input: '  ', zones: [], invalid: [] },
  ];
  for (const tc of tests) assert.deepEqual(parseZoneNames(tc.input), { zones: tc.zones, invalid: tc.invalid }, tc.input);
});

test('a provider minimum TTL above 60 s is shown as the TTL fast records get', () => {
  assert.equal(raisedFastTTL(rfc), null);
  assert.equal(raisedFastTTL({ ...rfc, min_ttl: 60 }), null);
  assert.equal(raisedFastTTL({ ...rfc, id: 'desec', min_ttl: 3600 }), 3600);
});

test('the Hetzner provider has its German permission hint and wiki page', async () => {
  const { default: de } = await import('../src/locales/de.json', { with: { type: 'json' } });
  const { TOPICS } = await import('../src/lib/wiki.ts');
  const hetzner = de.providerForm.types.hetzner;
  // Same number of lines as the server's ProviderInfo.Permissions, so no line
  // falls back to English.
  assert.equal(hetzner.permissions.length, 2);
  assert.match(hetzner.permissions[0], /Read & Write/);
  assert.ok(hetzner.fields.api_token.label);
  assert.ok(TOPICS.some((topic) => topic.slug === 'hetzner-token'), 'wiki page hetzner-token is not listed');
});

function fakeCalls(opts: { zonesFail?: number; deleteFails?: boolean; answer?: ZoneResult[] } = {}) {
  const providers = new Map<string, string>();
  const log: string[] = [];
  let next = 0;
  let zonesFail = opts.zonesFail ?? 0;
  return {
    providers,
    log,
    calls: {
      createProvider: async (d: { type: string; name: string; config: unknown }) => {
        const id = `p${++next}`;
        providers.set(id, d.name);
        log.push(`create ${id}`);
        return { id, name: d.name };
      },
      createZonesBatch: async (d: { provider_id: string }) => {
        log.push(`zones ${d.provider_id}`);
        if (zonesFail-- > 0) throw new Error('zone new.example: the test write failed: REFUSED');
        return opts.answer ?? [];
      },
      deleteProvider: async (id: string) => {
        log.push(`delete ${id}`);
        if (opts.deleteFails) throw new Error('delete failed');
        providers.delete(id);
        return {};
      },
    },
  };
}

const addReq = { type: 'rfc2136', name: 'new.example', config: { server: 'ns.example:53', secret: 's' }, zones: [{ external_id: 'new.example', name: 'new.example' }] };

test('a refused zone write test leaves no extra provider across retries', async () => {
  const f = fakeCalls({ zonesFail: 3 });
  const pending = { current: null as PendingProvider | null };
  for (let i = 0; i < 3; i++) {
    await assert.rejects(addProviderWithZones(f.calls, pending, addReq), /REFUSED/);
    assert.equal(f.providers.size, 0);
    assert.equal(pending.current, null);
  }
  const p = await addProviderWithZones(f.calls, pending, addReq);
  assert.deepEqual([...f.providers.keys()], [p.id]);
});

test('a provider that cannot be removed again is reused by the retry', async () => {
  const f = fakeCalls({ zonesFail: 1, deleteFails: true });
  const pending = { current: null as PendingProvider | null };
  await assert.rejects(addProviderWithZones(f.calls, pending, addReq));
  assert.equal(pending.current?.id, 'p1');
  const p = await addProviderWithZones(f.calls, pending, addReq);
  assert.equal(p.id, 'p1');
  assert.equal(f.providers.size, 1);
  assert.equal(pending.current, null);
  assert.deepEqual(f.log, ['create p1', 'zones p1', 'delete p1', 'zones p1']);
});

test('a retry with a changed config stores a new provider', async () => {
  const f = fakeCalls({ zonesFail: 1, deleteFails: true });
  const pending = { current: null as PendingProvider | null };
  await assert.rejects(addProviderWithZones(f.calls, pending, addReq));
  const p = await addProviderWithZones(f.calls, pending, { ...addReq, config: { ...addReq.config, secret: 'other' } });
  assert.equal(p.id, 'p2');
});

const own: ZoneResult = { id: 'z1', name: 'new.example' };
const foreign: ZoneResult = { id: 'z2', name: 'old.example', existing: true, provider_id: 'p0', provider_name: 'Old' };

test('zones another provider has are named with that provider, not counted as added', () => {
  assert.deepEqual(keptZones([own, { ...own, existing: true }]), []);
  assert.deepEqual(keptZones([own, foreign, { ...foreign, id: 'z3', name: 'b.example' }]), [{ provider: 'Old', zones: ['old.example', 'b.example'] }]);
});

test('a new provider that got only some of the zones stays and says which it did not get', async () => {
  const f = fakeCalls({ answer: [own, foreign] });
  const p = await addProviderWithZones(f.calls, { current: null }, { ...addReq, zones: [{ external_id: 'a', name: 'new.example' }, { external_id: 'b', name: 'old.example' }] });
  assert.equal(p.id, 'p1');
  assert.deepEqual(p.kept, [{ provider: 'Old', zones: ['old.example'] }]);
  assert.equal(f.providers.size, 1);
});

test('a new provider that got none of the zones is removed again', async () => {
  const f = fakeCalls({ answer: [foreign] });
  const pending = { current: null as PendingProvider | null };
  const p = await addProviderWithZones(f.calls, pending, { ...addReq, zones: [{ external_id: 'b', name: 'old.example' }] });
  assert.equal(p.id, null);
  assert.deepEqual(p.kept, [{ provider: 'Old', zones: ['old.example'] }]);
  assert.equal(f.providers.size, 0);
  assert.equal(pending.current, null);
});

// Both places that connect a new provider have to clean up after refused
// zones; calling createProvider directly would leave the provider behind.
test('settings and the setup wizard store a new provider only through addProviderWithZones', () => {
  for (const page of ['Settings', 'SetupWizard']) {
    const src = readFileSync(new URL(`../src/pages/${page}.tsx`, import.meta.url), 'utf8');
    assert.ok(src.includes('await addProviderWithZones('), page);
    assert.ok(!src.includes('api.createProvider('), `${page} stores a provider on its own`);
  }
});
