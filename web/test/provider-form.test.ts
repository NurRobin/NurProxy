import assert from 'node:assert/strict';
import test from 'node:test';
import { buildConfig, configChanged, initialValues, missingField, parseZoneNames, raisedFastTTL, type ProviderType } from '../src/lib/provider-form.ts';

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
