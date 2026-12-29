import assert from 'node:assert/strict';
import test from 'node:test';
import { prettyContent, diffLines } from '../src/lib/diff.ts';

test('prettyContent indents JSON for display', () => {
  assert.equal(prettyContent('{"a":[1]}'), '{\n  "a": [\n    1\n  ]\n}');
});

test('prettyContent leaves non-JSON and broken JSON untouched', () => {
  for (const s of ['server { listen 80; }', '{broken', '']) assert.equal(prettyContent(s), s);
});

test('a changed value in pretty JSON is a two-line diff, not the whole document', () => {
  const lines = diffLines(prettyContent('{"a":1,"b":2}'), prettyContent('{"a":1,"b":3}'));
  assert.equal(lines.filter((l) => l.op !== 'equal').length, 2);
});

test('collapseDiff keeps 3 lines of context and folds the rest', async () => {
  const { collapseDiff } = await import('../src/lib/diff.ts');
  const before = Array.from({ length: 30 }, (_, i) => `l${i + 1}`).join('\n');
  const after = before.replace('l20', 'L20');
  const items = collapseDiff(diffLines(before, after));
  const kinds = items.map((it) => (it.kind === 'fold' ? `fold${it.count}` : it.line.op[0] + it.line.text));
  assert.deepEqual(kinds, ['fold16', 'el17', 'el18', 'el19', 'rl20', 'aL20', 'el21', 'el22', 'el23', 'fold7']);
});

test('collapseDiff does not fold a single line or a diff without equal runs', async () => {
  const { collapseDiff } = await import('../src/lib/diff.ts');
  const before = ['a', 'b', 'c', 'd', 'e'].join('\n');
  const after = ['X', 'b', 'c', 'd', 'e'].join('\n');
  // Change at 1, context to line 4; line 5 alone stays a line.
  assert.equal(collapseDiff(diffLines(before, after)).filter((it) => it.kind === 'fold').length, 0);
  assert.deepEqual(collapseDiff(diffLines('a', 'b')).map((it) => it.kind), ['line', 'line']);
  assert.deepEqual(collapseDiff([]), []);
});

test('jsonPathLine finds the line of a path in pretty JSON', async () => {
  const { jsonPathLine, errorLine } = await import('../src/lib/diff.ts');
  const text = JSON.stringify({ match: [{ host: ['a.example'] }], handle: [{ handler: 'reverse_proxy', upstreams: [{ dial: 3001 }] }] }, null, 2);
  const lines = text.split('\n');
  const dialLine = lines.findIndex((l) => l.includes('"dial"')) + 1;
  const cases: [string, number | null][] = [
    ['handle[0].upstreams[0].dial', dialLine],
    ['match[0].host', lines.findIndex((l) => l.includes('"host"')) + 1],
    ['handle[0]', lines.findIndex((l) => l.includes('"handler"')) - 0],
    ['handle[3]', null],
    ['nope', null],
  ];
  for (const [path, want] of cases) assert.equal(jsonPathLine(text, path), want, path);
  assert.equal(jsonPathLine('{ broken', 'a'), null);
  assert.equal(errorLine(text, 'handle[0].upstreams[0].dial must be a string like "10.0.0.5:3000", not the number 3001'), dialLine);
  assert.equal(errorLine('{\n  "a": 1,\n}', 'Invalid JSON: Expected double-quoted property name in JSON at position 13 (line 3 column 1)'), 3);
  assert.equal(errorLine('{\n"a" 1}', 'Unexpected number in JSON at position 5'), 2);
  assert.equal(errorLine(text, 'content must not be empty'), null);
});

test('errorLine reads the API validator formats', async () => {
  const { errorLine } = await import('../src/lib/diff.ts');
  const text = '{\n  "handle": [\n    {\n      "upstreams": []\n    }\n  ]\n}';
  assert.equal(errorLine(text, 'invalid JSON at line 4, column 7: invalid character'), 4);
  assert.equal(errorLine(text, 'handle[0]: every handler needs a "handler" name, e.g. "reverse_proxy"'), 3);
});

test('describeConfigChange names what a person changed in a Caddy route', async () => {
  const { describeConfigChange } = await import('../src/lib/diff.ts');
  const route = (dial: string, https = false) => JSON.stringify({
    match: [{ host: ['a.test'] }],
    handle: [
      ...(https ? [{ handler: 'subroute', routes: [{ match: [{ protocol: 'http' }], handle: [{ handler: 'static_response', status_code: '302', headers: { Location: ['https://{http.request.host}{http.request.uri}'] } }] }] }] : []),
      { handler: 'subroute', routes: [{ handle: [{ handler: 'reverse_proxy', upstreams: [{ dial }] }] }] },
    ],
  });
  const cases: Array<[string, string, string, unknown[]]> = [
    ['port', route('10.0.0.5:3000'), route('10.0.0.5:3001'), [{ kind: 'port', from: '3000', to: '3001' }]],
    ['target', route('10.0.0.5:3000'), route('10.0.0.6:3000'), [{ kind: 'upstream', from: '10.0.0.5:3000', to: '10.0.0.6:3000' }]],
    ['force https on', route('10.0.0.5:3000'), route('10.0.0.5:3000', true), [{ kind: 'forceHttps', on: true }]],
    ['two at once', route('10.0.0.5:3000', true), route('10.0.0.5:3001'), [{ kind: 'port', from: '3000', to: '3001' }, { kind: 'forceHttps', on: false }]],
    ['nothing a person set', route('10.0.0.5:3000'), route('10.0.0.5:3000'), []],
    ['unreadable', '{broken', route('10.0.0.5:3000'), []],
  ];
  for (const [name, a, b, want] of cases) assert.deepEqual(describeConfigChange(a, b), want, name);
});

test('describeConfigChange reads nginx vhosts', async () => {
  const { describeConfigChange } = await import('../src/lib/diff.ts');
  const a = 'server {\n  listen 80;\n  location / { proxy_pass http://10.0.0.1:8080; }\n}';
  const b = 'server {\n  listen 80;\n  return 301 https://$host$request_uri;\n  auth_basic "x";\n  location / {\n    proxy_pass http://10.0.0.1:9090;\n  }\n}';
  assert.deepEqual(describeConfigChange(a, b), [{ kind: 'port', from: '8080', to: '9090' }, { kind: 'forceHttps', on: true }, { kind: 'basicAuth', on: true }]);
});
