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
