import assert from 'node:assert/strict';
import test from 'node:test';
import { errorPageProblem, htmlBytes, sameErrorPage, servedHtml } from '../src/lib/error-page.ts';

test('size counts UTF-8 bytes like the server', () => {
  assert.equal(htmlBytes('abc'), 3);
  assert.equal(htmlBytes('ä'), 2);
  assert.equal(htmlBytes('€'), 3);
});

test('a custom page must not be empty or too large', () => {
  assert.equal(errorPageProblem({ enabled: true, mode: 'builtin' }, 10), '');
  assert.equal(errorPageProblem({ enabled: true, mode: 'custom', html: '  ' }, 10), 'empty');
  assert.equal(errorPageProblem({ enabled: true, mode: 'custom', html: 'ääääää' }, 10), 'tooLarge');
  assert.equal(errorPageProblem({ enabled: false, mode: 'custom', html: '<p>x</p>' }, 10), '');
});

test('built-in mode keeps the custom HTML but serves the shipped page', () => {
  const kept = { enabled: true, mode: 'builtin' as const, html: '<p>mine</p>' };
  assert.equal(servedHtml(kept, '<p>shipped</p>'), '<p>shipped</p>');
  assert.equal(servedHtml({ ...kept, mode: 'custom' }, '<p>shipped</p>'), '<p>mine</p>');
  assert.ok(sameErrorPage(kept, { ...kept }));
  assert.ok(!sameErrorPage(kept, { ...kept, html: '<p>other</p>' }));
  assert.ok(sameErrorPage({ enabled: false, mode: 'builtin' }, { enabled: false, mode: 'builtin', html: '' }));
});
