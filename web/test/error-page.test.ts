import assert from 'node:assert/strict';
import test from 'node:test';
import { domainErrorPageDraft, domainErrorPageProblem, errorPageProblem, htmlBytes, sameErrorPage, servedHtml } from '../src/lib/error-page.ts';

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

test('a domain page draft is null without an own page', () => {
  const view = { set: false, max_bytes: 10, default_html: '<p>shipped</p>', unsupported_agents: [] };
  assert.equal(domainErrorPageDraft(view), null);
  assert.equal(domainErrorPageDraft({ ...view, set: true, html: '<p>own</p>' }), '<p>own</p>');
  assert.equal(domainErrorPageProblem(null, 10), '');
  assert.equal(domainErrorPageProblem(' ', 10), 'empty');
  assert.equal(domainErrorPageProblem('ääääää', 10), 'tooLarge');
  assert.equal(domainErrorPageProblem('<p>x</p>', 10), '');
});

// Both previews render operator HTML: only in a frame that grants nothing
// (no scripts, no same origin) and never into the dashboard's own DOM.
test('error page previews use an empty sandbox and never inject HTML', async () => {
  const { readFile } = await import('node:fs/promises');
  for (const file of ['../src/components/ErrorPageSettings.tsx', '../src/components/DomainErrorPagePanel.tsx']) {
    const src = await readFile(new URL(file, import.meta.url), 'utf8');
    const frames = src.match(/<iframe[\s\S]*?\/>/g) ?? [];
    assert.equal(frames.length, 1, `${file}: one preview frame`);
    assert.match(frames[0], /\ssandbox=""/, `${file}: sandbox grants nothing`);
    assert.match(frames[0], /srcDoc=/, `${file}: HTML goes in via srcDoc`);
    assert.ok(!src.includes('dangerouslySetInnerHTML'), `${file}: no HTML injection`);
  }
});

test('every wiki page, the error page guide included, is listed and bundled', async () => {
  const { readdir, readFile } = await import('node:fs/promises');
  const { TOPICS } = await import('../src/lib/wiki.ts');
  const wikiDir = new URL('../../wiki/', import.meta.url);
  const pages = (await readdir(wikiDir)).filter((f) => f.endsWith('.md')).map((f) => f.slice(0, -3)).sort();
  const slugs = TOPICS.map((t) => t.slug);
  assert.ok(slugs.includes('error-pages'), 'wiki page error-pages is not listed');
  // wiki-content.ts imports Markdown with ?raw, which only Vite resolves, so read it as text.
  const content = await readFile(new URL('../src/lib/wiki-content.ts', import.meta.url), 'utf8');
  for (const page of pages) {
    assert.ok(slugs.includes(page), `wiki/${page}.md has no entry in TOPICS (wiki.ts)`);
    assert.ok(content.includes(`/wiki/${page}.md?raw'`), `wiki/${page}.md is not imported in wiki-content.ts`);
    assert.ok(content.includes(`'${page}':`), `wiki/${page}.md has no key in WIKI_CONTENT`);
  }
  assert.equal(new Set(slugs).size, slugs.length, 'a slug is listed twice');
});
