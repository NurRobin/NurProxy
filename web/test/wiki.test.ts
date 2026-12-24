import assert from 'node:assert/strict';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createElement, type ComponentType } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom';
import { createServer } from 'vite';
import { anchorId, helpLinkTo, parseHelpLink } from '../src/lib/wiki.ts';

test('parseHelpLink splits page and section', () => {
  const cases: [string, string, string][] = [
    ['agents', 'agents', ''],
    ['agents#dns-anchor-fqdn', 'agents', 'dns-anchor-fqdn'],
    ['agents.md#dns-anchor-fqdn', 'agents', 'dns-anchor-fqdn'],
    ['./agents.md', 'agents', ''],
    ['/help/agents#lifecycle', 'agents', 'lifecycle'],
    ['#trust-model', 'security', 'trust-model'],
    ['', 'security', ''],
  ];
  for (const [href, slug, anchor] of cases) assert.deepEqual(parseHelpLink(href, 'security'), { slug, anchor }, href);
});

test('helpLinkTo keeps a section link on the open page', () => {
  const cases: [string, string][] = [
    ['#trust-model', '#trust-model'],
    ['agents', '/help/agents'],
    ['agents#dns-anchor-fqdn', '/help/agents#dns-anchor-fqdn'],
    ['backup.md#database-size', '/help/backup#database-size'],
    ['/settings', '/settings'],
  ];
  for (const [href, want] of cases) assert.equal(helpLinkTo(href), want, href);
});

test('anchorId survives a malformed hash', () => {
  assert.equal(anchorId('#rate-limits'), 'rate-limits');
  assert.equal(anchorId('#a%20b'), 'a b');
  assert.equal(anchorId('#%'), '');
  assert.equal(anchorId(''), '');
});

test('Markdown links a section of the open help page to that page', async () => {
  const vite = await createServer({
    root: fileURLToPath(new URL('..', import.meta.url)),
    configFile: false,
    logLevel: 'error',
    appType: 'custom',
    server: { middlewareMode: true, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
  try {
    const { default: Markdown } = await vite.ssrLoadModule('/src/components/Markdown.tsx') as { default: ComponentType<{ source: string }> };
    const html = renderToStaticMarkup(createElement(StaticRouter, { location: '/help/security' },
      createElement(Markdown, { source: '[a](#trust-model) [b](agents#lifecycle) [c](backup.md#database-size)' })));
    assert.deepEqual([...html.matchAll(/href="([^"]*)"/g)].map((m) => m[1]), [
      '/help/security#trust-model', '/help/agents#lifecycle', '/help/backup#database-size',
    ]);
  } finally {
    await vite.close();
  }
});
