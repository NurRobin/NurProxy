import assert from 'node:assert/strict';
import test, { after, before } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createElement, type ComponentType, type Context } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer, type ViteDevServer } from 'vite';

let vite: ViteDevServer;
before(async () => {
  vite = await createServer({
    root: fileURLToPath(new URL('..', import.meta.url)),
    configFile: false,
    logLevel: 'error',
    appType: 'custom',
    server: { middlewareMode: true, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
});
after(() => vite.close());

async function component<P extends object>(path: string): Promise<ComponentType<P>> {
  return (await vite.ssrLoadModule(path) as { default: ComponentType<P> }).default;
}

test('the delete dialog shows uninstall only to the default agent', async () => {
  const AgentRemoval = await component<{ agent: object }>('/src/components/AgentRemoval.tsx');
  const { HelpContext } = await vite.ssrLoadModule('/src/components/help-context.ts') as { HelpContext: Context<unknown> };
  const { ToastContext } = await vite.ssrLoadModule('/src/components/toast-context.ts') as { ToastContext: Context<unknown> };
  const render = (agent: object) => renderToStaticMarkup(createElement(ToastContext.Provider, { value: {} },
    createElement(HelpContext.Provider, { value: {} }, createElement(AgentRemoval, { agent }))));
  assert.match(render({ instance_reported: true }), /nurproxy-agent uninstall --purge/);
  const named = render({ instance: 'work', instance_reported: true });
  assert.doesNotMatch(named, /uninstall --purge/);
  assert.match(named, /nurproxy-agent@work\.service/);
  const unknown = render({ instance_reported: false });
  assert.doesNotMatch(unknown, /uninstall --purge/);
  assert.match(unknown, /agents\.delete\.unknownInstance|has not reported/);
});

test('the maintenance panel shows the draft the dialog holds', async () => {
  const Panel = await component<object>('/src/components/DomainMaintenancePanel.tsx');
  const { ToastContext } = await vite.ssrLoadModule('/src/components/toast-context.ts') as { ToastContext: Context<unknown> };
  const view = {
    enabled: false, allow: [], active: false, page: { set: false }, max_bytes: 100,
    default_html: '<p>std</p>', unsupported_agents: [],
  };
  const draft = {
    view, form: { enabled: true, until: '', allow: '192.0.2.7', html: '<p>own</p>' },
    loadError: '', fieldErrors: {}, saving: false, dirty: true, problem: '',
    change() {}, retry() {}, save: async () => null,
  };
  // A fresh mount, as after a tab change: the typed values are still there.
  const html = renderToStaticMarkup(createElement(ToastContext.Provider, { value: {} }, createElement(Panel, { draft, manualConfig: false })));
  assert.match(html, /192\.0\.2\.7/);
  assert.match(html, /&lt;p&gt;own&lt;\/p&gt;/);
});
