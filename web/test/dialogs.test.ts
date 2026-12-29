import assert from 'node:assert/strict';
import test, { after, before } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createElement, type ComponentType, type Context } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer, type ViteDevServer } from 'vite';
import { agentCheckCommands, agentRemovalCommand, agentRestartCommand } from '../src/lib/recovery-ui.ts';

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

test('host commands after a delete never touch the default agent of another instance', () => {
  assert.equal(agentRemovalCommand({ instance_reported: true }), 'sudo nurproxy-agent uninstall --purge');
  assert.equal(agentRemovalCommand({ instance: 'work', instance_reported: true }),
    'sudo systemctl disable --now nurproxy-agent@work.service nurproxy-agent-helper@work.socket\nsudo systemctl stop nurproxy-agent-helper@work.service');
  // Not reported, or a name the agent itself would refuse: nothing is removed.
  for (const agent of [{}, { instance_reported: false }, { instance: 'x; rm -rf /', instance_reported: true }]) {
    assert.equal(agentRemovalCommand(agent), "systemctl list-units --all 'nurproxy-agent*'");
  }
});

test('the offline check looks at the service of the agent instance', () => {
  assert.equal(agentCheckCommands({ instance_reported: true }),
    'sudo systemctl status nurproxy-agent\nsudo journalctl -u nurproxy-agent -n 50 --no-pager');
  assert.equal(agentCheckCommands({ instance: 'work', instance_reported: true }),
    'sudo systemctl status nurproxy-agent@work\nsudo journalctl -u nurproxy-agent@work -n 50 --no-pager');
  assert.equal(agentCheckCommands({}),
    "sudo systemctl status 'nurproxy-agent*'\nsudo journalctl -u 'nurproxy-agent*' -n 50 --no-pager");
});

test('the restart command never names the default agent for an agent that may be another one', () => {
  assert.equal(agentRestartCommand({ instance_reported: true }), 'sudo systemctl restart nurproxy-agent');
  assert.equal(agentRestartCommand({ instance: 'work', instance_reported: true }), 'sudo systemctl restart nurproxy-agent@work');
  for (const agent of [{}, { instance_reported: false }, { instance: '../x', instance_reported: true }]) {
    assert.equal(agentRestartCommand(agent), "systemctl list-units --all 'nurproxy-agent*'");
  }
});
