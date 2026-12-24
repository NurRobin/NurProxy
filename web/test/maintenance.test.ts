import assert from 'node:assert/strict';
import test from 'node:test';
import {
  fromLocalInput, maintenanceActive, maintenanceForm, maintenanceProblem, maintenanceUpdate, parseAllow, toLocalInput,
  type MaintenanceView,
} from '../src/lib/maintenance.ts';
import { createMaintenanceDraft, type MaintenanceApi } from '../src/lib/maintenance-draft.ts';
import { unsavedTabs } from '../src/lib/domain-tabs.ts';

const now = Date.parse('2026-12-23T10:00:00Z');

test('active means switched on and the end time not reached', () => {
  assert.equal(maintenanceActive(undefined, now), false);
  assert.equal(maintenanceActive({ enabled: false }, now), false);
  assert.equal(maintenanceActive({ enabled: true }, now), true);
  assert.equal(maintenanceActive({ enabled: true, until: '2026-12-23T10:00:01Z' }, now), true);
  assert.equal(maintenanceActive({ enabled: true, until: '2026-12-23T10:00:00Z' }, now), false);
});

test('datetime-local values round-trip through RFC 3339', () => {
  const local = toLocalInput('2026-12-24T17:30:00Z');
  assert.match(local, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
  assert.equal(fromLocalInput(local), '2026-12-24T17:30:00Z');
  assert.equal(toLocalInput(undefined), '');
  assert.equal(fromLocalInput(''), '');
  assert.equal(fromLocalInput('not a date'), '');
});

test('the allow list takes lines and commas', () => {
  assert.deepEqual(parseAllow(' 192.0.2.1 \n\n10.0.0.0/8, 2001:db8::1 '), ['192.0.2.1', '10.0.0.0/8', '2001:db8::1']);
  assert.deepEqual(parseAllow(''), []);
});

const view: MaintenanceView = {
  enabled: true, until: '2026-12-24T17:30:00Z', allow: ['192.0.2.1'], active: true,
  page: { set: false }, max_bytes: 10, default_html: '<p>std</p>', unsupported_agents: [],
};

test('an unchanged form sends nothing; changes send only themselves', () => {
  const form = maintenanceForm(view);
  assert.deepEqual(maintenanceUpdate(view, form), {});
  assert.deepEqual(maintenanceUpdate(view, { ...form, enabled: false }), { enabled: false });
  assert.deepEqual(maintenanceUpdate(view, { ...form, until: '' }), { until: null });
  assert.deepEqual(maintenanceUpdate(view, { ...form, allow: '192.0.2.1\n10.0.0.0/8' }), { allow: ['192.0.2.1', '10.0.0.0/8'] });
  assert.deepEqual(maintenanceUpdate(view, { ...form, allow: '' }), { allow: [] });
  assert.deepEqual(maintenanceUpdate(view, { ...form, html: '<p>own</p>' }), { html: '<p>own</p>' });
  const own = { ...view, page: { set: true, html: '<p>own</p>' } };
  assert.deepEqual(maintenanceUpdate(own, { ...maintenanceForm(own), html: null }), { html: null });
});

test('a past end time or a bad page keeps the form from saving', () => {
  const form = maintenanceForm(view);
  assert.equal(maintenanceProblem(view, form, now), '');
  assert.equal(maintenanceProblem(view, { ...form, until: toLocalInput('2026-12-23T09:00:00Z') }, now), 'untilPast');
  assert.equal(maintenanceProblem(view, { ...form, enabled: false, until: toLocalInput('2026-12-23T09:00:00Z') }, now), '');
  assert.equal(maintenanceProblem(view, { ...form, html: ' ' }, now), 'pageEmpty');
  assert.equal(maintenanceProblem(view, { ...form, html: 'ääääää' }, now), 'pageTooLarge');
});

test('an unchanged stored end time does not block other changes', () => {
  // Set by the CLI for the current minute, or just passed and not yet switched off.
  for (const until of ['2026-12-23T10:00:30Z', '2026-12-23T09:59:00Z']) {
    const running = { ...view, until };
    const form = maintenanceForm(running);
    assert.equal(maintenanceProblem(running, { ...form, allow: '192.0.2.9' }, now), '');
    assert.equal(maintenanceProblem(running, { ...form, until: toLocalInput('2026-12-23T09:00:00Z') }, now), 'untilPast');
  }
  // Switching on checks the end time it would run until.
  const off = { ...view, enabled: false, until: undefined, active: false };
  assert.equal(maintenanceProblem(off, { ...maintenanceForm(off), enabled: true, until: toLocalInput('2026-12-23T09:00:00Z') }, now), 'untilPast');
});

test('an unsaved maintenance draft marks the General tab of the domain dialog', () => {
  const none = { maintenance: false, backups: false, errorPage: false, access: false, headers: false };
  assert.deepEqual(unsavedTabs([], none), []);
  assert.deepEqual(unsavedTabs([], { ...none, maintenance: true }), ['general']);
  assert.deepEqual(unsavedTabs(['general', 'routes'], { ...none, maintenance: true, errorPage: true }), ['general', 'routes', 'advanced']);
});

/** An API whose answers the test gives by hand, in the order it wants. */
function manualApi() {
  const calls: { method: string; id: number; update?: unknown; resolve: (v: MaintenanceView) => void; reject: (err: unknown) => void }[] = [];
  const call = (method: string, id: number, update?: unknown) =>
    new Promise<MaintenanceView>((resolve, reject) => { calls.push({ method, id, update, resolve, reject }); });
  const api: MaintenanceApi = {
    getDomainMaintenance: (id) => call('GET', id),
    updateDomainMaintenance: (id, update) => call('PUT', id, update),
  };
  return { api, calls };
}
const off: MaintenanceView = { ...view, enabled: false, until: undefined, allow: [], active: false };

test('a draft is saved to its own domain after the dialog moved on to another one', async () => {
  const { api, calls } = manualApi();
  const a = createMaintenanceDraft(1, api, () => now);
  const loadedA = a.load();
  calls[0].resolve(off);
  await loadedA;
  a.change({ enabled: true, allow: '192.0.2.7' });

  // The dialog opens B while A's other saves are still running.
  const b = createMaintenanceDraft(2, api, () => now);
  const loadedB = b.load();
  calls[1].resolve(off);
  await loadedB;

  const saved = a.save();
  assert.deepEqual({ method: calls[2].method, id: calls[2].id, update: calls[2].update },
    { method: 'PUT', id: 1, update: { enabled: true, allow: ['192.0.2.7'] } });
  calls[2].resolve({ ...off, enabled: true, active: true });
  assert.equal((await saved)?.active, true);
  assert.equal(b.getState().form?.enabled, false);
  assert.equal(b.getState().dirty, false);
  assert.equal(calls.length, 3);
});

test('a late load of the domain left behind does not reach the open one', async () => {
  const { api, calls } = manualApi();
  const a = createMaintenanceDraft(1, api, () => now);
  const b = createMaintenanceDraft(2, api, () => now);
  const loads = [a.load(), b.load()];
  calls[1].resolve(off);
  await loads[1];
  b.change({ allow: '192.0.2.9' });
  calls[0].resolve(view);
  await loads[0];
  assert.equal(b.getState().form?.allow, '192.0.2.9');
  assert.equal(b.getState().view, off);
});

test('a draft saves only valid changes and keeps them when the API refuses', async () => {
  const { api, calls } = manualApi();
  const draft = createMaintenanceDraft(1, api, () => now);
  const failed = draft.load();
  calls[0].reject(new Error('down'));
  await failed;
  assert.ok(draft.getState().loadError);
  const loaded = draft.load();
  assert.equal(draft.getState().loadError, null);
  calls[1].resolve(off);
  await loaded;

  assert.equal(await draft.save(), null);
  draft.change({ html: ' ' });
  assert.equal(draft.getState().problem, 'pageEmpty');
  assert.equal(await draft.save(), null);
  assert.equal(calls.length, 2);

  draft.change({ html: null, allow: 'nope' });
  const refused = draft.save();
  assert.equal(draft.getState().saving, true);
  calls[2].reject({ data: { field: 'allow', error: 'not an address' } });
  await assert.rejects(refused);
  const state = draft.getState();
  assert.deepEqual(state.fieldErrors, { allow: 'not an address' });
  assert.equal(state.form?.allow, 'nope');
  assert.equal(state.dirty, true);
  assert.equal(state.saving, false);
  draft.change({ allow: '192.0.2.1' });
  assert.deepEqual(draft.getState().fieldErrors, {});
});
