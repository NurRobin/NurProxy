import assert from 'node:assert/strict';
import test from 'node:test';
import {
  fromLocalInput, maintenanceActive, maintenanceForm, maintenanceProblem, maintenanceUpdate, parseAllow, toLocalInput,
  type MaintenanceView,
} from '../src/lib/maintenance.ts';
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
