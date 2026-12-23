import assert from 'node:assert/strict';
import test from 'node:test';
import { activityLink, apiKeyName, backendEvent, effectiveAction, groupActivity, linkFor, overviewGroups, pinProblems, sinceFor, severityOf } from '../src/lib/activity.ts';
import type { AuditLogEntry } from '../src/lib/types.ts';

let nextId = 1000;
const at = (sec: number) => new Date(Date.UTC(2026, 10, 29, 20, 0, sec)).toISOString();
const e = (sec: number, entity_type: string, entity_id: string, action: string, extra: Partial<AuditLogEntry> = {}) =>
  ({ id: nextId--, entity_type, entity_id, action, actor: 'admin', source: 'system', created_at: at(sec), ...extra }) as AuditLogEntry;

test('deleting a domain is one line: name, user action, the parts it took along', () => {
  const host = 'app4.sandbox.test';
  const g = groupActivity([
    e(30, 'certificate', host, 'deleted', { entity_name: host }),
    e(30, 'domain', '21', 'deleted', { entity_name: host, entity_gone: true }),
    e(30, 'config_artifact', 'dom-21', 'remove', { entity_name: host, entity_gone: true }),
    e(30, 'domain', '21', 'dns_deleted', { entity_name: host, entity_gone: true, source: 'dryrun' }),
    e(21, 'domain', '21', 'delete', { entity_name: host, entity_gone: true, source: 'ui' }),
  ]);
  assert.equal(g.length, 1);
  assert.equal(g[0].primary.action, 'delete');
  assert.equal(g[0].name, host);
  assert.deepEqual(g[0].parts, ['certificate', 'config', 'dns']);
  assert.equal(g[0].extra, 0, 'the teardown\'s "removed" completes the delete, it is no extra event');
  assert.equal(g[0].link, undefined, 'a deleted domain has nothing to open');
  assert.equal(g[0].severity, 'info');
});

test('a failure heads its group and colours it', () => {
  const g = groupActivity([
    e(5, 'config_artifact', 'dom-3', 'apply_failed', { entity_name: 'app3.test', severity: 'error' }),
    e(1, 'domain', '3', 'update', { entity_name: 'app3.test', source: 'ui', severity: 'info' }),
  ]);
  assert.equal(g.length, 1);
  assert.equal(g[0].primary.action, 'apply_failed');
  assert.equal(g[0].severity, 'error');
  assert.equal(g[0].link, '/domains?edit=3');
});

test('state reports do not swallow each other, identical repeats fold', () => {
  const g = groupActivity([
    e(50, 'agent', 'a1', 'status_change', { details: 'agent came back online' }),
    e(40, 'agent', 'a1', 'status_change', { details: 'marked offline: no heartbeat', severity: 'warn' }),
    e(20, 'agent', 'a1', 'caddy_state', { details: 'caddy_running=true' }),
    e(10, 'agent', 'a1', 'caddy_state', { details: 'caddy_running=true' }),
  ]);
  assert.equal(g.length, 3);
  assert.equal(g[1].severity, 'warn');
  assert.equal(g[2].entries.length, 2);
});

test('events of one object far apart stay separate; different objects never merge', () => {
  const g = groupActivity([
    e(500, 'server', 's1', 'update', { source: 'ui' }),
    e(10, 'server', 's1', 'update', { source: 'ui' }),
    e(9, 'server', 's2', 'update', { source: 'ui' }),
  ]);
  assert.equal(g.length, 3);
  assert.equal(g[0].link, '/servers?edit=s1');
});

test('overview always includes recent problems and caps the list', () => {
  const groups = groupActivity([
    e(9, 'server', 's1', 'update'),
    e(8, 'server', 's2', 'update'),
    e(7, 'certificate', 'x.test', 'renew_failed', { severity: 'error' }),
    e(6, 'server', 's3', 'update'),
  ]);
  const now = new Date(at(60)).getTime();
  const top = overviewGroups(groups, 2, now);
  assert.equal(top.length, 2);
  assert.deepEqual(top.map((g) => g.primary.action), ['update', 'renew_failed'], 'kept although older, shown in time order');
});

test('severity falls back to the action name for older servers', () => {
  assert.equal(severityOf({ action: 'issue_failed' }), 'error');
  assert.equal(severityOf({ action: 'renewed' }), 'info');
  assert.equal(severityOf({ action: 'renewed', severity: 'warn' }), 'warn');
});

test('time ranges', () => {
  const now = Date.UTC(2026, 10, 29, 12, 0, 0);
  assert.equal(sinceFor('24h', now), '2026-11-28T12:00:00Z');
  assert.equal(sinceFor('7d', now), '2026-11-22T12:00:00Z');
  assert.equal(sinceFor('', now), undefined);
});

test('create and delete of one domain within a minute stay two lines', () => {
  const host = 'z.test';
  const g = groupActivity([
    e(100, 'domain', '5', 'deleted', { entity_name: host }),
    e(60, 'domain', '5', 'delete', { entity_name: host, source: 'ui' }),
    e(1, 'config_artifact', 'dom-5', 'apply', { entity_name: host, source: 'agent' }),
    e(0, 'domain', '5', 'create', { entity_name: host, source: 'ui' }),
  ]);
  assert.deepEqual(g.map((x) => x.primary.action), ['delete', 'create']);
});

test('overview does not pull up a problem that its object already got past', () => {
  const groups = groupActivity([
    e(300, 'server', 's9', 'update'),
    e(200, 'agent', 'a1', 'status_change', { details: 'agent came back online' }),
    e(100, 'agent', 'a1', 'status_change', { details: 'marked offline: no heartbeat', severity: 'warn' }),
    e(50, 'agent', 'a2', 'status_change', { details: 'marked offline: no heartbeat', severity: 'warn' }),
  ]);
  const top = overviewGroups(groups, 3, new Date(at(400)).getTime());
  assert.deepEqual(top.map((g) => g.primary.entity_id), ['s9', 'a1', 'a2'], 'a2 is still offline and stays in; a1 came back and drops out');
});

test('a teardown seen without its delete does not swallow the creation', () => {
  const g = groupActivity([
    e(100, 'certificate', 'y.test', 'deleted', { entity_name: 'y.test' }),
    e(10, 'domain', '6', 'create', { entity_name: 'y.test', source: 'ui' }),
  ]);
  assert.equal(g.length, 2);
});

test('follow-ups in the same second as the creation stay with the creation', () => {
  const host = 'w.test';
  // Same timestamp, newest id first, as the API orders them.
  const g = groupActivity([
    e(90, 'domain', '7', 'deleted', { entity_name: host }),
    e(60, 'domain', '7', 'delete', { entity_name: host, source: 'ui' }),
    e(0, 'config_artifact', 'dom-7', 'apply', { entity_name: host, source: 'agent' }),
    e(0, 'certificate', host, 'renewed', { entity_name: host }),
    e(0, 'domain', '7', 'dns_created', { entity_name: host }),
    e(0, 'domain', '7', 'create', { entity_name: host, source: 'ui' }),
  ]);
  assert.deepEqual(g.map((x) => [x.primary.action, x.entries.length]), [['delete', 2], ['create', 4]]);
  assert.deepEqual([...g[1].parts].sort(), ['certificate', 'config', 'dns']);
});

test('a removal is headed by the domain, not its certificate; settings saved together are one line', () => {
  const g = groupActivity([
    e(30, 'certificate', 'v.test', 'deleted', { entity_name: 'v.test' }),
    e(30, 'domain', '8', 'deleted', { entity_name: 'v.test', entity_gone: true }),
  ]);
  assert.equal(g[0].primary.entity_type, 'domain');
  const s = groupActivity([
    e(5, 'setting', 'webhook_url', 'update', { source: 'ui', entity_name: 'webhook_url' }),
    e(5, 'setting', 'webhook_format', 'update', { source: 'ui', entity_name: 'webhook_format' }),
  ]);
  assert.equal(s.length, 1);
});

test('an offline agent stays pulled up after unrelated later events of the same agent', () => {
  const groups = groupActivity([
    e(400, 'agent', 'a2', 'log_tail_stop', { source: 'ui' }),
    e(390, 'agent', 'a2', 'log_tail_start', { source: 'ui' }),
    e(300, 'server', 's9', 'create', { source: 'ui' }),
    e(200, 'agent', 'a2', 'caddy_state', { details: 'caddy_running=true' }),
    e(100, 'agent', 'a2', 'status_change', { details: 'marked offline: no heartbeat', severity: 'warn' }),
  ]);
  const top = overviewGroups(groups, 2, new Date(at(500)).getTime());
  assert.deepEqual(top.map((g) => g.primary.action), ['create', 'status_change']);
  assert.ok(!top.some((g) => g.primary.action.startsWith('log_tail')), 'log open/close is not in the preview');
});

test('a problem is resolved only by its own counter-event', () => {
  const groups = groupActivity([
    e(900, 'certificate', 'c.test', 'renewed', { entity_name: 'c.test' }),
    e(500, 'certificate', 'c.test', 'renew_failed', { entity_name: 'c.test', severity: 'error' }),
  ]);
  const top = overviewGroups(groups, 5, new Date(at(950)).getTime());
  assert.equal(top[0].primary.action, 'renewed', 'renewed after the failure ends it');
});

test('different problems of one object are separate lines; the same one folds', () => {
  const g = groupActivity([
    e(30, 'config_artifact', 'dom-1', 'drifted', { entity_name: 'app1.test', severity: 'warn' }),
    e(20, 'domain', '1', 'dns_update_failed', { entity_name: 'app1.test', severity: 'error' }),
    e(10, 'domain', '1', 'dns_update_failed', { entity_name: 'app1.test', severity: 'error' }),
  ]);
  assert.deepEqual(g.map((x) => [x.primary.action, x.entries.length]), [['drifted', 1], ['dns_update_failed', 2]]);
});

test('a manual renewal gets its own line, even right after the creation', () => {
  const host = 'r.test';
  const g = groupActivity([
    e(12, 'certificate', host, 'renewed', { entity_name: host }),
    e(10, 'certificate', host, 'cert_renew_requested', { entity_name: host, source: 'ui' }),
    e(2, 'certificate', host, 'cert_issued', { entity_name: host }),
    e(0, 'domain', '9', 'create', { entity_name: host, source: 'ui' }),
  ]);
  assert.deepEqual(g.map((x) => x.primary.action), ['cert_renew_requested', 'create']);
  assert.equal(g[0].entries.length, 2);
  assert.deepEqual(g[1].parts, ['certificate']);
  assert.equal(g[1].extra, 0);
});

test('the setup_complete flag never makes a line; repeats are counted', () => {
  const g = groupActivity([
    e(5, 'setting', 'setup_complete', 'update', { source: 'ui', entity_name: 'setup_complete' }),
    e(4, 'agent', 'a1', 'caddy_state', { details: 'caddy_running=true' }),
    e(3, 'agent', 'a1', 'caddy_state', { details: 'caddy_running=true' }),
  ]);
  assert.equal(g.length, 1);
  assert.equal(g[0].repeats, true);
  assert.equal(g[0].extra, 0);
});

test('a domain created and its private key downloaded: the create names its steps, the download is its own warning line', () => {
  const host = 'k.test';
  const g = groupActivity([
    e(40, 'certificate', host, 'cert_downloaded', { entity_name: host, source: 'ui', details: `private key downloaded via domain ${host}` }),
    e(35, 'certificate', host, 'cert_downloaded', { entity_name: host, source: 'ui', details: `full chain downloaded via domain ${host}` }),
    e(2, 'certificate', host, 'cert_issued', { entity_name: host }),
    e(1, 'config_artifact', 'dom-4', 'apply', { entity_name: host, source: 'agent' }),
    e(1, 'domain', '4', 'dns_created', { entity_name: host }),
    e(0, 'domain', '4', 'create', { entity_name: host, source: 'ui' }),
  ]);
  assert.deepEqual(g.map((x) => effectiveAction(x.primary)), ['cert_key_downloaded', 'cert_downloaded', 'create']);
  assert.equal(g[0].tone, 'warn');
  assert.equal(g[0].severity, 'info', 'a key download is not a problem');
  assert.equal(g[1].tone, 'info');
  assert.deepEqual(g[2].parts, ['certificate', 'config', 'dns']);
  assert.equal(g[2].extra, 0);
});

test('an upload and keeping it are own lines, never folded into the creation', () => {
  const host = 'u.test';
  const g = groupActivity([
    e(30, 'certificate', host, 'cert_keep', { entity_name: host, source: 'ui' }),
    e(20, 'certificate', host, 'cert_imported', { entity_name: host, source: 'ui' }),
    e(0, 'domain', '5', 'create', { entity_name: host, source: 'ui' }),
  ]);
  assert.deepEqual(g.map((x) => x.primary.action), ['cert_keep', 'cert_imported', 'create']);
});

test('a failure and its rate limit for one host are one line headed by the rate limit', () => {
  const host = 'rl.test';
  const g = groupActivity([
    e(11, 'certificate', host, 'cert_rate_limited', { entity_name: host, severity: 'error' }),
    e(10, 'certificate', host, 'issue_failed', { entity_name: host, severity: 'error' }),
  ]);
  assert.equal(g.length, 1);
  assert.equal(g[0].primary.action, 'cert_rate_limited');
  assert.equal(g[0].extra, 0);
});

test('setting changes in a row stay one line with all their values', () => {
  const g = groupActivity([
    e(4, 'setting', 'reconciler_interval', 'update', { source: 'ui', details: '120 → 60' }),
    e(3, 'setting', 'reconciler_interval', 'update', { source: 'ui', details: '60 → 120' }),
  ]);
  assert.equal(g.length, 1);
  assert.equal(g[0].entries.length, 2);
});

test('pinned problems are shown in time order', () => {
  const groups = groupActivity([
    e(300, 'server', 's1', 'update', { source: 'ui' }),
    e(200, 'server', 's2', 'update', { source: 'ui' }),
    e(10, 'agent', 'a2', 'status_change', { details: 'marked offline: no heartbeat', severity: 'warn' }),
  ]);
  const top = pinProblems(groups, (x) => x.primary.entity_id === 'a2', 2);
  assert.deepEqual(top.map((x) => x.primary.entity_id), ['s1', 'a2']);
});

test('the same upload again is one line with a count', () => {
  const host = 'u2.test';
  const g = groupActivity([
    e(30, 'certificate', host, 'cert_imported', { entity_name: host, source: 'ui', details: 'domain 5, expires 2027-01-09' }),
    e(20, 'certificate', host, 'cert_imported', { entity_name: host, source: 'ui', details: 'domain 5, expires 2027-01-08' }),
  ]);
  assert.equal(g.length, 1);
  assert.equal(g[0].repeats, true);
});

test('backend events are read from their details', () => {
  assert.deepEqual(
    backendEvent({ action: 'backend_down', details: '10.0.0.5:9000 unreachable from edge1: dial tcp 10.0.0.5:9000: connect: connection refused' }),
    { address: '10.0.0.5', port: 9000, agent: 'edge1', error: 'dial tcp 10.0.0.5:9000: connect: connection refused' },
  );
  assert.deepEqual(
    backendEvent({ action: 'backend_recovered', details: '10.0.0.5:9000 reachable again from edge1 (down for 4m30s)' }),
    { address: '10.0.0.5', port: 9000, agent: 'edge1', downFor: '4m30s' },
  );
  assert.equal(backendEvent({ action: 'backend_down', details: '[fd00::5]:9000 unreachable from edge 1: timeout' })?.address, '[fd00::5]');
  assert.equal(backendEvent({ action: 'backend_down', details: 'something else' }), undefined);
  assert.equal(backendEvent({ action: 'update', details: '10.0.0.5:9000 unreachable from edge1: x' }), undefined);
});

test('a backend outage stays a problem until the same server recovers', () => {
  const now = new Date(at(600)).getTime();
  const down = e(10, 'server', 's1', 'backend_down', { severity: 'error', source: 'agent', details: '10.0.0.5:9000 unreachable from edge1: refused' });
  const other = e(200, 'server', 's1', 'update', { source: 'ui' });
  const up = e(300, 'server', 's1', 'backend_recovered', { source: 'agent', details: '10.0.0.5:9000 reachable again from edge1 (down for 4m50s)' });
  const noise = [1, 2, 3].map((i) => e(400 + i, 'domain', String(i), 'create', { source: 'ui' }));
  // Still down: the outage is kept although newer events would fill the preview.
  const open = overviewGroups(groupActivity([...noise, other, down]), 2, now);
  assert.ok(open.some((g) => g.primary.action === 'backend_down'));
  // Recovered: it is history like anything else.
  const groups = groupActivity([...noise, up, other, down]);
  assert.equal(groups.filter((g) => g.object === 'server:s1').length, 3, 'down, update and recovered are three lines');
  assert.ok(!overviewGroups(groups, 2, now).some((g) => g.primary.action === 'backend_down'));
});

test('a failed webhook delivery is over once one arrives, not when a test passes', () => {
  const now = new Date(at(600)).getTime();
  const failed = e(10, 'system', 'webhook', 'webhook_delivery_failed', { severity: 'error', details: '401 Unauthorized (event: status_change)' });
  const noise = [1, 2, 3].map((i) => e(400 + i, 'domain', String(i), 'create', { source: 'ui' }));
  assert.ok(overviewGroups(groupActivity([...noise, failed]), 2, now).some((g) => g.primary === failed));
  const after = (action: string) => overviewGroups(groupActivity([...noise, e(300, 'system', 'webhook', action), failed]), 2, now);
  assert.ok(!after('webhook_delivered').some((g) => g.primary === failed));
  // A test is audited for an unsaved URL too: the stored webhook may still fail.
  assert.ok(after('webhook_test').some((g) => g.primary === failed));
  assert.equal(linkFor(failed), '/settings#notifications');
});

test('object links and API key names', () => {
  assert.equal(activityLink('certificate', '*.example.com'), '/activity?entity_type=certificate&entity_id=*.example.com');
  assert.equal(activityLink('domain', '7'), '/activity?entity_type=domain&entity_id=7');
  assert.equal(apiKeyName({ source: 'api', actor: 'api_key:ci' }), 'ci');
  assert.equal(apiKeyName({ source: 'ui', actor: 'api_key:ci' }), undefined);
  assert.equal(apiKeyName({ source: 'api', actor: 'admin' }), undefined);
});

test('a ZIP export with the private key is its own warning line, one without the key is not', () => {
  const host = 'z.test';
  const g = groupActivity([
    e(40, 'certificate', host, 'cert_exported', { entity_name: host, source: 'ui', details: `zip export, private key included, via domain ${host}` }),
    e(35, 'certificate', host, 'cert_exported', { entity_name: host, source: 'ui', details: `zip export, no private key, via domain ${host}` }),
    e(0, 'domain', '5', 'create', { entity_name: host, source: 'ui' }),
  ]);
  assert.deepEqual(g.map((x) => effectiveAction(x.primary)), ['cert_key_exported', 'cert_exported', 'create']);
  assert.equal(g[0].tone, 'warn');
  assert.equal(g[0].severity, 'info', 'a key export is not a problem');
  assert.equal(g[1].tone, 'info');
});
