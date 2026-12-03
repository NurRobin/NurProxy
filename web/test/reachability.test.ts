import assert from 'node:assert/strict';
import test from 'node:test';
import {
  lastReachCheck, mergeReachStates, reachByVantage, reachCauseKey, reachFindings, reachPollMs,
  reachVantage, reachVerdict, unreachableFamilies,
} from '../src/lib/reachability.ts';
import type { AgentReachability } from '../src/lib/types.ts';

const at = '2026-12-03T10:00:00Z';
const row = (family: 'v4' | 'v6', port: number, state: AgentReachability['state'], cause: string, extra: Partial<AgentReachability> = {}): AgentReachability =>
  ({ agent_id: 'a1', family, port, state, cause, vantage: 'orchestrator', checked_at: at, ...extra });

test('cause keys: known causes keep their key, an empty reachable cause is ok, the rest is other', () => {
  assert.equal(reachCauseKey({ state: 'unreachable', cause: 'cgnat' }), 'cgnat');
  assert.equal(reachCauseKey({ state: 'unreachable', cause: 'foreign_answer' }), 'foreign_answer');
  assert.equal(reachCauseKey({ state: 'reachable', cause: '' }), 'ok');
  assert.equal(reachCauseKey({ state: 'unknown', cause: '' }), 'other');
  assert.equal(reachCauseKey({ state: 'unreachable', cause: 'something_new' }), 'other');
});

test('merging vantage points: one answer from outside is enough', () => {
  assert.equal(mergeReachStates([]), undefined);
  assert.equal(mergeReachStates(['unreachable', 'reachable']), 'reachable');
  assert.equal(mergeReachStates(['unknown', 'unreachable']), 'unreachable');
  assert.equal(mergeReachStates(['unknown']), 'unknown');
});

test('verdict over the published families', () => {
  assert.equal(reachVerdict(null), 'none');
  assert.equal(reachVerdict([]), 'none');
  assert.equal(reachVerdict([row('v4', 80, 'reachable', 'ok'), row('v4', 443, 'reachable', 'ok')]), 'reachable');
  // Existing mode: 443 proves the proxy, 80 stays unknown.
  assert.equal(reachVerdict([row('v4', 80, 'unknown', 'identity_unknown'), row('v4', 443, 'reachable', 'ok')]), 'reachable');
  assert.equal(reachVerdict([row('v4', 80, 'unknown', 'hairpin_inconclusive')]), 'unknown');
  assert.equal(reachVerdict([row('v4', 80, 'unreachable', 'cgnat'), row('v4', 443, 'unreachable', 'cgnat')]), 'unreachable');
  // DS-Lite: IPv6 answers, IPv4 does not.
  const dsLite = [row('v4', 443, 'unreachable', 'ds_lite'), row('v6', 443, 'reachable', 'ok')];
  assert.equal(reachVerdict(dsLite), 'partial');
  // With AAAA only the IPv4 failure does not reach any visitor.
  assert.equal(reachVerdict(dsLite, 'v6'), 'reachable');
  assert.equal(reachVerdict(dsLite, 'v4'), 'unreachable');
});

test('another agent reaching the edge outweighs the orchestrator failing', () => {
  const rows = [
    row('v4', 443, 'unreachable', 'timeout'),
    row('v4', 443, 'reachable', 'ok', { vantage: 'agent-2' }),
  ];
  assert.equal(reachVerdict(rows), 'reachable');
  assert.deepEqual(unreachableFamilies(rows), []);
});

test('a hairpin answer does not outweigh another agent failing', () => {
  const rows = [
    row('v4', 443, 'reachable', 'hairpin'),
    row('v4', 443, 'unreachable', 'refused', { vantage: 'agent-2' }),
  ];
  assert.equal(reachVerdict(rows), 'unreachable');
  assert.deepEqual(unreachableFamilies(rows), ['v4']);
  assert.equal(reachVerdict([row('v4', 443, 'reachable', 'hairpin')]), 'reachable');
});

test('unreachable families for the domain hint', () => {
  const rows = [row('v4', 80, 'unreachable', 'refused'), row('v6', 80, 'unknown', 'not_public'), row('v6', 443, 'reachable', 'ok')];
  assert.deepEqual(unreachableFamilies(rows), ['v4']);
  assert.deepEqual(unreachableFamilies(rows, 'v6'), []);
  assert.deepEqual(unreachableFamilies(undefined), []);
});

test('findings: grouped per vantage and cause, failures first, plain answers left out', () => {
  const rows = [
    row('v4', 80, 'reachable', 'hairpin'),
    row('v4', 443, 'unreachable', 'refused', { detail: 'dial tcp: connection refused' }),
    row('v6', 443, 'unreachable', 'refused'),
    row('v6', 80, 'reachable', 'ok'),
    row('v4', 80, 'unknown', 'hairpin_inconclusive', { vantage: 'agent-2' }),
  ];
  const f = reachFindings(rows);
  assert.deepEqual(f.map((x) => [x.key, x.state, x.vantage]), [
    ['refused', 'unreachable', 'orchestrator'],
    ['hairpin_inconclusive', 'unknown', 'agent-2'],
    ['hairpin', 'reachable', 'orchestrator'],
  ]);
  assert.deepEqual(f[0].families, ['v4', 'v6']);
  assert.deepEqual(f[0].ports, [443]);
  assert.equal(f[0].detail, 'dial tcp: connection refused');
  assert.equal(f[0].tone, 'warning');
  assert.equal(f[1].tone, 'info');
});

test('DS-Lite points to the address families unless AAAA only is already set', () => {
  const rows = [row('v4', 80, 'unreachable', 'ds_lite'), row('v4', 443, 'unreachable', 'ds_lite')];
  const open = reachFindings(rows, 'both');
  assert.equal(open.length, 1);
  assert.equal(open[0].key, 'ds_lite');
  assert.equal(open[0].editFamilies, true);
  assert.deepEqual(open[0].ports, [80, 443]);
  const done = reachFindings(rows, 'v6');
  assert.equal(done[0].key, 'ds_lite_done');
  assert.equal(done[0].editFamilies, false);
});

test('CGNAT offers the address families too, unless IPv4 is not published anyway', () => {
  const rows = [row('v4', 443, 'unreachable', 'cgnat')];
  assert.equal(reachFindings(rows, 'both')[0].editFamilies, true);
  assert.equal(reachFindings(rows, 'v6')[0].editFamilies, false);
  assert.equal(reachFindings([row('v4', 443, 'unreachable', 'refused')])[0].editFamilies, false);
});

test('CGNAT and DS-Lite point to tunnel edges, a closed port does not', () => {
  assert.equal(reachFindings([row('v4', 443, 'unreachable', 'cgnat')])[0].tunnel, true);
  assert.equal(reachFindings([row('v4', 443, 'unreachable', 'ds_lite')])[0].tunnel, true);
  assert.equal(reachFindings([row('v4', 443, 'unreachable', 'ds_lite')], 'v6')[0].tunnel, false);
  assert.equal(reachFindings([row('v4', 443, 'unreachable', 'refused')])[0].tunnel, false);
});

test('grid per vantage: other agents first, newest check time, families in order', () => {
  const rows = [
    row('v6', 443, 'reachable', 'ok'),
    row('v4', 80, 'reachable', 'ok', { checked_at: '2026-12-03T11:00:00Z' }),
    row('v4', 443, 'reachable', 'ok', { vantage: 'b-agent' }),
  ];
  const views = reachByVantage(rows);
  assert.deepEqual(views.map((v) => v.vantage), ['b-agent', 'orchestrator']);
  assert.deepEqual(views[1].families, ['v4', 'v6']);
  assert.equal(views[1].checkedAt, '2026-12-03T11:00:00Z');
  assert.equal(views[1].cells['v6:443'].state, 'reachable');
  assert.equal(lastReachCheck(rows), '2026-12-03T11:00:00Z');
  assert.equal(lastReachCheck([]), undefined);
});

test('vantage names: orchestrator, a known agent by name, an unknown one as given', () => {
  const agents = [{ id: 'id-2', name: 'edge2', fqdn: 'edge2.example.com' }];
  assert.deepEqual(reachVantage('orchestrator', agents), { kind: 'orchestrator' });
  assert.deepEqual(reachVantage('id-2', agents), { kind: 'agent', name: 'edge2' });
  assert.deepEqual(reachVantage('agent:id-2', agents), { kind: 'agent', name: 'edge2' });
  assert.deepEqual(reachVantage('edge2.example.com', agents), { kind: 'agent', name: 'edge2' });
  assert.deepEqual(reachVantage('id-9', agents), { kind: 'agent', name: 'id-9' });
});

test('poll fast only while a check runs', () => {
  assert.equal(reachPollMs(true), 2000);
  assert.equal(reachPollMs(false), 60000);
});

const ext = (family: 'v4' | 'v6', port: number, state: AgentReachability['state'], cause: string): AgentReachability =>
  row(family, port, state, cause, { vantage: 'external:check-host', vantage_name: 'check-host.net' });

test('external service: a TCP connection from outside counts in full, also over a hairpin answer', () => {
  // The orchestrator sits in the edge's network and saw nothing; the service connected.
  const rows = [
    row('v4', 80, 'unknown', 'hairpin_inconclusive'), row('v4', 443, 'unknown', 'hairpin_inconclusive'),
    ext('v4', 80, 'reachable', 'tcp_open'), ext('v4', 443, 'reachable', 'tcp_open'),
  ];
  assert.equal(reachVerdict(rows), 'reachable');
  // A failure the orchestrator saw is outweighed by the service's success.
  assert.equal(reachVerdict([row('v4', 443, 'unreachable', 'refused'), ext('v4', 443, 'reachable', 'tcp_open')]), 'reachable');
  assert.deepEqual(unreachableFamilies([row('v4', 443, 'unreachable', 'timeout'), ext('v4', 443, 'reachable', 'tcp_open')]), []);
  // The service's own failure counts like any other outside failure.
  assert.equal(reachVerdict([ext('v4', 443, 'unreachable', 'refused')]), 'unreachable');
});

test('external service: unsupported family and failures stay unknown and never mask a verdict', () => {
  const rows = [
    row('v6', 443, 'unreachable', 'timeout'),
    ext('v6', 443, 'unknown', 'external_unsupported'),
    ext('v4', 443, 'unknown', 'external_failed'),
  ];
  assert.deepEqual(unreachableFamilies(rows), ['v6']);
  assert.equal(reachCauseKey({ state: 'reachable', cause: 'tcp_open' }), 'tcp_open');
  assert.equal(reachCauseKey({ state: 'unknown', cause: 'external_unsupported' }), 'external_unsupported');
  // Connected and "does not check IPv6" need no callout; a failed service does.
  const keys = reachFindings([...rows, ext('v4', 80, 'reachable', 'tcp_open')]).map((f) => f.key);
  assert.ok(!keys.includes('tcp_open'));
  assert.ok(!keys.includes('external_unsupported'));
  assert.ok(keys.includes('external_failed'));
});

test('external service: named by the orchestrator, listed between agents and the orchestrator', () => {
  assert.deepEqual(reachVantage('external:check-host', [], 'check-host.net'), { kind: 'external', name: 'check-host.net' });
  assert.deepEqual(reachVantage('external:check-host'), { kind: 'external', name: 'check-host' });
  const views = reachByVantage([row('v4', 80, 'reachable', 'ok'), ext('v4', 80, 'reachable', 'tcp_open'),
    row('v4', 80, 'reachable', 'ok', { vantage: 'id-2' })]);
  assert.deepEqual(views.map((v) => v.vantage), ['id-2', 'external:check-host', 'orchestrator']);
});
