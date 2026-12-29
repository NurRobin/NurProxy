import assert from 'node:assert/strict';
import test from 'node:test';
import { discoveryNotice, importItems, initialRows, rowsMissingAddress, rowsWithTakenName, sourceProblem } from '../src/lib/discovery.ts';
import type { DiscoveryCandidate } from '../src/lib/types.ts';

const candidates: DiscoveryCandidate[] = [
  { external_id: 'pve/pve1/qemu/101', name: 'web-01', addresses: [{ ip: '192.168.10.21', kind: 'private' }], suggested_address: '192.168.10.21' },
  { external_id: 'pve/pve1/qemu/102', name: 'db-01', addresses: [{ ip: '192.168.10.22', kind: 'private' }], suggested_address: '192.168.10.22', server_id: 's-1', server_name: 'db' },
  { external_id: 'pve/pve1/qemu/103', name: 'win-desktop', addresses: [] },
];

test('nothing starts selected; detected addresses are prefilled', () => {
  const rows = initialRows(candidates);
  assert.deepEqual(rows.map((r) => r.selected), [false, false, false]);
  assert.equal(rows[0].address, '192.168.10.21');
  assert.equal(rows[2].address, '');
});

test('only edited fields are sent and imported machines are never sent', () => {
  const rows = initialRows(candidates);
  rows[0].selected = true;
  rows[1].selected = true;
  rows[2].selected = true;
  rows[2].address = ' 10.0.0.9 ';
  rows[2].name = 'desktop';
  assert.deepEqual(importItems(rows, candidates), [
    { external_id: 'pve/pve1/qemu/101' },
    { external_id: 'pve/pve1/qemu/103', name: 'desktop', address: '10.0.0.9' },
  ]);
});

test('a selected machine without an address blocks the import', () => {
  const rows = initialRows(candidates);
  rows[2].selected = true;
  assert.deepEqual(rowsMissingAddress(rows).map((r) => r.external_id), ['pve/pve1/qemu/103']);
  rows[2].address = '10.0.0.9';
  assert.equal(rowsMissingAddress(rows).length, 0);
});

test('a machine imported under another agent can be imported again', async () => {
  const { importItems: items, importedOn } = await import('../src/lib/discovery.ts');
  const cands: DiscoveryCandidate[] = [
    { external_id: 'a', name: 'web', addresses: [], suggested_address: '10.0.0.1', imports: [{ server_id: 's1', server_name: 'web', agent_id: 'edge3' }] },
  ];
  const rows = initialRows(cands).map((r) => ({ ...r, selected: true }));
  assert.equal(importedOn(cands[0], 'edge1'), undefined);
  assert.equal(importedOn(cands[0], 'edge3')?.server_id, 's1');
  assert.deepEqual(items(rows, cands, 'edge1'), [{ external_id: 'a' }]);
  assert.deepEqual(items(rows, cands, 'edge3'), []);
});

test('server addresses: port and URL are refused, pasted URLs are cleaned', async () => {
  const { serverAddressProblem, cleanPastedAddress, rowsWithBadAddress } = await import('../src/lib/discovery.ts');
  const cases: [string, 'port' | 'url' | null][] = [
    ['10.0.0.5', null], ['app.internal', null], ['::1', null], ['', null],
    ['10.0.0.5:8080', 'port'], ['[::1]:80', 'port'],
    ['http://10.0.0.5', 'url'], ['10.0.0.5/app', 'url'], ['10.0.0.5 x', 'url'],
  ];
  for (const [addr, want] of cases) assert.equal(serverAddressProblem(addr), want, addr);
  assert.deepEqual(cleanPastedAddress('http://10.0.0.88/app'), { host: '10.0.0.88', port: 80 });
  assert.deepEqual(cleanPastedAddress('https://grafana.lan:3000/d/x?y=1'), { host: 'grafana.lan', port: 3000 });
  assert.deepEqual(cleanPastedAddress('10.0.0.5:8080'), { host: '10.0.0.5', port: 8080 });
  assert.equal(cleanPastedAddress('10.0.0.5'), null);
  assert.equal(cleanPastedAddress('not an address'), null);
  const rows = [
    { external_id: 'a', selected: true, name: 'a', address: '192.168.10.21:8080' },
    { external_id: 'b', selected: true, name: 'b', address: '192.168.10.22' },
    { external_id: 'c', selected: false, name: 'c', address: 'http://x' },
  ];
  assert.deepEqual(rowsWithBadAddress(rows).map((r) => r.external_id), ['a']);
});

test('bridges and virtual links sort after LAN interfaces', async () => {
  const { sortNetworks } = await import('../src/lib/discovery.ts');
  const nets = [
    { interface: 'incusbr0', network: '10.10.0.0/24' },
    { interface: 'docker0', network: '172.17.0.0/16' },
    { interface: 'eth0', network: 'fd00::/64' },
    { interface: 'eth0', network: '192.168.1.0/24' },
    { interface: 'wg0', network: '10.8.0.0/24' },
  ];
  assert.deepEqual(sortNetworks(nets).map((n) => `${n.interface} ${n.network}`), [
    'eth0 192.168.1.0/24', 'wg0 10.8.0.0/24', 'eth0 fd00::/64', 'incusbr0 10.10.0.0/24', 'docker0 172.17.0.0/16',
  ]);
});

test('private IPv4 LANs come before VPN ranges and IPv6', async () => {
  const { sortNetworks, isPrivateIPv4 } = await import('../src/lib/discovery.ts');
  const nets = [
    { interface: 'wt0', network: '100.92.0.0/16' },
    { interface: 'eth0', network: 'fd00::/64' },
    { interface: 'nurlearn0', network: '10.246.0.0/24' },
    { interface: 'wlan0', network: '192.168.178.0/24' },
  ];
  assert.deepEqual(sortNetworks(nets).map((n) => n.interface), ['nurlearn0', 'wlan0', 'wt0', 'eth0']);
  const cases: [string, boolean][] = [
    ['10.0.0.0/8', true], ['172.16.5.0/24', true], ['172.32.0.0/16', false], ['192.168.1.4', true], ['100.64.0.0/10', false], ['fd00::/64', false],
  ];
  for (const [addr, want] of cases) assert.equal(isPrivateIPv4(addr), want, addr);
});

test('serverOrigin reads the notes NurProxy writes, nothing else', async () => {
  const { serverOrigin, nginxNote } = await import('../src/lib/discovery.ts');
  const cases: [string | undefined, unknown][] = [
    ['Proxmox VM 101 on pve1', { kind: 'proxmox', guest: 'vm', id: '101', node: 'pve1' }],
    ['Proxmox container 200 on pve1', { kind: 'proxmox', guest: 'container', id: '200', node: 'pve1' }],
    [nginxNote(['grafana.example.com', 'g.example.com']), { kind: 'nginx', names: 'grafana.example.com, g.example.com' }],
    ['my own note', null],
    ['', null],
    [undefined, null],
  ];
  for (const [notes, want] of cases) assert.deepEqual(serverOrigin(notes), want, String(notes));
});

test('import rows with a name that is not free on the agent are found', () => {
  const row = (id: string, name: string, selected = true) => ({ external_id: id, selected, name, address: '10.0.0.1' });
  const taken = rowsWithTakenName([
    row('1', ' Web '),      // an existing server, other case and spaces
    row('2', 'cache'),
    row('3', 'CACHE'),      // the same name as row 2
    row('4', 'web', false), // not selected: not checked
    row('5', ''),           // falls back to the machine name on the server
    row('6', 'queue'),
  ], ['web', 'db']);
  assert.deepEqual([...taken.entries()], [['1', 'exists'], ['3', 'twice']]);
});

test('a discovery source is a problem when its run failed or is long overdue', () => {
  const now = Date.UTC(2026, 10, 30, 12, 0, 0);
  const ago = (min: number) => new Date(now - min * 60_000).toISOString();
  const src = (extra: object) => ({ sync_interval: 0, created_at: ago(10_000), ...extra });
  assert.equal(sourceProblem(src({ last_run_at: ago(5), last_error: 'connection refused' }), now), 'failed');
  assert.equal(sourceProblem(src({ last_run_at: ago(100_000) }), now), null, 'on demand only: never overdue');
  assert.equal(sourceProblem(src({ sync_interval: 900, last_run_at: ago(20) }), now), null, 'a little late is fine');
  assert.equal(sourceProblem(src({ sync_interval: 900, last_run_at: ago(31) }), now), 'overdue');
  assert.equal(sourceProblem(src({ sync_interval: 300, last_run_at: ago(14) }), now), null, 'short intervals get ten minutes of grace');
  assert.equal(sourceProblem(src({ sync_interval: 300, last_run_at: ago(16) }), now), 'overdue');
  assert.equal(sourceProblem(src({ sync_interval: 900, created_at: ago(5) }), now), null, 'a new source has not had its turn yet');
});

test('a discovery notice only speaks up on a deviation', () => {
  const now = Date.parse('2026-11-30T13:00:00Z');
  const seen_at = '2026-11-30T12:30:00Z';
  const running = { status: 'running', addresses: ['192.168.10.30', '10.8.0.3'], suggested_address: '192.168.10.30', seen_at };
  const cases: [string, Parameters<typeof discoveryNotice>[0], boolean, ReturnType<typeof discoveryNotice>][] = [
    ['not imported', { address: '10.0.0.5' }, true, null],
    ['running at its address', { address: '10.8.0.3', discovery: running }, true, null],
    ['running elsewhere', { address: '192.168.10.99', discovery: running }, false, { notRunning: undefined, newAddress: '192.168.10.30', seenAt: seen_at, stale: false }],
    ['a host name is left alone', { address: 'jellyfin.lan', discovery: running }, true, null],
    ['IPv6 address moved', { address: 'fd00::9', discovery: { ...running, addresses: ['fd00::1'], suggested_address: undefined } }, true, { notRunning: undefined, newAddress: 'fd00::1', seenAt: seen_at, stale: false }],
    ['stopped and in use', { address: '10.0.0.9', discovery: { status: 'stopped', addresses: [], seen_at } }, true, { notRunning: 'stopped', newAddress: undefined, seenAt: seen_at, stale: false }],
    ['stopped, nothing uses it', { address: '10.0.0.9', discovery: { status: 'stopped', addresses: [], seen_at } }, false, null],
    ['unknown status says nothing', { address: '10.0.0.9', discovery: { status: '', addresses: [] } }, true, null],
    ['addresses missing in the answer', { address: '10.0.0.9', discovery: { status: 'running', addresses: null } }, true, null],
    ['view without a time', { address: '10.0.0.9', discovery: { status: 'stopped', addresses: [] } }, true, { notRunning: 'stopped', newAddress: undefined, seenAt: undefined, stale: true }],
    ['moved, view without a time', { address: '192.168.10.99', discovery: { ...running, seen_at: undefined } }, true, { notRunning: undefined, newAddress: '192.168.10.30', seenAt: undefined, stale: true }],
    ['old view', { address: '10.0.0.9', discovery: { status: 'paused', addresses: [], seen_at: '2026-11-27T12:00:00Z' } }, true, { notRunning: 'paused', newAddress: undefined, seenAt: '2026-11-27T12:00:00Z', stale: true }],
  ];
  for (const [name, server, inUse, want] of cases) assert.deepEqual(discoveryNotice(server, inUse, now), want, name);
});
