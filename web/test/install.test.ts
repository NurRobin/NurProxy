import assert from 'node:assert/strict';
import test from 'node:test';
import { adoptZonePreselection, existingManagedDirs, existingPermBlock, firstLabel, fqdnInZone, fqdnTaken, localHostname, proxyBinary } from '../src/lib/install.ts';

test('existingManagedDirs mirrors the agent layouts and never returns the whole config root', () => {
  const cases: [string, string, string[]][] = [
    ['nginx', '/etc/nginx', ['/etc/nginx/sites-available', '/etc/nginx/sites-enabled']],
    ['nginx', '/etc/nginx/', ['/etc/nginx/sites-available', '/etc/nginx/sites-enabled']],
    ['nginx', '/etc/nginx/sites-available', ['/etc/nginx/sites-available', '/etc/nginx/sites-enabled']],
    ['nginx', '/etc/nginx/sites-enabled', ['/etc/nginx/sites-available', '/etc/nginx/sites-enabled']],
    ['nginx', '/etc/nginx/conf.d', ['/etc/nginx/conf.d']],
    ['apache', '/etc/httpd', ['/etc/httpd/conf.d']],
    ['apache', '/etc/apache2', ['/etc/apache2/sites-available', '/etc/apache2/sites-enabled']],
    ['nginx', '', ['/etc/nginx/sites-available', '/etc/nginx/sites-enabled']],
    ['caddy', '/etc/caddy', ['/etc/caddy']],
  ];
  for (const [kind, dir, want] of cases) assert.deepEqual(existingManagedDirs(kind, dir), want, `${kind} ${dir}`);
});

test('existingPermBlock checks the sudoers line with visudo before installing it', () => {
  const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: '/usr/sbin/nginx -t', reloadCmd: '/usr/sbin/nginx -s reload', user: 'nurproxy' });
  assert.match(block, /echo 'nurproxy ALL=\(root\) NOPASSWD: \/usr\/sbin\/nginx -t, \/usr\/sbin\/nginx -s reload' > "\$f"/);
  assert.match(block, /sudo visudo -cf "\$f" && sudo install -m 0440 -o root -g root "\$f" \/etc\/sudoers.d\/nurproxy-agent/);
  assert.doesNotMatch(block, /chgrp -R/);
  assert.doesNotMatch(block, /chgrp nurproxy \/etc\/nginx( |$)/m);
  assert.doesNotMatch(block, /\| sudo tee \/etc\/sudoers/);
});

test('existingPermBlock resolves bare binaries on the host and drops a leading sudo', () => {
  const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: 'nginx -t', reloadCmd: 'sudo nginx -s reload' });
  assert.match(block, /echo "nurproxy ALL=\(root\) NOPASSWD: \$\(command -v nginx\) -t, \$\(command -v nginx\) -s reload" > "\$f"/);
});

test('existingPermBlock without commands only grants the directories', () => {
  const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx/conf.d', testCmd: '', reloadCmd: ' ' });
  assert.doesNotMatch(block, /sudoers/);
  assert.match(block, /sudo chgrp nurproxy \/etc\/nginx\/conf.d$/m);
});

test('proxyBinary prefers the detected path only when it is the same binary', () => {
  assert.equal(proxyBinary('nginx', '/usr/local/sbin/nginx'), '/usr/local/sbin/nginx');
  assert.equal(proxyBinary('nginx', undefined), '/usr/sbin/nginx');
  assert.equal(proxyBinary('nginx', 'nginx'), '/usr/sbin/nginx');
  assert.equal(proxyBinary('apache', '/usr/sbin/apache2'), '/usr/sbin/apachectl');
  assert.equal(proxyBinary('caddy', '/usr/bin/caddy'), '/usr/bin/caddy');
});

test('localHostname flags loopback orchestrator URLs only', () => {
  assert.equal(localHostname('http://localhost:8080'), 'localhost');
  assert.equal(localHostname('http://127.0.0.1:8080'), '127.0.0.1');
  assert.equal(localHostname('https://proxy.example.com'), null);
  assert.equal(localHostname('not a url'), null);
});

test('firstLabel gives the short agent name', () => {
  const cases: [string, string][] = [
    ['edge9.sandbox.test', 'edge9'],
    ['Edge1.Example.com.', 'edge1'],
    ['localhost', 'localhost'],
    ['  ', ''],
  ];
  for (const [input, want] of cases) assert.equal(firstLabel(input), want, input);
});

test('fqdnInZone matches the apex and names below it, not look-alikes', () => {
  const cases: [string, string, boolean][] = [
    ['edge1.sandbox.test', 'sandbox.test', true],
    ['sandbox.test', 'sandbox.test', true],
    ['EDGE1.SANDBOX.TEST.', 'sandbox.test', true],
    ['edge9.local', 'sandbox.test', false],
    ['edge1.notsandbox.test', 'sandbox.test', false],
    ['', 'sandbox.test', false],
  ];
  for (const [host, zone, want] of cases) assert.equal(fqdnInZone(host, zone), want, `${host} in ${zone}`);
});

test('adoptZonePreselection picks containing zones, else the only zone', () => {
  const zones = [{ id: 'z1', name: 'sandbox.test' }, { id: 'z2', name: 'other.test' }];
  assert.deepEqual([...adoptZonePreselection('edge1.sandbox.test', zones)], ['z1']);
  assert.deepEqual([...adoptZonePreselection('edge9.local', zones)], []);
  assert.deepEqual([...adoptZonePreselection('edge9.local', [zones[0]])], ['z1']);
});

test('fqdnTaken ignores pending agents and the agent being edited', () => {
  const agents = [
    { id: 'a1', fqdn: 'edge1.sandbox.test', status: 'adopted' },
    { id: 'a2', fqdn: 'edge2.sandbox.test', status: 'pending' },
  ];
  assert.equal(fqdnTaken('EDGE1.sandbox.test', agents), true);
  assert.equal(fqdnTaken('edge1.sandbox.test', agents, 'a1'), false);
  assert.equal(fqdnTaken('edge2.sandbox.test', agents), false);
  assert.equal(fqdnTaken('', agents), false);
});
