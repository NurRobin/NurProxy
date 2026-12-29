import assert from 'node:assert/strict';
import test from 'node:test';
import { adoptZonePreselection, agentAddresses, agentReportedInstance, agentInstallCommand, agentInstallInvalid, agentOrchestratorUrl, agentUrlInvalid, existingManagedDirs, existingPermBlock, existingPermFix, existingPermRefusal, existingPermTarget, firstLabel, fqdnInZone, fqdnTaken, instanceConfigDir, instanceConfigDirs, instanceGrantRoute, latestAgent, localHostname, permConfigDirAllowed, permInstanceUnreported, proxyBinary, shellQuote, trustedBinaryPath } from '../src/lib/install.ts';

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
  assert.match(block, /printf '%s\\n' 'nurproxy ALL=\(root\) NOPASSWD: \/usr\/sbin\/nginx -t, \/usr\/sbin\/nginx -s reload' > "\$f"/);
  assert.match(block, /sudo visudo -cf "\$f" && sudo install -m 0440 -o root -g root "\$f" \/etc\/sudoers.d\/nurproxy-agent/);
  assert.doesNotMatch(block, /chgrp -R/);
  assert.doesNotMatch(block, /chgrp nurproxy \/etc\/nginx( |$)/m);
  assert.doesNotMatch(block, /\| sudo tee \/etc\/sudoers/);
});

test('existingPermBlock resolves bare binaries on the host and drops a leading sudo', () => {
  const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: 'nginx -t', reloadCmd: 'sudo nginx -s reload', instance: '' });
  assert.ok(block.includes(`printf '%s\\n' 'nurproxy ALL=(root) NOPASSWD: '"$(command -v nginx)"' -t, '"$(command -v nginx)"' -s reload' > "$f"`), block);
});

test('existingPermBlock without commands only grants the directories', () => {
  const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx/conf.d', testCmd: '', reloadCmd: ' ', instance: '' });
  assert.doesNotMatch(block, /sudoers/);
  assert.match(block, /sudo chgrp -h nurproxy \/etc\/nginx\/conf.d$/m);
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

test('shellQuote leaves plain words alone and quotes everything else', () => {
  const cases: [string, string][] = [
    ['edge1.example.com', 'edge1.example.com'],
    ['https://np.example.com:8443/x', 'https://np.example.com:8443/x'],
    ['edge 1', "'edge 1'"],
    ['a;rm -rf /', "'a;rm -rf /'"],
    ['$(id)', "'$(id)'"],
    ["it's", "'it'\\''s'"],
    ['', "''"],
  ];
  for (const [input, want] of cases) assert.equal(shellQuote(input), want, input);
});

test('existingPermBlock keeps quotes and shell syntax in a command literal', () => {
  const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: "/usr/sbin/nginx -t -g 'daemon off;'", reloadCmd: 'nginx -s reload; $(id)', user: 'np-user', instance: '' });
  const printf = block.split('\n').find((l) => l.startsWith('printf'))!;
  // The inner apostrophes are closed and reopened, so the word never ends early.
  assert.ok(printf.includes(`-g '\\''daemon off;'\\'', `), printf);
  // `$(id)` stays inside single quotes: text for sudoers, not a command for the shell.
  assert.ok(printf.includes(`' -s reload; $(id)' > "$f"`), printf);
  assert.match(block, /^sudo usermod -aG nurproxy np-user$/m);
});

test('existingPermBlock escapes what sudoers reads as its own syntax in arguments', () => {
  const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: '/usr/sbin/nginx -t -c /etc/nginx/a=b,c.conf', reloadCmd: '', instance: '' });
  assert.ok(block.includes('-c /etc/nginx/a\\=b\\,c.conf'), block);
});

test('agentInstallCommand quotes what was typed and keeps the placeholders bare', () => {
  assert.match(agentInstallCommand('https://np.example.com', 'edge1.example.com'), /--orchestrator https:\/\/np\.example\.com \\\n {2}--fqdn edge1\.example\.com$/);
  assert.match(agentInstallCommand('https://np.example.com', 'edge1; reboot'), /--fqdn 'edge1; reboot'$/);
  assert.match(agentInstallCommand('', ''), /--orchestrator <ORCHESTRATOR_URL> \\\n {2}--fqdn <EDGE_FQDN>$/);
});

test('agentInstallInvalid names the input that cannot work', () => {
  const cases: [string, string, ReturnType<typeof agentInstallInvalid>][] = [
    ['https://np.example.com', 'edge1.example.com', null],
    ['http://10.0.0.2:8080', 'Edge1.Example.com.', null],
    ['', '', null],
    ['np.example.com', 'edge1.example.com', 'url'],
    ['ftp://np.example.com', 'edge1.example.com', 'url'],
    ['https://np.example.com; id', 'edge1.example.com', 'url'],
    ['https://np.example.com', 'edge 1.example.com', 'fqdn'],
    ['https://np.example.com', 'edge1.example.com;id', 'fqdn'],
    ['https://np.example.com', 'https://edge1.example.com', 'fqdn'],
    ['https://np.example.com', '-edge.example.com', 'fqdn'],
  ];
  for (const [url, fqdn, want] of cases) assert.equal(agentInstallInvalid(url, fqdn), want, `${url} | ${fqdn}`);
});

test('existingPermBlock writes no sudoers line for a user or binary sudoers would parse', () => {
  const cases = [
    { user: 'x ALL=(ALL) NOPASSWD: ALL', testCmd: '/usr/sbin/nginx -t' },
    { user: 'np user', testCmd: '/usr/sbin/nginx -t' },
    { user: 'nurproxy', testCmd: '/usr/sbin/nginx,ALL -t' },
    { user: 'nurproxy', testCmd: 'ngi:nx -t' },
  ];
  for (const c of cases) {
    const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: c.testCmd, reloadCmd: '', user: c.user, instance: '' });
    assert.ok(!block.includes('printf'), JSON.stringify(c));
    assert.match(block, /^sudo chgrp -h nurproxy /m);
  }
});

test('proxyBinary takes a detected binary only from a system directory', () => {
  assert.equal(proxyBinary('nginx', '/var/lib/nurproxy-agent/bin/nginx'), '/usr/sbin/nginx');
  assert.equal(proxyBinary('nginx', '/tmp/nginx'), '/usr/sbin/nginx');
  assert.equal(proxyBinary('nginx', '/usr/sbin/../../tmp/nginx'), '/usr/sbin/nginx');
  assert.equal(proxyBinary('nginx', '/usr/sbin/x/nginx'), '/usr/sbin/nginx');
  assert.equal(proxyBinary('nginx', '/usr/bin/nginx'), '/usr/bin/nginx');
  assert.equal(proxyBinary('apache', '/usr/local/sbin/apachectl'), '/usr/local/sbin/apachectl');
  assert.equal(trustedBinaryPath('/sbin/nginx'), true);
  assert.equal(trustedBinaryPath('/opt/nginx/sbin/nginx'), false);
  assert.equal(trustedBinaryPath('/usr/sbin/'), false);
});

test('existingPermBlock writes no sudoers line for glob characters in arguments', () => {
  for (const arg of ['*', '-c /etc/nginx/*.conf', '-t?', '[a]', '!x']) {
    const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: `/usr/sbin/nginx ${arg}`, reloadCmd: '', user: 'nurproxy' });
    assert.ok(!block.includes('printf'), arg);
  }
});

test('existingPermBlock stops before chgrp when a managed directory is a symlink', () => {
  const lines = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: '', reloadCmd: '', instance: '' }).split('\n');
  assert.equal(lines[0], '(');
  assert.equal(lines[1], 'set -e');
  assert.equal(lines[lines.length - 1], ')');
  const check = lines.findIndex((l) => l.includes('[ -L "$d" ]'));
  const chgrp = lines.findIndex((l) => l.startsWith('sudo chgrp'));
  assert.ok(check > 0 && check < chgrp, lines.join('\n'));
  assert.match(lines[check], /readlink -f -- "\$d"/);
  assert.match(lines[check], /exit 1/);
  assert.ok(lines.every((l) => !/chgrp(?! -h)/.test(l) || !l.startsWith('sudo')), 'chgrp must not follow symlinks');
});

test('existingPermBlock offers nothing for a config directory outside the proxy roots', () => {
  const refused: [string, string][] = [
    ['nginx', '/usr/sbin'], ['nginx', '/etc'], ['nginx', '/etc/'], ['nginx', '/etc/../usr/sbin'],
    ['nginx', '/etc/nginx/../sudoers.d'], ['nginx', '/var/lib/nurproxy-agent/nginx'], ['nginx', '/etc//nginx'],
    ['nginx', 'etc/nginx'], ['nginx', '/etc/nginx/sites-available/x'], ['nginx', '/etc/apache2'],
    ['caddy', '/etc/sudoers.d'], ['caddy', '/etc/caddy/sub'], ['apache', '/etc/profile.d'], ['nginx', '/etc/my nginx/conf.d'],
  ];
  for (const [kind, dir] of refused) {
    assert.equal(permConfigDirAllowed(kind, dir), false, `${kind} ${dir}`);
    assert.equal(existingPermBlock({ kind, configDir: dir, testCmd: '/usr/sbin/nginx -t', reloadCmd: '', instance: '' }), '', `${kind} ${dir}`);
  }
  const allowed: [string, string][] = [
    ['nginx', '/etc/nginx'], ['nginx', '/etc/nginx/'], ['nginx', '/etc/nginx/conf.d'], ['nginx', '/etc/nginx/sites-available'],
    ['apache', '/etc/httpd/conf.d'], ['apache', '/etc/apache2'], ['caddy', '/etc/caddy'],
  ];
  for (const [kind, dir] of allowed) assert.equal(permConfigDirAllowed(kind, dir), true, `${kind} ${dir}`);
});

test('existingPermBlock never puts an instance user into the group nurproxy', () => {
  const cmds = { testCmd: '/usr/sbin/apachectl configtest', reloadCmd: '/usr/sbin/apachectl graceful' };
  const block = existingPermBlock({ kind: 'apache', configDir: '/etc/apache2/nurproxy-edge', user: 'nurproxy-edge', ...cmds });
  assert.notEqual(block, '');
  assert.doesNotMatch(block, /(groupadd -f|usermod -aG|chgrp -h) nurproxy(?!-edge)/);
  assert.match(block, /^sudo groupadd -f nurproxy-edge$/m);
  assert.match(block, /^sudo usermod -aG nurproxy-edge nurproxy-edge$/m);
  assert.match(block, /^sudo chgrp -h nurproxy-edge /m);
  assert.match(block, /printf '%s\\n' 'nurproxy-edge ALL=\(root\) NOPASSWD: /);
  assert.match(block, /"\$f" \/etc\/sudoers\.d\/nurproxy-agent-edge$/m);
  // The reported instance alone, without a user, picks the instance's user too.
  const reported = existingPermBlock({ kind: 'apache', configDir: '/etc/apache2/nurproxy-edge', instance: 'edge', ...cmds });
  assert.equal(reported, block);
});

test('existingPermBlock offers nothing when user, instance and directory disagree', () => {
  const cases: { configDir: string; user?: string; instance?: string }[] = [
    { configDir: '/etc/apache2/nurproxy-edge', user: 'nurproxy' },
    { configDir: '/etc/apache2/nurproxy-edge', user: 'nurproxy-web' },
    { configDir: '/etc/apache2', user: 'nurproxy-edge' },
    { configDir: '/etc/apache2/sites-available', user: 'nurproxy-edge' },
    { configDir: '/etc/apache2', instance: 'edge' },
    { configDir: '/etc/apache2', user: 'np-agent', instance: 'edge' },
    { configDir: '/etc/apache2/nurproxy-edge', instance: 'web' },
    { configDir: '/etc/apache2/nurproxy-edge', instance: '' },
    { configDir: '/etc/apache2/nurproxy-edge', user: 'nurproxy-edge', instance: 'default' },
    { configDir: '/etc/apache2/nurproxy-Edge', user: 'nurproxy-edge' },
    { configDir: '/etc/apache2/nurproxy-helper' },
    { configDir: '/etc/apache2/nurproxy-locks' },
    { configDir: '/etc/apache2', user: 'nurproxy-locks' },
    { configDir: '/etc/apache2', instance: 'locks' },
    { configDir: '/etc/apache2/nurproxy-default' },
    { configDir: '/etc/apache2', user: 'nurproxy-default' },
    { configDir: '/etc/apache2', instance: 'Bad Name' },
  ];
  for (const c of cases) {
    assert.equal(existingPermTarget({ kind: 'apache', ...c }), null, JSON.stringify(c));
    assert.equal(existingPermBlock({ kind: 'apache', testCmd: '/usr/sbin/apachectl configtest', reloadCmd: '', ...c }), '', JSON.stringify(c));
  }
});

test('existingPermTarget picks the instance group and sudoers file like BuildRemediation', () => {
  assert.deepEqual(existingPermTarget({ kind: 'nginx', configDir: '/etc/nginx', instance: '' }),
    { instance: '', group: 'nurproxy', user: 'nurproxy', sudoersFile: '/etc/sudoers.d/nurproxy-agent' });
  assert.deepEqual(existingPermTarget({ kind: 'nginx', configDir: '/etc/nginx', user: 'np-agent', instance: 'default' }),
    { instance: '', group: 'nurproxy', user: 'np-agent', sudoersFile: '/etc/sudoers.d/nurproxy-agent' });
  assert.deepEqual(existingPermTarget({ kind: 'apache', configDir: '/etc/apache2/nurproxy-edge/', user: 'np-agent' }),
    { instance: 'edge', group: 'nurproxy-edge', user: 'np-agent', sudoersFile: '/etc/sudoers.d/nurproxy-agent-edge' });
  assert.deepEqual(existingPermTarget({ kind: 'apache', configDir: '/etc/apache2/nurproxy-edge', user: 'nurproxy-edge', instance: 'edge' }),
    { instance: 'edge', group: 'nurproxy-edge', user: 'nurproxy-edge', sudoersFile: '/etc/sudoers.d/nurproxy-agent-edge' });
});

test('the shared lock group nurproxy-locks is never an instance', () => {
  // instance.Validate reserves "locks": nurproxy-locks is the group every
  // instance user joins, so no grant may hand it to a foreign user.
  const cases: { kind: string; configDir: string; user?: string; instance?: string }[] = [
    { kind: 'nginx', configDir: '/etc/nginx/nurproxy-locks/conf.d', user: 'np-agent' },
    { kind: 'nginx', configDir: '/etc/nginx', user: 'nurproxy-locks' },
    { kind: 'apache', configDir: '/etc/apache2/nurproxy-locks', user: 'nurproxy-locks', instance: 'locks' },
  ];
  for (const c of cases) assert.equal(existingPermTarget(c), null, JSON.stringify(c));
  assert.deepEqual(instanceConfigDirs('nginx', 'locks'), []);
});

test('existingPermFix names the instance dir when only the config dir is wrong', () => {
  // The common case: an instance agent whose dialog still shows the default layout.
  assert.deepEqual(existingPermFix({ kind: 'apache', configDir: '/etc/apache2', user: 'nurproxy-edge', instance: 'edge' }),
    { configDirs: ['/etc/apache2/nurproxy-edge', '/etc/httpd/nurproxy-edge/conf.d'], instance: 'edge' });
  assert.deepEqual(existingPermFix({ kind: 'apache', configDir: '/etc/apache2/sites-available', instance: 'edge' }),
    { configDirs: ['/etc/apache2/nurproxy-edge', '/etc/httpd/nurproxy-edge/conf.d'], instance: 'edge' });
  assert.deepEqual(existingPermFix({ kind: 'nginx', configDir: '/etc/nginx/nurproxy-web/conf.d', user: 'nurproxy-edge' }),
    { configDirs: ['/etc/nginx/nurproxy-edge/conf.d'], instance: 'edge' });
  // A custom user name does not contradict the reported instance.
  assert.deepEqual(existingPermFix({ kind: 'nginx', configDir: '/etc/nginx', user: 'np-agent', instance: 'edge' }),
    { configDirs: ['/etc/nginx/nurproxy-edge/conf.d'], instance: 'edge' });
});

test('existingPermRefusal never tells an instance from setup --instance to set permissions by hand', () => {
  const own = { configDirs: ['/etc/nginx/nurproxy-work/conf.d'], instance: 'work' };
  const agents = [{ user: 'nurproxy-work', instance: 'work' }, { user: 'nurproxy-work' }, { instance: 'work' }];
  for (const configDir of ['/etc/nginx/nurproxy-work/vhosts', '/etc/nginx/nurproxy-work', '/srv/x', '/etc/nginx/conf.d']) {
    for (const agent of agents) {
      const opts = { kind: 'nginx', configDir, ...agent };
      const label = JSON.stringify(opts);
      for (const route of ['helper', 'either'] as const) assert.deepEqual(existingPermRefusal(opts, route), own, `${route} ${label}`);
    }
  }
  // Built by hand, or the default agent: outside the roots it stays manual.
  assert.equal(existingPermRefusal({ kind: 'nginx', configDir: '/srv/x', user: 'nurproxy-work', instance: 'work' }, 'grants'), null);
  assert.equal(existingPermRefusal({ kind: 'nginx', configDir: '/srv/x', user: 'nurproxy', instance: '' }, 'grants'), null);
  assert.deepEqual(existingPermRefusal({ kind: 'nginx', configDir: '/etc/nginx', user: 'nurproxy-work', instance: 'work' }, 'grants'), own);
  assert.deepEqual(existingPermRefusal({ kind: 'nginx', configDir: '', user: 'np-agent' }, 'grants'), { configDirs: [], unreported: true });
});

test('existingPermFix points to setup --instance when user and instance disagree', () => {
  assert.deepEqual(existingPermFix({ kind: 'apache', configDir: '/etc/apache2', user: 'nurproxy-web', instance: 'edge' }), { configDirs: [], instance: 'edge' });
  assert.deepEqual(existingPermFix({ kind: 'apache', configDir: '/etc/apache2/nurproxy-edge', user: 'nurproxy' }), { configDirs: [], instance: 'edge' });
  assert.deepEqual(existingPermFix({ kind: 'apache', configDir: '/etc/apache2/nurproxy-web', instance: 'default', user: 'nurproxy' }), { configDirs: [], instance: 'web' });
  assert.deepEqual(existingPermFix({ kind: 'apache', configDir: '/etc/apache2', user: 'nurproxy-Edge' }), { configDirs: [] });
  // Caddy has no instance include dir, so only setup is left.
  assert.deepEqual(existingPermFix({ kind: 'caddy', configDir: '/etc/caddy', instance: 'edge' }), { configDirs: [], instance: 'edge' });
});

test('an instance include dir gets the instance block', () => {
  const nginx = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx/nurproxy-edge/conf.d', user: 'nurproxy-edge', instance: 'edge', testCmd: '/usr/sbin/nginx -t', reloadCmd: '/usr/sbin/nginx -s reload' });
  assert.match(nginx, /^sudo mkdir -p \/etc\/nginx\/nurproxy-edge\/conf\.d$/m);
  assert.match(nginx, /^sudo chgrp -h nurproxy-edge \/etc\/nginx\/nurproxy-edge\/conf\.d$/m);
  const rhel = existingPermBlock({ kind: 'apache', configDir: '/etc/httpd/nurproxy-edge/conf.d', instance: 'edge', testCmd: '/usr/sbin/apachectl configtest', reloadCmd: '' });
  assert.match(rhel, /^sudo chgrp -h nurproxy-edge \/etc\/httpd\/nurproxy-edge\/conf\.d$/m);
  // Only an instance's own conf.d two levels down is allowed, nothing like it.
  const refused: [string, string][] = [
    ['nginx', '/etc/nginx/nurproxy-edge/sites-available'],
    ['nginx', '/etc/nginx/nurproxy-Edge/conf.d'],
    ['nginx', '/etc/nginx/nurproxy-helper/conf.d'],
    ['nginx', '/etc/nginx/nurproxy-locks/conf.d'],
    ['apache', '/etc/apache2/nurproxy-locks'],
    ['apache', '/etc/apache2/nurproxy-helper'],
    ['nginx', '/etc/nginx/other/conf.d'],
    ['apache', '/etc/apache2/nurproxy-edge/conf.d'],
    ['apache', '/etc/httpd/nurproxy-edge/conf.d/x'],
    ['caddy', '/etc/caddy/nurproxy-edge/conf.d'],
  ];
  for (const [kind, dir] of refused) assert.equal(permConfigDirAllowed(kind, dir), false, `${kind} ${dir}`);
  for (const [kind, dir] of [['nginx', '/etc/nginx/nurproxy-edge/conf.d'], ['apache', '/etc/httpd/nurproxy-edge/conf.d/'], ['apache', '/etc/apache2/nurproxy-edge']]) {
    assert.equal(permConfigDirAllowed(kind, dir), true, `${kind} ${dir}`);
  }
});

test('instanceConfigDir seeds a named instance with its own include dir', () => {
  assert.deepEqual(instanceConfigDirs('nginx', 'edge'), ['/etc/nginx/nurproxy-edge/conf.d']);
  assert.deepEqual(instanceConfigDirs('nginx', undefined), []);
  assert.deepEqual(instanceConfigDirs('nginx', 'default'), []);
  assert.deepEqual(instanceConfigDirs('apache', 'Bad Name'), []);
  assert.deepEqual(instanceConfigDirs('caddy', 'edge'), []);
  assert.equal(instanceConfigDir('apache', 'edge', '/etc/apache2/sites-available'), '/etc/apache2/nurproxy-edge');
  assert.equal(instanceConfigDir('apache', 'edge', '/etc/httpd/conf.d'), '/etc/httpd/nurproxy-edge/conf.d');
  assert.equal(instanceConfigDir('apache', 'edge', '/etc/httpd/nurproxy-edge/conf.d/'), '/etc/httpd/nurproxy-edge/conf.d');
  assert.equal(instanceConfigDir('nginx', 'edge', '/etc/nginx/sites-available'), '/etc/nginx/nurproxy-edge/conf.d');
  assert.equal(instanceConfigDir('nginx', '', '/etc/nginx/sites-available'), '');
  // The seeded dir gives the instance its block right away.
  const seeded = instanceConfigDir('apache', 'edge', '/etc/apache2/sites-available');
  assert.notEqual(existingPermTarget({ kind: 'apache', configDir: seeded, user: 'nurproxy-edge', instance: 'edge' }), null);
});

test('existingPermBlock stays unchanged for the default instance', () => {
  const block = existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: '/usr/sbin/nginx -t', reloadCmd: '/usr/sbin/nginx -s reload', user: 'nurproxy' });
  assert.equal(block, [
    '(',
    'set -e',
    'sudo groupadd -f nurproxy',
    'sudo usermod -aG nurproxy nurproxy',
    'sudo mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled',
    'for d in /etc/nginx/sites-available /etc/nginx/sites-enabled; do if [ -L "$d" ] || [ "$(readlink -f -- "$d")" != "$d" ]; then echo "nurproxy: $d is a symlink or resolves elsewhere, stopping" >&2; exit 1; fi; done',
    'sudo chgrp -h nurproxy /etc/nginx/sites-available /etc/nginx/sites-enabled',
    'sudo chmod g+ws /etc/nginx/sites-available /etc/nginx/sites-enabled',
    'f=$(mktemp)',
    "printf '%s\\n' 'nurproxy ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/sbin/nginx -s reload' > \"$f\"",
    'sudo visudo -cf "$f" && sudo install -m 0440 -o root -g root "$f" /etc/sudoers.d/nurproxy-agent',
    'rm -f "$f"',
    ')',
  ].join('\n'));
  assert.equal(existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', testCmd: '/usr/sbin/nginx -t', reloadCmd: '/usr/sbin/nginx -s reload', user: 'nurproxy', instance: 'default' }), block);
});

// An agent that reported no instance (an older version, an invalid name) is
// not the default agent: its user might be a named instance's, and the group
// nurproxy opens the default agent's helper socket, agent.env and staging.
test('existingPermBlock never gives the group nurproxy to an agent that did not report its instance', () => {
  const cmds = { testCmd: '/usr/sbin/nginx -t', reloadCmd: '/usr/sbin/nginx -s reload' };
  const unreported: { kind: string; configDir: string; user?: string }[] = [
    { kind: 'nginx', configDir: '/etc/nginx' },
    { kind: 'nginx', configDir: '/etc/nginx/conf.d', user: 'np-agent' },
    { kind: 'nginx', configDir: '/etc/nginx', user: '   ' },
    { kind: 'apache', configDir: '/etc/apache2/sites-available', user: 'www-agent' },
    { kind: 'apache', configDir: '' },
    { kind: 'caddy', configDir: '/etc/caddy', user: 'edge' },
  ];
  for (const c of unreported) {
    const label = JSON.stringify(c);
    assert.equal(existingPermBlock({ ...c, ...cmds }), '', label);
    assert.equal(existingPermTarget(c), null, label);
    assert.equal(permInstanceUnreported(c), true, label);
    assert.deepEqual(existingPermFix(c), { configDirs: [], unreported: true }, label);
  }
  // The same agents that explicitly report the default instance keep today's block.
  for (const c of unreported) {
    const block = existingPermBlock({ ...c, ...cmds, instance: '' });
    assert.match(block, /^sudo usermod -aG nurproxy /m, JSON.stringify(c));
    assert.equal(permInstanceUnreported({ ...c, instance: '' }), false, JSON.stringify(c));
  }
  // The user or the config dir still names the instance without a report.
  assert.match(existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx', user: 'nurproxy', ...cmds }), /^sudo usermod -aG nurproxy nurproxy$/m);
  assert.match(existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx/nurproxy-edge/conf.d', user: 'nurproxy-edge', ...cmds }), /^sudo usermod -aG nurproxy-edge nurproxy-edge$/m);
  assert.match(existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx/nurproxy-edge/conf.d', user: 'np-agent', ...cmds }), /^sudo usermod -aG nurproxy-edge np-agent$/m);
  assert.match(existingPermBlock({ kind: 'nginx', configDir: '/etc/nginx/nurproxy-edge/conf.d', ...cmds }), /^sudo usermod -aG nurproxy-edge nurproxy-edge$/m);
  // A user that names an instance with a default-layout dir is a mismatch, not "unreported".
  assert.equal(permInstanceUnreported({ kind: 'nginx', configDir: '/etc/nginx', user: 'nurproxy-edge' }), false);
  assert.deepEqual(existingPermFix({ kind: 'nginx', configDir: '/etc/nginx', user: 'nurproxy-edge' }), { configDirs: ['/etc/nginx/nurproxy-edge/conf.d'], instance: 'edge' });
});

test('agentReportedInstance tells "default instance" from "not reported"', () => {
  assert.equal(agentReportedInstance({}), undefined);
  assert.equal(agentReportedInstance({ instance: '' }), undefined);
  assert.equal(agentReportedInstance({ instance_reported: false }), undefined);
  assert.equal(agentReportedInstance({ instance_reported: true }), '');
  assert.equal(agentReportedInstance({ instance: 'edge', instance_reported: true }), 'edge');
  // A stored name is a validated report even before the next beat after a restart.
  assert.equal(agentReportedInstance({ instance: 'edge' }), 'edge');
  // Fed into the block: only the explicit default report gets the group nurproxy.
  const cmds = { kind: 'nginx', configDir: '/etc/nginx', testCmd: '/usr/sbin/nginx -t', reloadCmd: '', user: 'np-agent' };
  assert.equal(existingPermBlock({ ...cmds, instance: agentReportedInstance({}) }), '');
  assert.match(existingPermBlock({ ...cmds, instance: agentReportedInstance({ instance_reported: true }) }), /^sudo usermod -aG nurproxy np-agent$/m);
});

test('latestAgent follows the agent list so late reports reach an open dialog', () => {
  const opened = { id: 'a', public_ip: '' };
  const fresh = { id: 'a', public_ip: '203.0.113.9' };
  assert.equal(latestAgent(null, [fresh]), null);
  assert.equal(latestAgent(opened, [{ id: 'b', public_ip: '' }, fresh]), fresh);
  assert.equal(latestAgent(opened, [{ id: 'b', public_ip: '' }]), opened, 'gone from the list: keep the snapshot');
  assert.equal(latestAgent(opened, undefined), opened);
});

test('agentAddresses lists reported addresses, IPv4 first, and nothing while they are looked up', () => {
  assert.deepEqual(agentAddresses({}), []);
  assert.deepEqual(agentAddresses({ public_ip: '', public_ip6: '' }), []);
  assert.deepEqual(agentAddresses({ public_ip6: '2001:db8::9' }), ['2001:db8::9']);
  assert.deepEqual(agentAddresses({ public_ip: '203.0.113.9', public_ip6: '2001:db8::9' }), ['203.0.113.9', '2001:db8::9']);
});

test('agentOrchestratorUrl prefers the stored agent_url and falls back to the origin', () => {
  const origin = 'https://dash.example.com';
  assert.equal(agentOrchestratorUrl('https://np.example.com:8443', origin), 'https://np.example.com:8443');
  assert.equal(agentOrchestratorUrl(' https://np.example.com/ ', origin), 'https://np.example.com');
  assert.equal(agentOrchestratorUrl('', origin), origin);
  assert.equal(agentOrchestratorUrl('   ', origin), origin);
  assert.equal(agentOrchestratorUrl(undefined, origin), origin);
  assert.equal(agentOrchestratorUrl(null, origin), origin);
  assert.match(agentInstallCommand(agentOrchestratorUrl('http://10.0.0.2:8080', origin), 'edge1.example.com'), /--orchestrator http:\/\/10\.0\.0\.2:8080 /);
});

test('agentUrlInvalid mirrors the server rule for agent_url', () => {
  for (const ok of ['', '  ', 'https://np.example.com', 'https://np.example.com/', 'http://10.0.0.2:8080', 'http://[fd00::2]:8080', 'HTTPS://NP.example.com', 'https://np.example.com:65535']) {
    assert.equal(agentUrlInvalid(ok), false, ok);
  }
  for (const bad of [
    'np.example.com', 'ftp://np.example.com', 'https://np.example.com/sub', 'https://np.example.com//',
    'https://np.example.com/?x=1', 'https://np.example.com?', 'https://np.example.com#top', 'https://user:pw@np.example.com',
    'https:np.example.com', 'https://', "https://np.example.com;rm -rf /", 'https://np.example.com$(id)', 'https://np(1).example.com', 'https://np.example.com/ x',
    'https://np.example.com:99999', 'https://np.example.com:0', 'https://np.example.com:', 'https://np.example.com:/',
    'https://np.example.com/.', 'https://np.example.com/..',
  ]) {
    assert.equal(agentUrlInvalid(bad), true, bad);
  }
});

test('instanceGrantRoute sends an instance from setup --instance to its root helper', () => {
  const root = '/var/lib/nurproxy-agent/instances/work';
  const unit = (u?: string, managed = true) => ({ proxy_permissions: { runtime_env: { unit: u, managed } } });
  const cases: [string, Parameters<typeof instanceGrantRoute>[0], string, string][] = [
    ['default instance', { cert_dir: '/var/lib/nurproxy-agent/state/certs' }, '', 'grants'],
    ['default instance by name', {}, 'default', 'grants'],
    ['template unit', unit('nurproxy-agent@work.service'), 'work', 'helper'],
    ['another instance\'s template unit', unit('nurproxy-agent@other.service'), 'work', 'grants'],
    ['applies through its helper', { cert_dir: `${root}/certs` }, 'work', 'helper'],
    ['applies through its helper, trailing slash', { cert_dir: `${root}/certs/` }, 'work', 'helper'],
    ['hand-built unit', { ...unit('nurproxy-agent-work.service'), cert_dir: `${root}/state/certs` }, 'work', 'grants'],
    ['started by hand', unit(undefined, false), 'work', 'grants'],
    ['data dir the template unit never uses', { cert_dir: '/var/lib/nurproxy-agent-work/certs' }, 'work', 'grants'],
    // The template's data dir is the default of NP_INSTANCE alone as well.
    ['data dir both use', { cert_dir: `${root}/state/certs` }, 'work', 'either'],
    ['service with an unknown unit', { ...unit(undefined), cert_dir: `${root}/state/certs` }, 'work', 'either'],
    ['nothing reported', {}, 'work', 'either'],
  ];
  for (const [name, agent, instance, want] of cases) assert.equal(instanceGrantRoute(agent, instance), want, name);
});
