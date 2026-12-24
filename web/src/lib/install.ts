// Canonical install entry point. This is the single source of truth for the
// installer URL shown in the dashboard. When the dedicated install site
// (proxy.nurrobin.de/get) goes live, change INSTALL_URL here and every command
// in the UI follows.
export const INSTALL_URL =
  'https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh';

// Stand-ins for values the user has not entered yet. They are deliberately not
// valid hostnames or URLs, so a command copied with one of them in it fails
// loudly instead of registering an agent under an example domain.
export const ORCHESTRATOR_URL_PLACEHOLDER = '<ORCHESTRATOR_URL>';
export const AGENT_FQDN_PLACEHOLDER = '<EDGE_FQDN>';

// shellQuote renders a value as one shell word. Plain values stay as they are;
// anything else is single-quoted, so spaces, quotes, `;` or `$(...)` in a typed
// or pasted value can never become shell syntax in a command run as root.
export function shellQuote(value: string): string {
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

// agentInstallCommand renders the one-shot agent install command. The bare
// `agent` subcommand plus passthrough flags is handled by scripts/install.sh.
// The pipe sits on its own line so no line is wider than the URL itself.
// Empty inputs become the placeholders above (see agentInstallPlaceholders).
export function agentInstallCommand(orchestratorUrl: string, fqdn: string): string {
  return (
    `curl -fsSL ${INSTALL_URL} \\\n` +
    `  | sh -s -- agent \\\n` +
    `  --orchestrator ${orchestratorUrl.trim() ? shellQuote(orchestratorUrl.trim()) : ORCHESTRATOR_URL_PLACEHOLDER} \\\n` +
    `  --fqdn ${fqdn.trim() ? shellQuote(fqdn.trim()) : AGENT_FQDN_PLACEHOLDER}`
  );
}

const HOSTNAME = /^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$/;

// agentInstallInvalid names the first input that cannot be what it should be
// (an http(s) URL, a hostname), or null. Empty inputs are not invalid, they are
// missing (see agentInstallPlaceholders).
export function agentInstallInvalid(orchestratorUrl: string, fqdn: string): 'url' | 'fqdn' | null {
  const url = orchestratorUrl.trim();
  if (url) {
    let ok = false;
    try { ok = /^https?:$/.test(new URL(url).protocol) && !/[\s'"`$;|&<>\\]/.test(url); } catch { /* not a URL */ }
    if (!ok) return 'url';
  }
  const host = normalizeFqdn(fqdn);
  if (host && !HOSTNAME.test(host)) return 'fqdn';
  return null;
}

// agentInstallPlaceholders lists the placeholders agentInstallCommand put in
// for empty inputs. An empty list means the command is ready to run.
export function agentInstallPlaceholders(orchestratorUrl: string, fqdn: string): string[] {
  const missing: string[] = [];
  if (!orchestratorUrl.trim()) missing.push(ORCHESTRATOR_URL_PLACEHOLDER);
  if (!fqdn.trim()) missing.push(AGENT_FQDN_PLACEHOLDER);
  return missing;
}

// The server setting (Settings → Address for agents) that install and helper
// bootstrap commands are prefilled with.
export const AGENT_URL_SETTING = 'agent_url';

// agentOrchestratorUrl is the address the commands hand to an agent: the
// stored agent_url when one is set, otherwise the address the dashboard is
// open at.
export function agentOrchestratorUrl(stored: string | null | undefined, origin: string): string {
  const v = (stored ?? '').trim().replace(/\/+$/, '');
  return v || origin;
}

// agentUrlInvalid mirrors the server's agent_url rule: empty, or an http(s)
// address with host and optional port and nothing after it.
export function agentUrlInvalid(value: string): boolean {
  const v = value.trim();
  if (!v) return false;
  // Goes unquoted into shell commands: only URL characters a shell leaves alone.
  if (!/^[A-Za-z0-9:/._[\]-]+$/.test(v)) return true;
  // Scheme, host and port, at most one trailing slash. Checked on the raw text
  // because URL() turns 'host:' and 'host/.' into a bare origin the server refuses.
  if (!/^https?:\/\/[^/]*[^/:]\/?$/i.test(v)) return true;
  try {
    const u = new URL(v);
    return !/^https?:\/\//i.test(v) || !/^https?:$/.test(u.protocol) || !u.hostname
      || u.username !== '' || u.password !== '' || u.pathname !== '/' || u.port === '0';
  } catch {
    return true;
  }
}

// localHostname returns the hostname when the URL points at the local machine,
// which an agent on a separate edge server cannot reach.
export function localHostname(url: string): string | null {
  try {
    const host = new URL(url.trim()).hostname;
    if (host === 'localhost' || host.endsWith('.localhost') || host === '[::1]' || host.startsWith('127.')) return host;
  } catch { /* not a URL yet */ }
  return null;
}

// The agent's service user when the host did not report one: the default of
// `nurproxy-agent install --user`.
export const DEFAULT_AGENT_USER = 'nurproxy';

const SUDOERS_FILE = '/etc/sudoers.d/nurproxy-agent';

// existingManagedDirs lists the directories the agent writes when it manages an
// existing proxy, mirroring ResolveLayout in internal/agent/proxy/{nginx,apache}:
// the sites-available/sites-enabled pair on Debian, conf.d alone on RHEL. Only
// these get group write access, never the whole proxy config tree.
export function existingManagedDirs(kind: string, configDir: string): string[] {
  const clean = configDir.trim().replace(/\/+$/, '') || (kind === 'apache' ? '/etc/apache2' : '/etc/nginx');
  if (kind !== 'nginx' && kind !== 'apache') return [clean];
  const slash = clean.lastIndexOf('/');
  const parent = slash > 0 ? clean.slice(0, slash) : '';
  const base = clean.slice(slash + 1);
  switch (base) {
    case 'sites-available': return [clean, `${parent}/sites-enabled`];
    case 'sites-enabled': return [`${parent}/sites-available`, clean];
    case 'conf.d': return [clean];
    case 'httpd': return kind === 'apache' ? [`${clean}/conf.d`] : [`${clean}/sites-available`, `${clean}/sites-enabled`];
    default: return [`${clean}/sites-available`, `${clean}/sites-enabled`];
  }
}

// sudoersCommand renders one test/reload command for the sudoers line. sudoers
// only matches absolute paths, and the agent runs a bare binary name resolved
// through PATH, so a bare name is resolved on the host when the block runs. A
// leading "sudo" is dropped: the agent adds `sudo -n` itself when it is not root.
// The result is a list of pieces: literal sudoers text and bare binary names
// the host shell still has to resolve.
type Piece = { text: string } | { resolve: string };

// What may stand in a sudoers line without being read as sudoers syntax: a
// POSIX user name, an absolute binary path, a bare binary name for PATH lookup.
const SUDOERS_USER = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;
const SUDOERS_ABS_BIN = /^\/[A-Za-z0-9._/+-]+$/;
const SUDOERS_BARE_BIN = /^[A-Za-z0-9._+-]+$/;

function sudoersCommand(cmd: string): Piece[] {
  const fields = cmd.trim().split(/\s+/).filter(Boolean);
  if (fields[0] === 'sudo') fields.shift();
  if (fields.length === 0) return [];
  const [bin, ...args] = fields;
  const absolute = bin.startsWith('/');
  if (!(absolute ? SUDOERS_ABS_BIN : SUDOERS_BARE_BIN).test(bin)) return [];
  // sudoers matches arguments as fnmatch patterns: * ? [ ] ! would let the
  // entry cover more commands than the one shown, so such a command gets none.
  if (args.some((a) => /[*?[\]!]/.test(a))) return [];
  // sudoers reads , : = and \\ in arguments as its own syntax unless escaped.
  const rest = args.map((a) => ` ${a.replace(/[\\,:=]/g, '\\$&')}`).join('');
  return [absolute ? { text: bin } : { resolve: bin }, { text: rest }];
}

// One shell word that prints the pieces: literal text single-quoted, a bare
// binary as "$(command -v name)". Nothing the operator typed is left for the
// shell to interpret.
function shellWord(pieces: Piece[]): string {
  let out = '';
  let literal = '';
  const flush = () => { if (literal) out += `'${literal.replace(/'/g, `'\\''`)}'`; literal = ''; };
  for (const p of pieces) {
    if ('text' in p) { literal += p.text; continue; }
    flush();
    out += `"$(command -v ${shellQuote(p.resolve)})"`;
  }
  flush();
  return out;
}

// The config roots the dashboard may hand out group write in, per proxy kind.
// A config dir must be one of them or one level below (sites-available,
// conf.d), so every managed directory's parent is a root the agent never gets
// write access to, and nothing like /etc/sudoers.d can be named. The one
// exception is a named instance's own include dir (instanceConfigDirs), whose
// parent nurproxy-NAME is created by root and never granted either.
const PERM_CONFIG_ROOTS: Record<string, string[]> = {
  nginx: ['/etc/nginx'],
  apache: ['/etc/apache2', '/etc/httpd'],
  caddy: ['/etc/caddy'],
};

// permConfigDirAllowed reports whether the dashboard may hand out group write
// for a proxy config directory of this kind. Anything else, including what an
// agent reported, gets no permission block; the operator sets the host up by
// hand. Caddy's whole directory is granted, so it has to be the root itself.
export function permConfigDirAllowed(kind: string, configDir: string): boolean {
  const dir = configDir.trim().replace(/\/+$/, '');
  const name = instanceOfConfigDir(kind, dir);
  // nurproxy-X where X is no valid instance name (a reserved one such as
  // locks, or a malformed one) is never a plain config dir either.
  if (name === 'invalid') return false;
  if (typeof name === 'object' && instanceConfigDirs(kind, name.named).includes(dir)) return true;
  return (PERM_CONFIG_ROOTS[kind] ?? []).some((root) => {
    if (dir === root) return true;
    if (kind === 'caddy' || !dir.startsWith(`${root}/`)) return false;
    const rest = dir.slice(root.length + 1);
    return /^[A-Za-z0-9._+-]+$/.test(rest) && rest !== '.' && rest !== '..';
  });
}

// A named agent instance as the agent validates it (internal/agent/instance):
// 1 to 32 lowercase letters, digits and inner dashes, minus the reserved names.
const INSTANCE_NAME = /^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$/;

// The names instance.Validate refuses (instance.reserved): "helper" would
// collide with the default instance's helper paths, and "locks" would make
// nurproxy-locks, the lock group every instance user on the host shares, an
// instance's own group.
const RESERVED_INSTANCE_NAMES: ReadonlySet<string> = new Set(['helper', 'locks']);

// instanceConfigDirs lists the include dirs a named instance's existing proxy
// uses, mirroring instance.Paths: nginx's conf.d, Apache's flat Debian dir and
// RHEL conf.d. Empty for the default instance, an invalid name and Caddy.
export function instanceConfigDirs(kind: string, instance: string | undefined): string[] {
  const hint = instanceFromName(instance?.trim() ?? '');
  if (typeof hint !== 'object') return [];
  const dir = `${DEFAULT_AGENT_USER}-${hint.named}`;
  if (kind === 'nginx') return [`/etc/nginx/${dir}/conf.d`];
  if (kind === 'apache') return [`/etc/apache2/${dir}`, `/etc/httpd/${dir}/conf.d`];
  return [];
}

// instanceConfigDir picks the include dir of a named instance for the layout
// near (a config dir from detection or the OS default): RHEL's for a path
// below /etc/httpd, else the first. '' when the instance has none.
export function instanceConfigDir(kind: string, instance: string | undefined, near: string): string {
  const dirs = instanceConfigDirs(kind, instance);
  if (dirs.length === 0) return '';
  const clean = near.trim().replace(/\/+$/, '');
  if (dirs.includes(clean)) return clean;
  const rhel = kind === 'apache' && (clean === '/etc/httpd' || clean.startsWith('/etc/httpd/'));
  return rhel ? dirs[1] : dirs[0];
}

// Where a value points: the default instance, a named one, or nothing
// conclusive (a custom user name). A name that looks like an instance's but
// is not a valid one is 'invalid' and blocks any grant.
type InstanceHint = { named: string } | 'default' | 'unknown' | 'invalid';

function instanceFromName(name: string): InstanceHint {
  if (name === '' || name === 'default') return 'default';
  return INSTANCE_NAME.test(name) && !RESERVED_INSTANCE_NAMES.has(name) ? { named: name } : 'invalid';
}

// The instance a user name belongs to: nurproxy is the default agent's user,
// nurproxy-NAME the user `setup --instance NAME` creates. Any other name says
// nothing about the instance.
function instanceOfUser(user: string): InstanceHint {
  if (user === DEFAULT_AGENT_USER) return 'default';
  if (!user.startsWith(`${DEFAULT_AGENT_USER}-`)) return 'unknown';
  const hint = instanceFromName(user.slice(DEFAULT_AGENT_USER.length + 1));
  return hint === 'default' ? 'invalid' : hint;
}

// The instance a config directory belongs to: a nurproxy-NAME directory right
// below the proxy root is instance NAME's (instance.Paths), anything else is
// the default agent's.
function instanceOfConfigDir(kind: string, configDir: string): InstanceHint {
  const dir = configDir.trim().replace(/\/+$/, '');
  for (const root of PERM_CONFIG_ROOTS[kind] ?? []) {
    if (!dir.startsWith(`${root}/`)) continue;
    const first = dir.slice(root.length + 1).split('/')[0];
    if (!first.startsWith(`${DEFAULT_AGENT_USER}-`)) return 'default';
    const hint = instanceFromName(first.slice(DEFAULT_AGENT_USER.length + 1));
    return hint === 'default' ? 'invalid' : hint;
  }
  return 'default';
}

// agentReportedInstance is the instance the agent reported, as the permission
// helpers take it: its name, '' for the default instance, or undefined when
// the agent did not say (an older agent or an invalid name). A missing name
// alone is not the default instance.
export function agentReportedInstance(agent: { instance?: string; instance_reported?: boolean }): string | undefined {
  if (agent.instance) return agent.instance;
  return agent.instance_reported ? '' : undefined;
}

export type ExistingPermTarget = {
  // The agent instance the grants are for; '' is the default instance.
  instance: string;
  // The group that gets write access and that the user joins.
  group: string;
  // The user the grants are for.
  user: string;
  // The sudoers drop-in for the test + reload commands.
  sudoersFile: string;
};

// existingPermTarget decides whose grants the permission block hands out,
// mirroring BuildRemediation in internal/agent/proxy/permcheck: the default
// instance uses the group nurproxy and /etc/sudoers.d/nurproxy-agent, a named
// instance its own group nurproxy-NAME and /etc/sudoers.d/nurproxy-agent-NAME.
// The group nurproxy opens the default agent's root helper socket, agent.env
// and helper-staging, so an instance's user must never join it. The instance
// comes from the agent's report, its user name and the config directory; when
// they do not name the same instance the result is null and no command may be
// shown. instance undefined means the agent reported none, which is not the
// default instance: then the user or the directory has to name the instance,
// or the result is null too (permInstanceUnreported).
export function existingPermTarget(opts: { kind: string; configDir: string; user?: string; instance?: string }): ExistingPermTarget | null {
  const reportedUser = opts.user?.trim() ?? '';
  const hints: InstanceHint[] = [
    instanceOfConfigDir(opts.kind, opts.configDir),
    reportedUser ? instanceOfUser(reportedUser) : 'unknown',
  ];
  if (opts.instance !== undefined) hints.push(instanceFromName(opts.instance.trim()));
  if (hints.includes('invalid')) return null;
  if (permInstanceUnreported(opts)) return null;
  const known = hints.filter((h): h is { named: string } | 'default' => h !== 'unknown');
  const name = (h: { named: string } | 'default') => (h === 'default' ? '' : h.named);
  const instance = known.length > 0 ? name(known[0]) : '';
  if (known.some((h) => name(h) !== instance)) return null;
  if (instance === '') {
    return { instance, group: DEFAULT_AGENT_USER, user: reportedUser || DEFAULT_AGENT_USER, sudoersFile: SUDOERS_FILE };
  }
  const own = `${DEFAULT_AGENT_USER}-${instance}`;
  return { instance, group: own, user: reportedUser || own, sudoersFile: `${SUDOERS_FILE}-${instance}` };
}

// permInstanceUnreported: the agent reported no instance (instance undefined),
// its user is neither nurproxy nor nurproxy-NAME and the config directory is
// no instance's own, so nothing says whose grants these are. The user may be
// a named instance's on an older agent, and the group nurproxy would open the
// default agent's helper socket, agent.env and helper-staging to it.
export function permInstanceUnreported(opts: { kind: string; configDir: string; user?: string; instance?: string }): boolean {
  if (opts.instance !== undefined) return false;
  const user = opts.user?.trim() ?? '';
  if (user && instanceOfUser(user) !== 'unknown') return false;
  return typeof instanceOfConfigDir(opts.kind, opts.configDir) !== 'object';
}

// What to tell the operator when existingPermTarget refuses: when the agent
// reported no instance and nothing else names one (unreported), the agent has
// to be updated or the grants set by hand. When the agent's user and its
// reported instance agree on a named instance, only the config dir is wrong,
// so the instance's own dirs are named (configDirs). The same goes for a
// target whose dir is not one the block may cover, such as another dir below
// nurproxy-NAME. Otherwise the agent
// itself is not set up as one instance and `setup --instance` is the fix, for
// the instance named by the report, the dir or the user.
export type ExistingPermFix = { configDirs: string[]; instance?: string; unreported?: true };

export function existingPermFix(opts: { kind: string; configDir: string; user?: string; instance?: string }): ExistingPermFix {
  if (permInstanceUnreported(opts)) return { configDirs: [], unreported: true };
  const target = existingPermTarget(opts);
  if (target?.instance) return { configDirs: instanceConfigDirs(opts.kind, target.instance), instance: target.instance };
  const user = opts.user?.trim() ?? '';
  const agent = [
    user ? instanceOfUser(user) : 'unknown',
    opts.instance !== undefined ? instanceFromName(opts.instance.trim()) : 'unknown',
  ].filter((h) => h !== 'unknown');
  const first = agent[0];
  if (typeof first === 'object' && agent.every((h) => typeof h === 'object' && h.named === first.named)) {
    const configDirs = instanceConfigDirs(opts.kind, first.named);
    if (configDirs.length > 0) return { configDirs, instance: first.named };
  }
  const hints = [
    instanceFromName(opts.instance?.trim() ?? ''),
    instanceOfConfigDir(opts.kind, opts.configDir),
    instanceOfUser(user),
  ];
  for (const h of hints) if (typeof h === 'object') return { configDirs: [], instance: h.named };
  return { configDirs: [] };
}

// How an agent gets the rights to manage the host's proxy:
// - 'grants': group and sudoers grants on its user (existingPermBlock).
// - 'helper': only through its root helper. That is how `setup --instance`
//   builds an instance: its unit has NoNewPrivileges and a read-only /etc, so
//   the grants do nothing, and a group-writable include dir makes the next
//   setup run stop.
// - 'either': a named instance whose reports fit both.
export type InstanceGrantRoute = 'grants' | 'helper' | 'either';

// instanceGrantRoute tells an instance made by `setup --instance` from one
// built by hand. The instance name and the user cannot: NP_INSTANCE and a user
// nurproxy-NAME work without setup too. The unit can, but an unprivileged Linux
// agent does not report it in existing mode, so the reported cert dir has to
// do: it is the helper's while the agent applies through its helper, and else
// lies in the data dir, which the template unit fixes. The template's data dir
// is also the default of NP_INSTANCE alone, so there both remain possible.
export function instanceGrantRoute(
  agent: { cert_dir?: string; proxy_permissions?: { runtime_env?: { unit?: string; managed: boolean } } },
  instance: string,
): InstanceGrantRoute {
  const name = instanceFromName(instance.trim());
  if (typeof name !== 'object') return 'grants';
  const root = `/var/lib/nurproxy-agent/instances/${name.named}`;
  const env = agent.proxy_permissions?.runtime_env;
  const certDir = agent.cert_dir?.replace(/\/+$/, '');
  if (env?.unit === `nurproxy-agent@${name.named}.service` || certDir === `${root}/certs`) return 'helper';
  if (env && (env.unit || !env.managed)) return 'grants';
  return certDir && certDir !== `${root}/state/certs` ? 'grants' : 'either';
}

// existingPermRefusal is what to say when existingPermBlock is empty: the fix
// for the instance or its config dir, or null when the dir lies outside the
// proxy roots and the operator sets the permissions by hand. An instance that
// may come from `setup --instance` never gets that last advice: permissions
// set by hand do nothing under its unit.
export function existingPermRefusal(
  opts: { kind: string; configDir: string; user?: string; instance?: string },
  route: InstanceGrantRoute,
): ExistingPermFix | null {
  if (route === 'grants' && opts.configDir.trim() && !permConfigDirAllowed(opts.kind, opts.configDir)) return null;
  return existingPermFix(opts);
}

// existingPermBlock builds the shell commands that let an unprivileged agent
// write its proxy config and run exactly the test + reload commands as root.
// The sudoers line goes to a temp file first and is only installed when
// `visudo -cf` accepts it, so a bad line can never break sudo on the host.
// It runs in a subshell that stops before chgrp when a managed directory is a
// symlink or resolves elsewhere, so the grant can never land on, say, /usr/sbin.
// An empty string means no block can be offered (see permConfigDirAllowed and
// existingPermTarget).
export function existingPermBlock(opts: { kind: string; configDir: string; testCmd: string; reloadCmd: string; user?: string; instance?: string }): string {
  if (opts.configDir.trim() && !permConfigDirAllowed(opts.kind, opts.configDir)) return '';
  const target = existingPermTarget(opts);
  if (!target) return '';
  const { user, group } = target;
  const dirs = existingManagedDirs(opts.kind, opts.configDir).map(shellQuote).join(' ');
  const cmds = [opts.testCmd, opts.reloadCmd].map(sudoersCommand).filter((c) => c.length > 0);
  const lines = [
    '(',
    'set -e',
    `sudo groupadd -f ${group}`,
    `sudo usermod -aG ${group} ${shellQuote(user)}`,
    `sudo mkdir -p ${dirs}`,
    `for d in ${dirs}; do if [ -L "$d" ] || [ "$(readlink -f -- "$d")" != "$d" ]; then echo "nurproxy: $d is a symlink or resolves elsewhere, stopping" >&2; exit 1; fi; done`,
    `sudo chgrp -h ${group} ${dirs}`,
    `sudo chmod g+ws ${dirs}`,
  ];
  // A user name or binary that sudoers would parse as its own syntax gets no
  // sudoers line at all rather than a line that grants more than asked.
  if (cmds.length > 0 && SUDOERS_USER.test(user)) {
    const line: Piece[] = [{ text: `${user} ALL=(root) NOPASSWD: ` }];
    cmds.forEach((c, i) => line.push(...(i > 0 ? [{ text: ', ' }] : []), ...c));
    lines.push(
      'f=$(mktemp)',
      // printf, not echo: some shells' echo rewrites backslashes.
      `printf '%s\\n' ${shellWord(line)} > "$f"`,
      `sudo visudo -cf "$f" && sudo install -m 0440 -o root -g root "$f" ${target.sudoersFile}`,
      'rm -f "$f"',
    );
  }
  lines.push(')');
  return lines.join('\n');
}

// Default absolute binaries on Debian/Ubuntu, used when detection did not
// report one. The sudoers entry has to name the same absolute path the agent runs.
const DEFAULT_PROXY_BINARY: Record<string, string> = {
  nginx: '/usr/sbin/nginx',
  apache: '/usr/sbin/apachectl',
  caddy: '/usr/bin/caddy',
};

// The directories a detected binary may come from. Detection is reported by
// the agent, and the binary ends up in a NOPASSWD sudoers entry, so a path the
// agent could write itself (its data dir, /tmp, /opt) is never taken over.
const TRUSTED_BINARY_DIRS = new Set(['/usr/sbin', '/usr/bin', '/sbin', '/bin', '/usr/local/sbin', '/usr/local/bin']);

// trustedBinaryPath reports whether a path names a file directly inside one of
// the TRUSTED_BINARY_DIRS, in canonical form and without sudoers syntax.
export function trustedBinaryPath(path: string): boolean {
  if (!SUDOERS_ABS_BIN.test(path)) return false;
  const slash = path.lastIndexOf('/');
  const name = path.slice(slash + 1);
  return TRUSTED_BINARY_DIRS.has(path.slice(0, slash)) && name !== '' && name !== '.' && name !== '..';
}

// proxyBinary picks the absolute binary for a proxy kind: the detected one when
// it is the binary the default commands call and lives in a trusted system
// directory, else the distribution default.
export function proxyBinary(kind: string, detectedBinary?: string): string {
  const fallback = DEFAULT_PROXY_BINARY[kind] ?? kind;
  const detected = detectedBinary?.trim();
  if (!detected || !trustedBinaryPath(detected)) return fallback;
  const name = detected.slice(detected.lastIndexOf('/') + 1);
  const wanted = fallback.slice(fallback.lastIndexOf('/') + 1);
  return name === wanted ? detected : fallback;
}

// The host command that removes the agent service and its data after the agent
// was deleted in the dashboard (the token it holds is useless by then).
export const AGENT_UNINSTALL_COMMAND = 'sudo nurproxy-agent uninstall --purge';

// normalizeFqdn lower-cases a hostname and drops a trailing dot and spaces.
export function normalizeFqdn(fqdn: string): string {
  return fqdn.trim().toLowerCase().replace(/\.$/, '');
}

// firstLabel is the short name an agent gets by default: "edge9" for
// "edge9.example.com". The agent list uses these short names.
export function firstLabel(fqdn: string): string {
  const host = normalizeFqdn(fqdn);
  const dot = host.indexOf('.');
  return dot > 0 ? host.slice(0, dot) : host;
}

// fqdnInZone reports whether host is the zone apex or lies below it.
export function fqdnInZone(fqdn: string, zoneName: string): boolean {
  const host = normalizeFqdn(fqdn);
  const zone = normalizeFqdn(zoneName);
  return host !== '' && zone !== '' && (host === zone || host.endsWith('.' + zone));
}

// adoptZonePreselection picks the zones that contain the agent's hostname, or
// the only zone when there is just one, so approving with one click gives the
// agent working DNS.
export function adoptZonePreselection(fqdn: string, zones: { id: string; name: string }[]): Set<string> {
  const inside = zones.filter((z) => fqdnInZone(fqdn, z.name));
  if (inside.length > 0) return new Set(inside.map((z) => z.id));
  return zones.length === 1 ? new Set([zones[0].id]) : new Set();
}

// fqdnTaken reports whether another approved agent already uses the hostname.
// Pending agents do not count: they are the ones being set up.
export function fqdnTaken(fqdn: string, agents: { id: string; fqdn: string; status: string }[], exceptId?: string): boolean {
  const host = normalizeFqdn(fqdn);
  return host !== '' && agents.some((a) => a.id !== exceptId && a.status !== 'pending' && normalizeFqdn(a.fqdn) === host);
}

// latestAgent is the current copy of the agent a dialog was opened for, so
// what the agent reports later (its public address) shows while it is open.
export function latestAgent<T extends { id: string }>(agent: T | null, agents: T[] | undefined): T | null {
  if (!agent) return null;
  return agents?.find((a) => a.id === agent.id) ?? agent;
}

// agentAddresses lists the public addresses an agent reported, IPv4 first.
// Empty while the agent is still looking them up after registering.
export function agentAddresses(agent: { public_ip?: string; public_ip6?: string }): string[] {
  return [agent.public_ip, agent.public_ip6].filter((ip): ip is string => !!ip);
}
