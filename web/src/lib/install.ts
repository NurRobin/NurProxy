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

// agentInstallCommand renders the one-shot agent install command. The bare
// `agent` subcommand plus passthrough flags is handled by scripts/install.sh.
// The pipe sits on its own line so no line is wider than the URL itself.
// Empty inputs become the placeholders above (see agentInstallPlaceholders).
export function agentInstallCommand(orchestratorUrl: string, fqdn: string): string {
  return (
    `curl -fsSL ${INSTALL_URL} \\\n` +
    `  | sh -s -- agent \\\n` +
    `  --orchestrator ${orchestratorUrl.trim() || ORCHESTRATOR_URL_PLACEHOLDER} \\\n` +
    `  --fqdn ${fqdn.trim() || AGENT_FQDN_PLACEHOLDER}`
  );
}

// agentInstallPlaceholders lists the placeholders agentInstallCommand put in
// for empty inputs. An empty list means the command is ready to run.
export function agentInstallPlaceholders(orchestratorUrl: string, fqdn: string): string[] {
  const missing: string[] = [];
  if (!orchestratorUrl.trim()) missing.push(ORCHESTRATOR_URL_PLACEHOLDER);
  if (!fqdn.trim()) missing.push(AGENT_FQDN_PLACEHOLDER);
  return missing;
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
function sudoersCommand(cmd: string): string {
  const fields = cmd.trim().split(/\s+/).filter(Boolean);
  if (fields[0] === 'sudo') fields.shift();
  if (fields.length === 0) return '';
  const [bin, ...args] = fields;
  const path = bin.startsWith('/') ? bin : `$(command -v ${bin})`;
  return [path, ...args].join(' ');
}

// existingPermBlock builds the shell commands that let an unprivileged agent
// write its proxy config and run exactly the test + reload commands as root.
// The sudoers line goes to a temp file first and is only installed when
// `visudo -cf` accepts it, so a bad line can never break sudo on the host.
export function existingPermBlock(opts: { kind: string; configDir: string; testCmd: string; reloadCmd: string; user?: string }): string {
  const user = opts.user?.trim() || DEFAULT_AGENT_USER;
  const dirs = existingManagedDirs(opts.kind, opts.configDir).join(' ');
  const cmds = [opts.testCmd, opts.reloadCmd].map(sudoersCommand).filter(Boolean);
  const lines = [
    'sudo groupadd -f nurproxy',
    `sudo usermod -aG nurproxy ${user}`,
    `sudo mkdir -p ${dirs}`,
    `sudo chgrp nurproxy ${dirs}`,
    `sudo chmod g+ws ${dirs}`,
  ];
  if (cmds.length > 0) {
    const line = `${user} ALL=(root) NOPASSWD: ${cmds.join(', ')}`;
    // Double quotes only when a path is resolved on the host; the line holds
    // no other shell syntax.
    const quoted = line.includes('$(') ? `"${line}"` : `'${line}'`;
    lines.push(
      'f=$(mktemp)',
      `echo ${quoted} > "$f"`,
      `sudo visudo -cf "$f" && sudo install -m 0440 -o root -g root "$f" ${SUDOERS_FILE}`,
      'rm -f "$f"',
    );
  }
  return lines.join('\n');
}

// Default absolute binaries on Debian/Ubuntu, used when detection did not
// report one. The sudoers entry has to name the same absolute path the agent runs.
const DEFAULT_PROXY_BINARY: Record<string, string> = {
  nginx: '/usr/sbin/nginx',
  apache: '/usr/sbin/apachectl',
  caddy: '/usr/bin/caddy',
};

// proxyBinary picks the absolute binary for a proxy kind: the detected one when
// it is the binary the default commands call, else the distribution default.
export function proxyBinary(kind: string, detectedBinary?: string): string {
  const fallback = DEFAULT_PROXY_BINARY[kind] ?? kind;
  const detected = detectedBinary?.trim();
  if (!detected || !detected.startsWith('/')) return fallback;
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
