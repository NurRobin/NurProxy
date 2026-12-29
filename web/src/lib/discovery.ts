import type { DiscoveryCandidate, DiscoveredAddressKind, DiscoveredNetwork } from './types';

/** One row of the import table: what the operator selected and edited. */
export interface ImportRow {
  external_id: string;
  selected: boolean;
  name: string;
  address: string;
}

/** Address kinds the agent can plausibly reach; the rest stay visible but are never preselected. */
const USABLE: ReadonlySet<DiscoveredAddressKind> = new Set(['private', 'shared', 'public']);

export function isUsableAddress(kind: DiscoveredAddressKind): boolean {
  return USABLE.has(kind);
}

/**
 * Initial rows for a discovery result. Nothing starts selected: a source can
 * report dozens of guests, and an "Import" click should only bring in the ones
 * the operator picked ("Select all" is one click away).
 */
export function initialRows(candidates: DiscoveryCandidate[]): ImportRow[] {
  return candidates.map((c) => ({
    external_id: c.external_id,
    selected: false,
    name: c.name,
    address: c.suggested_address ?? '',
  }));
}

/** Selected rows that cannot be imported because no address is set. */
export function rowsMissingAddress(rows: ImportRow[]): ImportRow[] {
  return rows.filter((r) => r.selected && r.address.trim() === '');
}

/** Every server imported from a candidate (older APIs only report the first). */
export function candidateImports(c: DiscoveryCandidate): { server_id: string; server_name: string; agent_id: string }[] {
  if (c.imports && c.imports.length > 0) return c.imports;
  return c.server_id ? [{ server_id: c.server_id, server_name: c.server_name ?? '', agent_id: c.agent_id ?? '' }] : [];
}

/**
 * The import of a candidate that blocks importing it into agentId: one under
 * that same agent. A machine imported under another agent can be imported
 * again (each agent gets its own server). Without an agent any import blocks.
 */
export function importedOn(c: DiscoveryCandidate, agentId?: string) {
  const all = candidateImports(c);
  return agentId === undefined ? all[0] : all.find((i) => i.agent_id === agentId);
}

/** Selected rows whose address the API would refuse (port, scheme, path). */
export function rowsWithBadAddress(rows: ImportRow[]): ImportRow[] {
  return rows.filter((r) => r.selected && r.address.trim() !== '' && serverAddressProblem(r.address) !== null);
}

/**
 * Selected rows whose server name is not free on the target agent, by
 * external id: 'exists' when a server there already has the name, 'twice'
 * when an earlier selected row uses it. Names are compared like the API does
 * (trimmed, case-insensitive). A row left without a name is not checked here:
 * the server falls back to the machine's own name.
 */
export function rowsWithTakenName(rows: ImportRow[], existingNames: string[]): Map<string, 'exists' | 'twice'> {
  const key = (n: string) => n.trim().toLowerCase();
  const taken = new Set(existingNames.map(key));
  const picked = new Set<string>();
  const out = new Map<string, 'exists' | 'twice'>();
  for (const r of rows) {
    if (!r.selected || key(r.name) === '') continue;
    const k = key(r.name);
    if (taken.has(k)) out.set(r.external_id, 'exists');
    else if (picked.has(k)) out.set(r.external_id, 'twice');
    picked.add(k);
  }
  return out;
}

/**
 * The import request items. Name and address are only sent when the operator
 * changed them, so the server applies the candidate's own values otherwise.
 * Machines already imported under the target agent are never sent.
 */
export function importItems(rows: ImportRow[], candidates: DiscoveryCandidate[], agentId?: string): { external_id: string; name?: string; address?: string }[] {
  const byId = new Map(candidates.map((c) => [c.external_id, c]));
  const items: { external_id: string; name?: string; address?: string }[] = [];
  for (const r of rows) {
    const c = byId.get(r.external_id);
    if (!r.selected || !c || importedOn(c, agentId)) continue;
    const item: { external_id: string; name?: string; address?: string } = { external_id: r.external_id };
    const name = r.name.trim();
    const address = r.address.trim();
    if (name && name !== c.name) item.name = name;
    if (address && address !== (c.suggested_address ?? '')) item.address = address;
    items.push(item);
  }
  return items;
}

/** Sync interval choices for a source, in seconds (0 = manual only). */
export const SYNC_INTERVALS = [0, 900, 3600, 6 * 3600, 24 * 3600] as const;

// ---- Server addresses -------------------------------------------------------

/**
 * parseAddr splits a stored or typed address ("host", "host:port",
 * "[::1]:port") into host and port.
 */
export function parseAddr(addr: string): { host: string; port?: number } {
  const a = addr.trim();
  const m6 = a.match(/^\[(.+)\]:(\d+)$/);
  if (m6) return { host: m6[1], port: Number(m6[2]) };
  const i = a.lastIndexOf(':');
  if (i > 0 && /^\d+$/.test(a.slice(i + 1)) && !a.slice(0, i).includes(':')) {
    return { host: a.slice(0, i), port: Number(a.slice(i + 1)) };
  }
  return { host: a };
}

/**
 * Why the API would refuse an address, the same rule it applies: the port
 * belongs to the domain ('port'), and a URL with scheme, path or spaces is
 * not a host ('url'). null: fine (or empty).
 */
export function serverAddressProblem(addr: string): 'port' | 'url' | null {
  const a = addr.trim();
  if (a === '') return null;
  if (a.includes('://') || /[/?#\s]/.test(a)) return 'url';
  if (parseAddr(a).port !== undefined) return 'port';
  return null;
}

/**
 * cleanPastedAddress turns a pasted URL or host:port into the bare host the
 * server form wants, and keeps the port for the domain step:
 * "http://10.0.0.88:8080/app" → { host: "10.0.0.88", port: 8080 }. A scheme
 * without a port keeps its default port (http 80, https 443). Returns null
 * when the text is already a bare host or not an address at all.
 */
export function cleanPastedAddress(text: string): { host: string; port?: number } | null {
  const raw = text.trim();
  if (raw === '' || /\s/.test(raw) || serverAddressProblem(raw) === null) return null;
  const hasScheme = raw.includes('://');
  let u: URL;
  try { u = new URL(hasScheme ? raw : `http://${raw}`); } catch { return null; }
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (!host) return null;
  const scheme = hasScheme ? u.protocol.replace(':', '') : '';
  const port = u.port ? Number(u.port) : scheme === 'https' ? 443 : scheme === 'http' ? 80 : undefined;
  return { host, port };
}

/** Interface names of bridges and virtual links (docker0, incusbr0, virbr0, veth…, br-…). */
const BRIDGE_RE = /^(docker\d*|br-|virbr|incusbr|lxcbr|lxdbr|cni|flannel|cali|veth|podman|vnet|tap)/i;

export function isBridgeInterface(name?: string): boolean {
  return !!name && (BRIDGE_RE.test(name) || /br\d+$/.test(name));
}

/** isPrivateIPv4 tells whether an IPv4 address or CIDR lies in an RFC 1918 range. */
export function isPrivateIPv4(addr: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}(\/\d+)?$/.exec(addr.trim());
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/**
 * sortNetworks orders the networks an agent detected for the add-server
 * shortcuts: real interfaces first (private IPv4 LANs, then other IPv4 such
 * as VPN ranges, then IPv6), bridges and virtual links last; otherwise the
 * agent's order.
 */
export function sortNetworks(nets: DiscoveredNetwork[]): DiscoveredNetwork[] {
  const rank = (n: DiscoveredNetwork) =>
    (isBridgeInterface(n.interface) ? 3 : 0) + (n.network.includes(':') ? 2 : isPrivateIPv4(n.network) ? 0 : 1);
  return nets.map((n, i) => ({ n, i })).sort((a, b) => rank(a.n) - rank(b.n) || a.i - b.i).map((x) => x.n);
}

// A periodic run counts as overdue when it is this far behind its interval:
// one whole interval, but at least ten minutes, so a slow run or a short
// orchestrator restart does not raise a warning.
const OVERDUE_GRACE_MS = 10 * 60 * 1000;

/**
 * What is wrong with a discovery source: its last run failed, or its periodic
 * run has not happened although it is long due (the orchestrator is not
 * syncing). null when it is fine or only runs on demand.
 */
export function sourceProblem(
  src: { last_error?: string; last_run_at?: string; sync_interval: number; created_at: string },
  now = Date.now(),
): 'failed' | 'overdue' | null {
  if (src.last_error) return 'failed';
  if (src.sync_interval <= 0) return null;
  const last = Date.parse(src.last_run_at ?? src.created_at);
  const interval = src.sync_interval * 1000;
  return Number.isFinite(last) && now - last > interval + Math.max(interval, OVERDUE_GRACE_MS) ? 'overdue' : null;
}

/** Where a server came from, read from the note the import or suggestion wrote. */
export type ServerOrigin =
  | { kind: 'proxmox'; guest: 'vm' | 'container'; id: string; node: string }
  | { kind: 'nginx'; names: string };

// The note an nginx suggestion stores; the dashboard shows it translated.
const NGINX_NOTE = 'Discovered in nginx config; referenced by ';

/** nginxNote is the note stored for a server added from an nginx suggestion. */
export function nginxNote(names: string[]): string {
  return NGINX_NOTE + names.join(', ');
}

/**
 * serverOrigin recognises the notes NurProxy writes itself (Proxmox import:
 * "Proxmox VM 101 on pve1", nginx suggestion: see nginxNote) so they can be
 * shown in the UI language. Anything else is the operator's own note: null.
 */
export function serverOrigin(notes?: string): ServerOrigin | null {
  const n = notes?.trim() ?? '';
  const pve = /^Proxmox (VM|container) (\S+) on (\S+)$/.exec(n);
  if (pve) return { kind: 'proxmox', guest: pve[1] === 'VM' ? 'vm' : 'container', id: pve[2], node: pve[3] };
  if (n.startsWith(NGINX_NOTE) && n.length > NGINX_NOTE.length) return { kind: 'nginx', names: n.slice(NGINX_NOTE.length) };
  return null;
}

/** What the discovery source says about an imported server that the server row has to show. */
export interface DiscoveryNotice {
  /** The guest is not running although domains send traffic to it: its status as reported ("stopped", "paused"). */
  notRunning?: string;
  /** The address the source reports now, when the server's own is no longer one of the guest's. */
  newAddress?: string;
  /** When the source last saw the guest; undefined when it did not say. */
  seenAt?: string;
  /** That view is older than an hour or of unknown age, so its age is worth a visible word. */
  stale: boolean;
}

const STALE_VIEW_MS = 3600_000;
const IP_RE = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:.]*)$/i;

/**
 * Compares an imported server with what its source last saw. Reports a guest
 * that is not running only while the server is in use, and another address
 * only for a running guest whose server address is an IP the guest no longer
 * has (a host name may resolve to it, so it is left alone). A view without a
 * time (the last run failed, the result is an older one) counts as stale. null
 * when there is nothing to say.
 */
export function discoveryNotice(
  server: { address: string; discovery?: { status: string; addresses?: string[] | null; suggested_address?: string; seen_at?: string } },
  inUse: boolean,
  now = Date.now(),
): DiscoveryNotice | null {
  const view = server.discovery;
  if (!view) return null;
  const addresses = view.addresses ?? [];
  const host = parseAddr(server.address).host;
  const notRunning = inUse && view.status && view.status !== 'running' ? view.status : undefined;
  const moved = view.status === 'running' && addresses.length > 0 && IP_RE.test(host) && !addresses.includes(host);
  const newAddress = moved ? (view.suggested_address && addresses.includes(view.suggested_address) ? view.suggested_address : addresses[0]) : undefined;
  if (!notRunning && !newAddress) return null;
  const seen = view.seen_at ? Date.parse(view.seen_at) : NaN;
  return { notRunning, newAddress, seenAt: view.seen_at, stale: !Number.isFinite(seen) || now - seen > STALE_VIEW_MS };
}
