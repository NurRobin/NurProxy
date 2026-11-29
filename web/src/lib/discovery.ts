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

/**
 * sortNetworks orders the networks an agent detected for the add-server
 * shortcuts: real LAN/VPN interfaces first, bridges and virtual links last,
 * IPv4 before IPv6 within each group; otherwise the agent's order.
 */
export function sortNetworks(nets: DiscoveredNetwork[]): DiscoveredNetwork[] {
  const rank = (n: DiscoveredNetwork) => (isBridgeInterface(n.interface) ? 2 : 0) + (n.network.includes(':') ? 1 : 0);
  return nets.map((n, i) => ({ n, i })).sort((a, b) => rank(a.n) - rank(b.n) || a.i - b.i).map((x) => x.n);
}
