// Tunnel edges (REQ-766): an agent without open ports gets a tunnel at a
// provider (Cloudflare Tunnel first) instead of a public anchor. This file
// holds what the dashboard decides about tunnels; the components only show it.
import type { ProviderConfigField, ProviderType } from './provider-form';

/** A tunnel type as GET /tunnel-providers/types describes it. */
export interface TunnelType {
  id: string;
  name: string;
  description?: string;
  website?: string;
  /** How a hostname reaches the tunnel: a proxied CNAME in the same account, or any CNAME. */
  dns: 'cname_proxied_same_account' | 'cname' | string;
  /** DNS provider types whose zones can carry a hostname; empty means any. */
  zone_providers: string[];
  terminates_tls: boolean;
  client_ip_header?: string;
  /** The agent feature that runs this type's connector (tunnel_cloudflared). */
  connector: string;
  config_fields: ProviderConfigField[];
  permissions: string[];
  setup_url?: string;
  help_page?: string;
}

/** A stored tunnel access, never with its config. */
export interface TunnelAccess {
  id: string;
  type: string;
  type_name: string;
  name: string;
  created_at: string;
  /** Agent tunnels this access carries; while not zero it cannot be deleted. */
  tunnels: number;
}

export type AgentTunnelStatus = 'pending' | 'active' | 'degraded' | 'down' | 'error';

/** What the agent's connector last said (heartbeat field "tunnel"). */
export interface TunnelReport {
  type: string;
  tunnel_id?: string;
  state: 'starting' | 'connected' | 'degraded' | 'down' | 'stopped' | string;
  connections: number;
  version?: string;
  error?: string;
}

/** GET /agents/{id}/tunnel. */
export interface AgentTunnel {
  agent_id: string;
  tunnel_provider_id: string;
  external_id: string;
  target: string;
  status: AgentTunnelStatus | string;
  status_detail: string;
  connections: number;
  status_at: string;
  created_at: string;
  tunnel_type: string;
  type_name: string;
  access_name: string;
  connector: string;
  connector_missing: boolean;
  terminates_tls: boolean;
  client_ip_header?: string;
  report?: TunnelReport;
}

/** A hint that does not block, e.g. a subdomain more than one level deep. */
export interface TunnelWarning {
  code: string;
  message: string;
  hostname: string;
  link?: string;
}

/** PUT /agents/{id}/tunnel. */
export interface TunnelAssignResult {
  tunnel: AgentTunnel;
  connector_missing: boolean;
  warnings: TunnelWarning[];
}

/** The agent feature of the Cloudflare connector. */
export const CLOUDFLARED_FEATURE = 'tunnel_cloudflared';

/** Help page of Cloudflare Tunnel. */
export const TUNNEL_HELP_PAGE = 'cloudflare-tunnel';

export function isTunnelEdge(agent: { dns_mode?: string } | null | undefined): boolean {
  return agent?.dns_mode === 'tunnel';
}

/** Locale key of an agent's anchor mode. */
export function dnsModeKey(mode: string | undefined): string {
  if (mode === 'tunnel') return 'tunnel.mode';
  return mode === 'ddns' ? 'setup.ddns' : 'setup.static';
}

/**
 * Whether the agent can run a connector of the given feature. Agents that
 * report no features at all (older ones) cannot: the feature is announced only
 * when the connector binary is there.
 */
export function hasConnector(agent: { features?: string[] }, feature = CLOUDFLARED_FEATURE): boolean {
  return (agent.features ?? []).includes(feature);
}

/**
 * Codes the API answers when a domain or an assignment cannot go through a
 * tunnel. Each has a title, an explanation and a next step under
 * tunnel.refusal.<code>.
 */
export const TUNNEL_REFUSAL_CODES = [
  'tunnel_zone_not_in_account',
  'tunnel_zone_provider_unsupported',
  'tunnel_proxied_required',
  'tunnel_force_https_without_tls',
  'tunnel_wildcard_unsupported',
  'tunnel_failover_unsupported',
  'tunnel_permission',
  'tunnel_check_failed',
  'tunnel_assigned_elsewhere',
  'tunnel_agent_not_adopted',
  'tunnel_mode_endpoint',
  'tunnel_delete_failed',
  'tunnel_provider_in_use',
  'tunnel_provider_account_in_use',
] as const;

export type TunnelRefusalCode = typeof TUNNEL_REFUSAL_CODES[number];

/** A refused tunnel domain or assignment, read from the API's error body. */
export interface TunnelRefusal {
  /** One of TUNNEL_REFUSAL_CODES, or 'other' for a code this dashboard does not know. */
  code: TunnelRefusalCode | 'other';
  /** The code as the server sent it. */
  rawCode: string;
  /** The server's English text, for the curious. */
  message: string;
  hostname?: string;
  zone?: string;
  /** More refused domains when an assignment checked several (the first is the one above). */
  more: { hostname?: string; code: string }[];
}

/**
 * The refusal in an API error, or null when the error is not about a tunnel.
 * It takes the parsed body (ApiError.data) so it stays free of the API client.
 */
export function tunnelRefusal(data: unknown): TunnelRefusal | null {
  if (!data || typeof data !== 'object') return null;
  const body = data as Record<string, unknown>;
  const raw = typeof body.code === 'string' ? body.code : '';
  if (!raw.startsWith('tunnel_')) return null;
  const known = (TUNNEL_REFUSAL_CODES as readonly string[]).includes(raw);
  const more: TunnelRefusal['more'] = [];
  if (Array.isArray(body.domains)) {
    for (const d of body.domains.slice(1)) {
      if (d && typeof d === 'object') {
        const r = d as Record<string, unknown>;
        more.push({ hostname: typeof r.hostname === 'string' ? r.hostname : undefined, code: typeof r.code === 'string' ? r.code : '' });
      }
    }
  }
  return {
    code: known ? raw as TunnelRefusalCode : 'other',
    rawCode: raw,
    message: typeof body.error === 'string' ? body.error : '',
    hostname: typeof body.hostname === 'string' && body.hostname ? body.hostname : undefined,
    zone: typeof body.zone === 'string' && body.zone ? body.zone : undefined,
    more,
  };
}

/** Why saving a tunnel access failed, as far as the form can show it. */
export interface TunnelAccessSaveError {
  /** The config field to mark, and why: missing, or an account that cannot change. */
  field?: { key: string; reason: 'required' | 'accountInUse' };
  /** The access carries agent tunnels and its account would change: name those agents. */
  accountInUse: boolean;
  /** A permission the token lacks. */
  permission?: string;
}

/**
 * Reads the error body of a create or update of a tunnel access. An account
 * change of an access in use (409, code tunnel_provider_account_in_use) marks
 * the server's field with that reason rather than as missing; without a field
 * it marks account_id, the account field of every tunnel type so far.
 */
export function tunnelAccessSaveError(data: unknown): TunnelAccessSaveError {
  if (!data || typeof data !== 'object') return { accountInUse: false };
  const body = data as Record<string, unknown>;
  const permission = typeof body.permission === 'string' && body.permission ? body.permission : undefined;
  if (body.code === 'tunnel_provider_account_in_use') {
    const key = typeof body.field === 'string' && body.field ? body.field : 'account_id';
    return { field: { key, reason: 'accountInUse' }, accountInUse: true, permission };
  }
  const key = typeof body.config_field === 'string' && body.config_field ? body.config_field : '';
  return { field: key ? { key, reason: 'required' } : undefined, accountInUse: false, permission };
}

/** The warnings in a create/update/assign answer; [] when there are none. */
export function tunnelWarnings(resp: unknown): TunnelWarning[] {
  if (!resp || typeof resp !== 'object') return [];
  const list = (resp as { warnings?: unknown }).warnings;
  if (!Array.isArray(list)) return [];
  return list.filter((w): w is TunnelWarning =>
    !!w && typeof w === 'object' && typeof (w as TunnelWarning).code === 'string' && typeof (w as TunnelWarning).hostname === 'string');
}

export type TunnelTone = 'ok' | 'warning' | 'danger' | 'neutral';

/** How the tunnel's state is shown: key under tunnel.state, tone, and whether it needs attention. */
export interface TunnelStatusView {
  key: 'connected' | 'degraded' | 'down' | 'starting' | 'pending' | 'error' | 'connectorMissing' | 'unknown';
  tone: TunnelTone;
}

/**
 * The state to show. A missing connector beats everything else: the tunnel
 * exists, but nothing on the agent will ever connect it. "down" with a
 * connector that is still starting reads as starting.
 */
export function tunnelStatusView(tun: Pick<AgentTunnel, 'status' | 'connector_missing' | 'report' | 'external_id'>): TunnelStatusView {
  if (tun.connector_missing) return { key: 'connectorMissing', tone: 'warning' };
  switch (tun.status) {
    case 'active': return { key: 'connected', tone: 'ok' };
    case 'degraded': return { key: 'degraded', tone: 'warning' };
    case 'error': return { key: 'error', tone: 'danger' };
    case 'pending': return { key: 'pending', tone: 'neutral' };
    case 'down':
      // Before the tunnel exists at the provider, or before the first report,
      // "down" only means "not connected yet".
      if (!tun.external_id) return { key: 'pending', tone: 'neutral' };
      if (tun.report?.state === 'starting') return { key: 'starting', tone: 'neutral' };
      return { key: 'down', tone: 'danger' };
    default: return { key: 'unknown', tone: 'neutral' };
  }
}

interface ClientIPAgent {
  status?: string;
  dns_mode?: string;
  proxy_capabilities?: { client_ip_header?: boolean } | null;
}

/**
 * Whether the agent cannot take the visitor's address from CF-Connecting-IP
 * (agent too old, Caddy before 2.7, nginx without the realip module). Unknown
 * (no capabilities reported yet, or a pending agent) counts as able, so the
 * hint never shows on a guess.
 */
export function clientIPHeaderMissing(agent: ClientIPAgent | null | undefined): boolean {
  if (!agent || agent.status === 'pending' || !agent.proxy_capabilities) return false;
  return agent.proxy_capabilities.client_ip_header !== true;
}

interface ClientIPDomain {
  proxied?: boolean | null;
  cert_only?: boolean;
  /** Hand-written proxy config: the generated client-IP handling does not apply. */
  manual_config?: boolean;
}

/**
 * Whether the domain's traffic comes in through Cloudflare (proxied record or
 * a tunnel edge) on an agent that keeps the Cloudflare address as the client:
 * IP lists, the rate limit and the backend then see Cloudflare, not the
 * visitor. A domain with hand-written config is left to its author.
 */
export function domainClientIPMissing(domain: ClientIPDomain, agent: ClientIPAgent | null | undefined): boolean {
  if (domain.cert_only || domain.manual_config) return false;
  if (!clientIPHeaderMissing(agent)) return false;
  return isTunnelEdge(agent) || domain.proxied === true;
}

/** Subdomain levels below the zone ("a.b" is two). The apex is zero. */
export function subdomainLevels(subdomain: string): number {
  const s = subdomain.trim().replace(/\.$/, '');
  if (!s || s === '@') return 0;
  return s.split('.').length;
}

/**
 * The tunnel type in the shape of a DNS provider type, so the provider form
 * components (fields, secrets, permissions) build its form unchanged. Zone
 * notes do not apply to a tunnel access, so they are switched off.
 */
export function tunnelFormType(type: TunnelType): ProviderType {
  return {
    id: type.id, name: type.name, description: type.description,
    supports_proxied: false, lists_zones: true, apex_cname: true,
    config_fields: type.config_fields, permissions: type.permissions,
    setup_url: type.setup_url, help_page: type.help_page,
  };
}
