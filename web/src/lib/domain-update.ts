import { accessPasswordFrom, accessPatch, type AccessDraft } from './access.ts';
import { proxyConfigChanges, switchChanges, type DomainSwitches, type PathRouteEdit, type ProxyConfigUpdate } from './proxy-config.ts';
import type { Domain } from './types';

export type ProxiedChoice = 'keep' | 'on' | 'off';

export function proxiedChoice(p: boolean | null | undefined): ProxiedChoice {
  if (p === true) return 'on';
  if (p === false) return 'off';
  return 'keep';
}

export function proxiedValue(c: ProxiedChoice): boolean | null {
  if (c === 'on') return true;
  if (c === 'off') return false;
  return null;
}

/** The form tabs of the domain dialog as edited. */
export interface DomainFormEdits extends DomainSwitches {
  server_id: string;
  port: string;
  upstream_scheme: string;
  proxied: ProxiedChoice;
  max_body_size: string;
  access_log: string;
  error_log_level: string;
  tls_wildcard: boolean;
  custom_request_headers: { key: string; value: string }[];
  routes: PathRouteEdit[];
}

/** What the form was opened with, next to the domain itself. */
export interface DomainFormContext {
  /** The switches as the form was filled. */
  filledSwitches: DomainSwitches;
  /** The zone's provider can proxy records (Cloudflare). */
  proxySupported: boolean;
  access: { draft: AccessDraft; baseline: AccessDraft } | null;
}

export type DomainUpdate = Partial<Omit<Domain, 'proxy_config'>> & {
  proxy_config?: ProxyConfigUpdate;
  /** Another domain whose password the server copies: the browser never sees the hash. */
  basic_auth_from?: number;
};

/**
 * Body for PUT /domains/{id} from the domain dialog: only what the user
 * changed, so a change made elsewhere since the dialog opened is kept.
 */
export function domainUpdate(stored: Domain, edits: DomainFormEdits, { filledSwitches, proxySupported, access }: DomainFormContext): DomainUpdate {
  const certOnly = !!stored.cert_only;
  const port = Number(edits.port);
  const storedScheme = stored.proxy_config?.upstream_scheme === 'https' ? 'https' : '';
  const switches = switchChanges(filledSwitches, edits);
  const accessChanges = access ? accessPatch(access.draft, access.baseline) as ProxyConfigUpdate : {};
  const passwordFrom = access && Object.keys(accessChanges).length > 0 ? accessPasswordFrom(access.draft) : undefined;
  const proxyConfig: ProxyConfigUpdate = {
    ...proxyConfigChanges(stored.proxy_config, {
      ...switches,
      max_body_size: edits.max_body_size, custom_request_headers: edits.custom_request_headers,
      access_log: edits.access_log, error_log_level: edits.error_log_level,
      routes: certOnly ? undefined : edits.routes,
      tls_wildcard: edits.tls_wildcard,
    }),
    ...(!certOnly && edits.upstream_scheme !== storedScheme ? { upstream_scheme: edits.upstream_scheme || null } : {}),
    ...accessChanges,
  };
  return {
    ...(edits.server_id && edits.server_id !== stored.server_id ? { server_id: edits.server_id } : {}),
    ...(!certOnly && port !== stored.port ? { port } : {}),
    ...(!certOnly && proxySupported && edits.proxied !== proxiedChoice(stored.proxied) ? { proxied: proxiedValue(edits.proxied) } : {}),
    ...switches,
    ...(Object.keys(proxyConfig).length > 0 ? { proxy_config: proxyConfig } : {}),
    ...(passwordFrom !== undefined ? { basic_auth_from: passwordFrom } : {}),
  };
}
