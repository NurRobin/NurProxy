import { useCallback, useContext, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { ExternalLink } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { cn } from '../lib/cn';
import {
  clientIPHeaderMissing, hasConnector, isTunnelEdge, tunnelStatusView, TUNNEL_HELP_PAGE,
  type AgentTunnel, type TunnelAccess, type TunnelRefusal, type TunnelTone, type TunnelWarning,
} from '../lib/tunnel';
import type { Agent } from '../lib/types';
import { usePolling } from '../lib/usePolling';
import { formatDateTime, formatRelativeTime } from '../lib/utils';
import Callout from './Callout';
import { Field, Select } from './Field';
import { HelpContext } from './help-context';

const DOT: Record<TunnelTone, string> = {
  ok: 'bg-success',
  warning: 'bg-warning',
  danger: 'bg-danger',
  neutral: 'bg-fg-faint',
};

/** A link to the Cloudflare Tunnel wiki page: in the help panel when there is one, otherwise the help page. */
export function TunnelHelpLink({ children, className }: { children: React.ReactNode; className?: string }) {
  const help = useContext(HelpContext);
  const cls = cn('font-semibold underline decoration-current/60 underline-offset-2 hover:decoration-2', className);
  return help
    ? <button type="button" onClick={() => help.openHelp(TUNNEL_HELP_PAGE)} className={cls}>{children}</button>
    : <Link to={`/help/${TUNNEL_HELP_PAGE}`} className={cls}>{children}</Link>;
}

/** Why a domain or an agent cannot go through a tunnel, with the next step. */
export function TunnelRefusalCallout({ refusal }: { refusal: TunnelRefusal }) {
  const { t } = useTranslation();
  const vars = { hostname: refusal.hostname ?? t('tunnel.refusal.thisDomain'), zone: refusal.zone ?? '—' };
  const key = refusal.code;
  return (
    <Callout tone="danger" title={t(`tunnel.refusal.${key}.title`, vars)}>
      <p>{key === 'other' ? refusal.message : t(`tunnel.refusal.${key}.body`, vars)}</p>
      {key !== 'other' && <p className="mt-1"><span className="font-semibold">{t('tunnel.nextStep')}</span> {t(`tunnel.refusal.${key}.next`, vars)}</p>}
      {refusal.more.length > 0 && (
        <p className="mt-1.5">{t('tunnel.refusal.more', { count: refusal.more.length, names: refusal.more.map((m) => m.hostname ?? m.code).join(', ') })}</p>
      )}
      <p className="mt-1.5 text-xs opacity-90">
        <TunnelHelpLink>{t('tunnel.guide')}</TunnelHelpLink>
        {key !== 'other' && refusal.message && <> · <span className="break-words">{refusal.message}</span></>}
      </p>
    </Callout>
  );
}

/** Hints that do not block: a subdomain more than one level deep needs an Advanced Certificate at Cloudflare. */
export function TunnelWarnings({ warnings }: { warnings: TunnelWarning[] }) {
  const { t } = useTranslation();
  if (warnings.length === 0) return null;
  return (
    <div className="space-y-2">
      {warnings.map((w) => (
        <Callout key={`${w.code}-${w.hostname}`} tone="warning" title={t(`tunnel.warning.${w.code}.title`, { hostname: w.hostname, defaultValue: w.code })}>
          <p>{t(`tunnel.warning.${w.code}.body`, { hostname: w.hostname, defaultValue: w.message })}</p>
          {w.link && (
            <p className="mt-1">
              <a href={w.link} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-semibold underline underline-offset-2">
                {t('tunnel.warning.learnMore')}<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </a>
            </p>
          )}
        </Callout>
      ))}
    </div>
  );
}

/** "cloudflared is missing on this agent", with how to install it. */
export function ConnectorMissingCallout({ agentName }: { agentName: string }) {
  const { t } = useTranslation();
  return (
    <Callout tone="warning" title={t('tunnel.connectorMissing.title')}>
      <p>{t('tunnel.connectorMissing.body', { agent: agentName })}</p>
      <p className="mt-1"><span className="font-semibold">{t('tunnel.nextStep')}</span> {t('tunnel.connectorMissing.next')}</p>
      <p className="mt-1.5"><TunnelHelpLink>{t('tunnel.connectorMissing.guide')}</TunnelHelpLink></p>
    </Callout>
  );
}

/** What changes when traffic runs through Cloudflare Tunnel. */
export function TunnelTrafficNote() {
  const { t } = useTranslation();
  return (
    <Callout tone="info" title={t('tunnel.trafficTitle')}>
      <p>{t('tunnel.trafficBody')}</p>
      <p className="mt-1">{t('tunnel.errorPageBody')}</p>
    </Callout>
  );
}

/**
 * The tunnel part of the agent's edit dialog: which access carries the
 * tunnel. An agent that already is a tunnel edge keeps its access; changing
 * it means leaving tunnel mode first, so that tunnel is deleted.
 */
export function TunnelModeFields({ agent, accessId, onAccessChange }: {
  agent: Agent;
  accessId: string;
  onAccessChange: (id: string) => void;
}) {
  const { t } = useTranslation();
  const [accesses, setAccesses] = useState<TunnelAccess[] | null>(null);
  const [failed, setFailed] = useState(false);
  const edge = isTunnelEdge(agent);

  useEffect(() => {
    let active = true;
    api.listTunnelAccesses()
      .then((list) => {
        if (!active) return;
        setAccesses(list);
        if (!accessId && list.length > 0 && !edge) onAccessChange(list[0].id);
      })
      .catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
    // Load once per dialog; picking the first access is only a default.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agent.id]);

  if (failed) return <Callout tone="danger">{t('tunnel.accessesFailed')}</Callout>;
  if (accesses === null) return <p className="text-sm text-fg-muted">{t('common.loading')}</p>;
  if (accesses.length === 0) {
    return (
      <Callout tone="warning" title={t('tunnel.noAccessTitle')}>
        <p>{t('tunnel.noAccessBody')}</p>
        <p className="mt-1"><Link to="/settings#tunnels" className="font-semibold underline underline-offset-2">{t('tunnel.noAccessLink')}</Link></p>
      </Callout>
    );
  }
  return (
    <div className="space-y-3">
      <Field label={t('tunnel.access')} htmlFor="edit-tunnel-access" hint={edge ? t('tunnel.accessFixed') : t('tunnel.accessHint')}>
        <Select id="edit-tunnel-access" value={accessId} onChange={(e) => onAccessChange(e.target.value)} disabled={edge}>
          {edge && !accessId && <option value="">{t('tunnel.state.unknown')}</option>}
          {accesses.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.type_name || a.type})</option>)}
        </Select>
      </Field>
      {!hasConnector(agent) && <ConnectorMissingCallout agentName={agent.name} />}
      {!edge && <TunnelTrafficNote />}
    </div>
  );
}

function Line({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap justify-between gap-x-4 gap-y-0.5">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 break-words text-right text-fg">{children}</dd>
    </div>
  );
}

/**
 * The tunnel of a tunnel edge in the agent's detail: access, state with the
 * connector's own report, what to do when the connector is missing, and what
 * running through the tunnel means for TLS and the error page.
 */
export function AgentTunnelPanel({ agent }: { agent: Agent }) {
  const { t } = useTranslation();
  const [tun, setTun] = useState<AgentTunnel | null>(null);
  const [missing, setMissing] = useState(false);
  const [failed, setFailed] = useState(false);

  // The agent the panel shows now. A request started for an earlier agent may
  // answer after the switch; its result is dropped instead of shown here.
  const current = useRef(agent.id);
  const load = useCallback(async () => {
    const id = agent.id;
    try {
      const next = await api.getAgentTunnel(id);
      if (current.current !== id) return;
      setTun(next);
      setMissing(false);
      setFailed(false);
    } catch (err) {
      if (current.current !== id) return;
      if (err instanceof ApiError && err.status === 404) setMissing(true);
      else setFailed(true);
    }
  }, [agent.id]);
  useEffect(() => {
    current.current = agent.id;
    setTun(null); setMissing(false); setFailed(false);
  }, [agent.id]);
  usePolling(load, 10000, { topics: ['agent'] });

  const view = tun ? tunnelStatusView(tun) : null;
  const rep = tun?.report;
  return (
    <section id="agent-tunnel" className="mt-6 border-t border-border pt-6">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <h3 className="text-base font-semibold text-fg">{t('tunnel.panelTitle')}</h3>
        {view && (
          <span className="inline-flex items-center gap-1.5 text-sm">
            <span className={cn('h-2 w-2 flex-shrink-0 rounded-full', DOT[view.tone], agent.status === 'offline' && 'opacity-50')} aria-hidden="true" />
            <span className={view.tone === 'danger' ? 'text-danger-fg' : view.tone === 'warning' ? 'text-warning-fg' : 'text-fg'}>
              {t(`tunnel.state.${view.key}`)}
            </span>
          </span>
        )}
      </div>
      {missing ? (
        <p className="mt-2 text-sm text-fg-muted">{t('tunnel.leaving')}</p>
      ) : failed && !tun ? (
        <p className="mt-2 text-sm text-fg-muted">{t('tunnel.loadFailed')}</p>
      ) : !tun ? (
        <p className="mt-2 text-sm text-fg-muted">{t('common.loading')}</p>
      ) : (
        <div className="mt-3 space-y-4">
          {tun.connector_missing && <ConnectorMissingCallout agentName={agent.name} />}
          {!tun.connector_missing && (view?.key === 'down' || view?.key === 'error' || view?.key === 'degraded') && (tun.status_detail || rep?.error) && (
            <Callout tone={view.key === 'degraded' ? 'warning' : 'danger'} title={t(`tunnel.problem.${view.key}`)}>
              <p className="break-words">{rep?.error || tun.status_detail}</p>
              <p className="mt-1"><span className="font-semibold">{t('tunnel.nextStep')}</span> {t(`tunnel.problemNext.${view.key}`)}</p>
            </Callout>
          )}
          <dl className="space-y-2 text-sm">
            <Line label={t('tunnel.access')}>{tun.access_name} <span className="text-fg-muted">({tun.type_name})</span></Line>
            <Line label={t('tunnel.connections')}>
              {tun.connections}
              {tun.status_at && <span className="text-fg-muted" title={formatDateTime(tun.status_at)}> · {formatRelativeTime(tun.status_at)}</span>}
            </Line>
            {rep?.version && <Line label={t('tunnel.version')}><span className="font-mono text-xs">{rep.version}</span></Line>}
            {tun.target && <Line label={t('tunnel.target')}><span className="font-mono text-xs">{tun.target}</span></Line>}
          </dl>
          {tun.terminates_tls && <TunnelTrafficNote />}
          {tun.client_ip_header && !clientIPHeaderMissing(agent) && (
            <p className="text-xs text-fg-muted">{t('tunnel.clientIPOk', { header: tun.client_ip_header })}</p>
          )}
        </div>
      )}
    </section>
  );
}

/**
 * The quiet hint that the agent's proxy keeps Cloudflare's address as the
 * client: IP lists, the rate limit and the backend see Cloudflare there.
 */
export function ClientIPNote({ agent, where }: { agent: Pick<Agent, 'name' | 'proxy_mode' | 'proxy_detection'>; where: 'agent' | 'domain' }) {
  const { t } = useTranslation();
  const kind = agent.proxy_mode === 'existing' ? agent.proxy_detection?.kind : 'caddy';
  const cause = kind === 'nginx' ? 'nginx' : kind === 'apache' ? 'apache' : 'caddy';
  return (
    <Callout tone="neutral" title={t('clientIP.title')}>
      <p>{t(where === 'agent' ? 'clientIP.bodyAgent' : 'clientIP.bodyDomain', { agent: agent.name })}</p>
      <p className="mt-1"><span className="font-semibold">{t('tunnel.nextStep')}</span> {t(`clientIP.next.${cause}`)}</p>
    </Callout>
  );
}
