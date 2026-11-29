import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ArrowUp, X } from 'lucide-react';
import { api } from '../lib/api';
import type { Agent, Domain, DomainFailoverStatus, Server } from '../lib/types';
import { formatRelativeTime } from '../lib/utils';
import Callout from './Callout';
import { Select } from './Field';
import { errMessage } from './toast-context';

interface ServerOption extends Server {
  agentName: string;
}

// The most backups a domain may have; mirrors failover.MaxBackups.
export const MAX_BACKUPS = 3;

/**
 * Failover tab of the domain dialog (#74). Shows which agents can serve the
 * domain and which one its DNS record points at, and edits the ordered list
 * of backup agents. The list is controlled: the dialog keeps the draft and
 * saves it with its own footer button.
 */
export default function DomainFailoverPanel({ domain, servers, agents, value, onChange, reloadKey }: {
  domain: Domain;
  servers: ServerOption[];
  agents: Agent[];
  /** Backup server ids, most preferred first. */
  value: string[];
  onChange: (serverIds: string[]) => void;
  /** Changing it reloads the live status, e.g. after the dialog saved. */
  reloadKey?: number;
}) {
  const { t } = useTranslation();
  const [status, setStatus] = useState<DomainFailoverStatus | null>(null);
  const [loadError, setLoadError] = useState('');

  const load = useCallback(async () => {
    try {
      setStatus(await api.getDomainFailover(domain.id));
      setLoadError('');
    } catch (err) {
      setLoadError(errMessage(err, t('failover.loadFailed')));
    }
  }, [domain.id, t]);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 10000);
    return () => window.clearInterval(timer);
  }, [load, reloadKey]);

  const serverById = (id: string) => servers.find((s) => s.id === id);
  const primary = serverById(domain.server_id);
  const usedAgents = new Set(value.map((id) => serverById(id)?.agent_id));
  const servesZone = (agentId: string) => {
    const zones = agents.find((a) => a.id === agentId)?.zones;
    return !zones || zones.some((z) => z.id === domain.zone_id);
  };
  // The select only offers what the API would accept: another agent than the
  // primary's, one server per agent, and an agent that serves the zone.
  const choices = servers.filter((s) =>
    s.agent_id !== primary?.agent_id && !usedAgents.has(s.agent_id) && s.id !== domain.server_id && servesZone(s.agent_id));
  const full = value.length >= MAX_BACKUPS;

  function move(i: number) {
    if (i === 0) return;
    const next = [...value];
    [next[i - 1], next[i]] = [next[i], next[i - 1]];
    onChange(next);
  }

  const pendingAgent = status?.candidates.find((c) => c.server_id === status.pending_server_id)?.agent_name;
  const label = (s: ServerOption) => `${s.agentName} · ${s.name} (${s.address})`;

  return (
    <div className="space-y-5">
      <p className="max-w-prose text-sm text-fg-muted">{t('failover.introShort', { agent: primary?.agentName ?? t('failover.primaryAgent') })}</p>

      {loadError && <Callout tone="danger">{loadError}</Callout>}
      {status?.all_down && <Callout tone="danger">{t('failover.allDown')}</Callout>}
      {status?.settling && <Callout tone="info">{t('failover.settling')}</Callout>}
      {status && pendingAgent && status.pending_since && (
        <Callout tone="info">{t('failover.pending', { agent: pendingAgent, since: formatRelativeTime(status.pending_since) })}</Callout>
      )}

      <section>
        <h3 className="mb-2 text-sm font-medium text-fg">{t('failover.backups')}</h3>
        <div className="space-y-2">
          {value.map((id, i) => {
            const srv = serverById(id);
            return (
              <div key={id} className="flex items-center gap-2 rounded-lg border border-border py-1 pl-3 pr-1 text-sm">
                <span className="w-5 flex-shrink-0 text-xs tabular-nums text-fg-muted">{i + 1}.</span>
                <span className="min-w-0 flex-1 truncate text-fg" title={srv ? label(srv) : id}>{srv ? label(srv) : id}</span>
                <span className="flex flex-shrink-0">
                  <button type="button" onClick={() => move(i)} disabled={i === 0} aria-label={t('failover.moveUp')} title={t('failover.moveUp')}
                    className="flex h-8 w-8 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg disabled:cursor-not-allowed disabled:text-fg-faint disabled:opacity-40 disabled:hover:bg-transparent">
                    <ArrowUp className="h-4 w-4" />
                  </button>
                  <button type="button" onClick={() => onChange(value.filter((x) => x !== id))} aria-label={t('failover.remove')} title={t('failover.remove')}
                    className="flex h-8 w-8 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-danger-soft hover:text-danger-fg">
                    <X className="h-4 w-4" />
                  </button>
                </span>
              </div>
            );
          })}
          {(choices.length > 0 || full) && (
            // Picking an agent adds it at once; at the limit the select stays
            // visible but disabled, and its tooltip says why.
            <span className="block" title={full ? t('failover.maxReached', { count: MAX_BACKUPS }) : undefined}>
              <Select id="failover-add" value="" disabled={full} aria-label={t('failover.add')}
                onChange={(e) => { if (e.target.value) onChange([...value, e.target.value]); }}>
                <option value="">{full ? t('failover.maxReached', { count: MAX_BACKUPS }) : t('failover.add')}</option>
                {!full && choices.map((s) => <option key={s.id} value={s.id}>{label(s)}</option>)}
              </Select>
            </span>
          )}
          {value.length === 0 && choices.length === 0 && (
            <p className="text-sm text-fg-muted">{t('failover.noChoices')}</p>
          )}
        </div>
      </section>

      {status && status.candidates.length > 1 && (
        <section>
          <h3 className="mb-2 text-sm font-medium text-fg">{t('failover.candidates')}</h3>
          <ul className="divide-y divide-border rounded-lg border border-border">
            {status.candidates.map((c) => (
              <li key={c.server_id} className="flex items-start justify-between gap-3 px-3 py-2.5">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium text-fg">{c.agent_name}</span>
                    <span className="rounded-md border border-border px-1.5 text-xs text-fg-muted">
                      {c.primary ? t('failover.primary') : t('failover.backup', { n: c.priority })}
                    </span>
                  </div>
                  {c.server_name && <p className="mt-0.5 break-words text-xs text-fg-muted">{t('failover.serverLabel', { name: c.server_name })}</p>}
                  {!c.eligible && c.reason && <p className="mt-0.5 text-xs text-warning-fg">{c.reason}</p>}
                </div>
                <div className="flex flex-shrink-0 flex-wrap items-center justify-end gap-1.5">
                  {c.active && (
                    <span className="rounded-full bg-info-soft px-2 py-0.5 text-xs font-medium text-info-fg" title={t('failover.activeTitle')}>
                      {t('failover.active')}
                    </span>
                  )}
                  <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${c.healthy ? 'bg-success-soft text-success-fg' : 'bg-danger-soft text-danger-fg'}`}
                    title={c.reason}>
                    {c.healthy ? t('failover.healthy') : t('failover.down')}
                  </span>
                </div>
              </li>
            ))}
          </ul>
          {status.switches > 0 && status.switched_at && (
            <p className="mt-2 text-xs text-fg-muted">{t('failover.switches', { count: status.switches, time: formatRelativeTime(status.switched_at) })}</p>
          )}
        </section>
      )}
    </div>
  );
}
