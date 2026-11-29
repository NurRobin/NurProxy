import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ArrowUp, Plus, X } from 'lucide-react';
import { api } from '../lib/api';
import type { Agent, Domain, DomainFailoverStatus, Server } from '../lib/types';
import { formatRelativeTime } from '../lib/utils';
import Button from './Button';
import Callout from './Callout';
import { Select } from './Field';
import { useToast, errMessage } from './toast-context';

interface ServerOption extends Server {
  agentName: string;
}

// The most backups a domain may have; mirrors failover.MaxBackups.
const MAX_BACKUPS = 3;

/**
 * Failover tab of the domain dialog (#74): shows which agents can serve the
 * domain and which one its DNS record points at, and edits the ordered list
 * of backup servers on other agents.
 */
export default function DomainFailoverPanel({ domain, servers, agents, onSaved, onDirtyChange }: {
  domain: Domain;
  servers: ServerOption[];
  agents: Agent[];
  onSaved: () => void;
  /** Reports unsaved backup edits, so the dialog can ask before closing. */
  onDirtyChange?: (dirty: boolean) => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const [status, setStatus] = useState<DomainFailoverStatus | null>(null);
  const [loadError, setLoadError] = useState('');
  const [backups, setBackups] = useState<string[]>(domain.backup_server_ids ?? []);
  const [adding, setAdding] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');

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
  }, [load]);

  const dirty = backups.join(',') !== (domain.backup_server_ids ?? []).join(',');
  useEffect(() => {
    onDirtyChange?.(dirty);
  }, [dirty, onDirtyChange]);
  // Leaving the tab unmounts the panel and drops its edits.
  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange]);

  if (domain.cert_only) {
    return <Callout tone="info">{t('failover.certOnly')}</Callout>;
  }

  const serverById = (id: string) => servers.find((s) => s.id === id);
  const primaryAgent = serverById(domain.server_id)?.agent_id;
  const usedAgents = new Set(backups.map((id) => serverById(id)?.agent_id));
  const servesZone = (agentId: string) => {
    const zones = agents.find((a) => a.id === agentId)?.zones;
    return !zones || zones.some((z) => z.id === domain.zone_id);
  };
  const choices = servers.filter((s) =>
    s.agent_id !== primaryAgent && !usedAgents.has(s.agent_id) && s.id !== domain.server_id);

  function move(i: number) {
    if (i === 0) return;
    const next = [...backups];
    [next[i - 1], next[i]] = [next[i], next[i - 1]];
    setBackups(next);
  }

  async function save() {
    setSaving(true);
    setSaveError('');
    try {
      setStatus(await api.setDomainBackups(domain.id, backups));
      toast.success(t('failover.saved'));
      onSaved();
    } catch (err) {
      setSaveError(errMessage(err, t('failover.saveFailed')));
    } finally {
      setSaving(false);
    }
  }

  const pendingAgent = status?.candidates.find((c) => c.server_id === status.pending_server_id)?.agent_name;

  return (
    <div className="space-y-5">
      <p className="max-w-prose text-sm text-fg-muted">{t('failover.intro')}</p>

      {loadError && <Callout tone="danger">{loadError}</Callout>}
      {status?.all_down && <Callout tone="danger">{t('failover.allDown')}</Callout>}
      {status?.settling && <Callout tone="info">{t('failover.settling')}</Callout>}
      {status && pendingAgent && status.pending_since && (
        <Callout tone="info">{t('failover.pending', { agent: pendingAgent, since: formatRelativeTime(status.pending_since) })}</Callout>
      )}

      {status && (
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
                  <p className="mt-0.5 break-words text-xs text-fg-muted">
                    <span className="break-all font-mono">{c.agent_fqdn}</span>
                    {c.server_name && <> · {t('failover.serverLabel', { name: c.server_name })}</>}
                  </p>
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

      <section>
        <h3 className="mb-2 text-sm font-medium text-fg">{t('failover.backups')}</h3>
        <div className="space-y-2">
          {backups.length === 0 && <p className="text-sm text-fg-muted">{t('failover.noBackups')}</p>}
          {backups.map((id, i) => {
            const srv = serverById(id);
            return (
              <div key={id} className="flex items-center gap-2 rounded-lg border border-border py-1 pl-3 pr-1 text-sm">
                <span className="w-5 flex-shrink-0 text-xs tabular-nums text-fg-muted">{i + 1}.</span>
                <span className="min-w-0 flex-1 truncate text-fg" title={srv ? `${srv.agentName} · ${srv.name} (${srv.address})` : id}>
                  {srv ? `${srv.agentName} · ${srv.name} (${srv.address})` : id}
                </span>
                <span className="flex flex-shrink-0">
                  <button type="button" onClick={() => move(i)} disabled={i === 0} aria-label={t('failover.moveUp')} title={t('failover.moveUp')}
                    className="flex h-8 w-8 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg disabled:cursor-not-allowed disabled:text-fg-faint disabled:opacity-40 disabled:hover:bg-transparent">
                    <ArrowUp className="h-4 w-4" />
                  </button>
                  <button type="button" onClick={() => setBackups(backups.filter((x) => x !== id))} aria-label={t('failover.remove')} title={t('failover.remove')}
                    className="flex h-8 w-8 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-danger-soft hover:text-danger-fg">
                    <X className="h-4 w-4" />
                  </button>
                </span>
              </div>
            );
          })}
          {backups.length < MAX_BACKUPS && choices.length > 0 && (
            <div className="flex items-center gap-2">
              <Select className="min-w-0 flex-1" value={adding} onChange={(e) => setAdding(e.target.value)} aria-label={t('failover.add')}>
                <option value="">{t('failover.selectServer')}</option>
                {choices.map((s) => (
                  <option key={s.id} value={s.id} disabled={!servesZone(s.agent_id)}>
                    {s.agentName} · {s.name} ({s.address}){servesZone(s.agent_id) ? '' : ` — ${t('failover.notInZone')}`}
                  </option>
                ))}
              </Select>
              <Button variant="secondary" className="shrink-0" disabled={!adding} onClick={() => { setBackups([...backups, adding]); setAdding(''); }}>
                <Plus className="h-4 w-4" aria-hidden="true" />
                {t('common.add')}
              </Button>
            </div>
          )}
        </div>
        <p className="mt-2 text-xs text-fg-muted">{t('failover.backupsHint')}</p>
      </section>

      {saveError && <Callout tone="danger">{saveError}</Callout>}
      <div className="flex flex-wrap items-center justify-end gap-3 border-t border-border pt-4">
        <span className="text-xs text-fg-muted" aria-live="polite">{dirty ? t('failover.unsaved') : t('failover.noChanges')}</span>
        <Button onClick={save} loading={saving} disabled={!dirty}>{t('failover.save')}</Button>
      </div>
    </div>
  );
}
