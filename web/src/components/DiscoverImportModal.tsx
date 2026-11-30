import { useState, useEffect, useCallback, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { api, ApiError } from '../lib/api';
import { refreshAttention } from '../lib/attention';
import { cn } from '../lib/cn';
import { formatDateTime } from '../lib/utils';
import type { Agent, DiscoverySource, DiscoveryView } from '../lib/types';
import {
  candidateImports, cleanPastedAddress, importedOn, importItems, initialRows, isUsableAddress,
  rowsMissingAddress, rowsWithBadAddress, rowsWithTakenName, serverAddressProblem, type ImportRow,
} from '../lib/discovery';
import Modal from './Modal';
import Button from './Button';
import Callout from './Callout';
import { Field, Input, Select } from './Field';
import { useToast, errMessage } from './toast-context';

interface Props {
  open: boolean;
  onClose: () => void;
  /** The agent preselected as import target; the operator can pick another. */
  agent: Agent | null;
  agents: Agent[];
  sources: DiscoverySource[];
  /** The source to show first; defaults to the first one. */
  sourceId?: string;
  onImported: () => void;
}

/**
 * Lists the machines a discovery source reported and imports the selected ones
 * as servers under one agent (#25), chosen in the dialog. A machine already
 * imported under that agent is shown but cannot be selected; one imported
 * under another agent can be imported again (a failover agent gets its own
 * server). Each address is checked like in the add form before the import.
 */
export default function DiscoverImportModal({ open, onClose, agent, agents, sources, sourceId: initialSource, onImported }: Props) {
  const { t } = useTranslation();
  const toast = useToast();
  const navigate = useNavigate();
  // The parent mounts the modal only while it is open, so state starts fresh.
  const [sourceId, setSourceId] = useState(() => initialSource ?? sources[0]?.id ?? '');
  const targets = agents.filter((a) => a.status === 'adopted' || a.status === 'offline');
  const [agentId, setAgentId] = useState(() => agent?.id ?? targets[0]?.id ?? '');
  const target = agents.find((a) => a.id === agentId) ?? null;
  const [view, setView] = useState<DiscoveryView | null>(null);
  const [rows, setRows] = useState<ImportRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [running, setRunning] = useState(false);
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState('');
  // Names of the servers the target agent already has: an import must not
  // add a second server with one of them.
  const [existingNames, setExistingNames] = useState<string[]>([]);
  useEffect(() => {
    if (!open || !agentId) return;
    let cancelled = false;
    setExistingNames([]);
    // Without the list the API still refuses a taken name (409), row by row.
    api.listServers(agentId).then((list) => { if (!cancelled) setExistingNames(list.map((sv) => sv.name)); }).catch(() => {});
    return () => { cancelled = true; };
  }, [open, agentId]);

  const show = useCallback((v: DiscoveryView) => { setView(v); setRows(initialRows(v.candidates)); }, []);

  useEffect(() => {
    if (!open || !sourceId) return;
    let cancelled = false;
    // The other source's candidates must not stay selectable under this one.
    setView(null); setRows([]);
    setLoading(true); setError('');
    api.getDiscoveryCandidates(sourceId)
      .then((v) => { if (!cancelled) show(v); })
      .catch((err) => { if (!cancelled) setError(errMessage(err, t('discovery.loadFailed'))); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [open, sourceId, show, t]);

  // The source the dialog shows now; a run answers for the source it was started on.
  const shownSource = useRef(sourceId);
  useEffect(() => { shownSource.current = sourceId; }, [sourceId]);
  async function handleRun() {
    const asked = sourceId;
    setRunning(true); setError('');
    try {
      const v = await api.runDiscovery(asked);
      if (shownSource.current === asked) show(v);
    } catch (err) {
      if (shownSource.current === asked) setError(errMessage(err, t('discovery.runFailed')));
    } finally { setRunning(false); }
  }

  async function handleImport() {
    if (!target || !view) return;
    setImporting(true); setError('');
    try {
      const res = await api.importServers(target.id, { source_id: sourceId, items: importItems(rows, view.candidates, target.id) });
      const created = res.created;
      // Same next step as after adding one server by hand: a domain for it.
      // With several, the domain form opens without a preselected server.
      const next = created.length === 1
        ? `/domains?new=1&server=${encodeURIComponent(created[0].id)}`
        : '/domains?new=1';
      toast.push(
        created.length === 1 ? t('discovery.importedOne', { name: created[0].name }) : t('discovery.imported', { count: created.length }),
        'success',
        created.length > 0 ? { action: { label: t('servers.createDomain'), onClick: () => navigate(next) }, duration: 10000 } : undefined,
      );
      if (res.skipped.length > 0) toast.push(t('discovery.skipped', { count: res.skipped.length }), 'info');
      onImported();
      void refreshAttention();
      onClose();
    } catch (err) {
      // The API names every row whose name is taken; mark those rows.
      const data = err instanceof ApiError && err.status === 409 ? (err.data as { reason?: string; conflicts?: { name: string; in_selection?: boolean }[] } | undefined) : undefined;
      if (data?.reason === 'name_taken') setExistingNames((names) => [...names, ...(data.conflicts ?? []).filter((c) => !c.in_selection).map((c) => c.name)]);
      else setError(errMessage(err, t('discovery.importFailed')));
    } finally { setImporting(false); }
  }

  const update = (id: string, patch: Partial<ImportRow>) =>
    setRows((rs) => rs.map((r) => (r.external_id === id ? { ...r, ...patch } : r)));
  const agentName = (id?: string) => agents.find((a) => a.id === id)?.name ?? id ?? '';
  const selectable = view?.candidates.filter((c) => !importedOn(c, agentId)) ?? [];
  const selected = rows.filter((r) => r.selected && selectable.some((c) => c.external_id === r.external_id));
  const missingAddr = rowsMissingAddress(selected);
  const badAddr = rowsWithBadAddress(selected);
  const takenNames = rowsWithTakenName(selected, existingNames);
  const allSelected = selectable.length > 0 && selected.length === selectable.length;
  const canImport = !!target && !!view?.has_result && selected.length > 0 && missingAddr.length === 0 && badAddr.length === 0 && takenNames.size === 0;
  // Shown next to a disabled Import button so the reason is visible, not only implied.
  const blockedReason = !view?.has_result || canImport ? ''
    : selected.length === 0 ? t('discovery.selectSome')
      : badAddr.length > 0 ? t('discovery.fixAddresses', { count: badAddr.length })
        : takenNames.size > 0 ? t('discovery.fixNames', { count: takenNames.size })
        : t('discovery.needAddress', { count: missingAddr.length });

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('discovery.importTitle', { agent: target?.name ?? '' })}
      wide
      footer={
        <>
          {blockedReason && <span className={cn('mr-auto text-xs', badAddr.length > 0 || takenNames.size > 0 ? 'text-danger-fg' : 'text-fg-muted')}>{blockedReason}</span>}
          <Button variant="secondary" onClick={onClose}>{t('common.cancel')}</Button>
          <Button onClick={handleImport} loading={importing} disabled={!canImport}>
            {t('discovery.importButton', { count: selected.length })}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {error && <Callout tone="danger">{error}</Callout>}
        {targets.length > 1 && (
          <Field label={t('servers.agent')} htmlFor="discover-agent" hint={t('discovery.agentHint')}>
            <Select id="discover-agent" value={agentId} onChange={(e) => setAgentId(e.target.value)}>
              {targets.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </Select>
          </Field>
        )}
        <div className="flex flex-wrap items-end justify-between gap-3">
          {sources.length > 1 ? (
            <Field label={t('discovery.source')} htmlFor="discover-source" className="min-w-48">
              <Select id="discover-source" value={sourceId} onChange={(e) => setSourceId(e.target.value)}>
                {sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </Select>
            </Field>
          ) : (
            <p className="min-w-0 text-sm text-fg">{sources[0]?.name} <span className="font-mono text-xs text-fg-muted [overflow-wrap:anywhere]">{sources[0]?.summary}</span></p>
          )}
          <div className="flex flex-wrap items-center gap-3">
            {view?.last_run_at && <span className="text-xs text-fg-muted">{t('discovery.lastRunShort', { when: formatDateTime(view.last_run_at) })}</span>}
            <Button size="sm" variant="secondary" onClick={handleRun} loading={running} disabled={!sourceId}>{t('discovery.runNow')}</Button>
          </div>
        </div>

        {view?.last_error && <Callout tone="danger">{t('discovery.lastError', { error: view.last_error })}</Callout>}
        {(view?.warnings ?? []).map((w) => <Callout key={w} tone="warning">{w}</Callout>)}
        {(view?.missing.length ?? 0) > 0 && (
          <Callout tone="warning">{t('discovery.missingList', { names: view!.missing.map((s) => s.name).join(', ') })}</Callout>
        )}

        {loading ? (
          <p className="py-6 text-center text-sm text-fg-muted">{t('common.loading')}</p>
        ) : !view?.has_result ? (
          <p className="py-6 text-center text-sm text-fg-muted">{t('discovery.noResult')}</p>
        ) : view.candidates.length === 0 ? (
          <p className="py-6 text-center text-sm text-fg-muted">{t('discovery.noMachines')}</p>
        ) : (
          <div className="overflow-hidden rounded-lg border border-border">
            <label className="flex min-h-10 cursor-pointer items-center gap-3 border-b border-border bg-surface-2 px-3 py-2 text-xs text-fg-muted">
              <input
                type="checkbox"
                className="h-4 w-4"
                aria-label={t('discovery.selectAll')}
                checked={allSelected}
                disabled={selectable.length === 0}
                onChange={(e) => setRows((rs) => rs.map((r) => (selectable.some((c) => c.external_id === r.external_id) ? { ...r, selected: e.target.checked } : r)))}
              />
              <span>{t('discovery.selectedCount', { count: selected.length, total: selectable.length })}</span>
            </label>
            <ul className="max-h-[50vh] divide-y divide-border overflow-y-auto">
              {view.candidates.map((c) => {
                const row = rows.find((r) => r.external_id === c.external_id);
                if (!row) return null;
                const here = importedOn(c, agentId);
                const imported = !!here;
                const elsewhere = candidateImports(c).filter((i) => i.agent_id !== agentId);
                const listId = `addrs-${c.external_id.replace(/[^a-zA-Z0-9]/g, '-')}`;
                const problem = row.selected && !imported ? serverAddressProblem(row.address) : null;
                const errId = `addr-err-${c.external_id.replace(/[^a-zA-Z0-9]/g, '-')}`;
                const nameProblem = imported ? undefined : takenNames.get(c.external_id);
                const nameErrId = `name-err-${c.external_id.replace(/[^a-zA-Z0-9]/g, '-')}`;
                return (
                  <li
                    key={c.external_id}
                    className={cn('flex gap-3 px-3 py-2.5', imported && 'opacity-60', (problem || nameProblem) && 'bg-danger-soft/40 shadow-[inset_3px_0_0_var(--danger)]')}
                  >
                    <input
                      type="checkbox"
                      className="mt-0.5 h-4 w-4 flex-shrink-0"
                      aria-label={c.name}
                      checked={row.selected && !imported}
                      disabled={imported}
                      onChange={(e) => update(c.external_id, { selected: e.target.checked })}
                    />
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-fg-muted">
                        <span className="text-sm font-medium text-fg">{c.name}</span>
                        <span className="rounded bg-surface-3 px-1.5 py-0.5 font-medium uppercase">{c.kind}</span>
                        <span className="break-all font-mono">{c.external_id}</span>
                        {c.status && <span>{c.status}</span>}
                        {c.address_source && <span>· {t(`discovery.addrSource.${c.address_source}`, { defaultValue: c.address_source })}</span>}
                        {here && <span className="font-medium text-fg-muted">· {t('discovery.alreadyImported', { name: here.server_name, agent: agentName(here.agent_id) })}</span>}
                        {!imported && elsewhere.length > 0 && (
                          <span>· {t('discovery.alsoOn', { agents: elsewhere.map((i) => agentName(i.agent_id)).join(', ') })}</span>
                        )}
                      </div>
                      {!imported && (
                        <div className="grid gap-2 sm:grid-cols-2">
                          <Input
                            value={row.name}
                            aria-label={t('common.name')}
                            className={cn(nameProblem && 'border-danger focus:border-danger focus:ring-danger/30')}
                            aria-invalid={nameProblem ? true : undefined}
                            aria-describedby={nameProblem ? nameErrId : undefined}
                            onChange={(e) => update(c.external_id, { name: e.target.value })}
                          />
                          <Input
                            value={row.address}
                            aria-label={t('discovery.addressOf', { name: row.name || c.name })}
                            list={listId}
                            className={cn('font-mono placeholder:font-sans', problem && 'border-danger focus:border-danger focus:ring-danger/30')}
                            placeholder={t('discovery.addressNeeded')}
                            aria-invalid={problem ? true : undefined}
                            aria-describedby={problem ? errId : undefined}
                            onChange={(e) => update(c.external_id, { address: e.target.value, selected: row.selected || e.target.value.trim() !== '' })}
                            onPaste={(e) => {
                              // A pasted URL keeps only its host, like the add form.
                              const cleaned = cleanPastedAddress(e.clipboardData.getData('text'));
                              if (!cleaned) return;
                              e.preventDefault();
                              update(c.external_id, { address: cleaned.host, selected: true });
                            }}
                          />
                          <datalist id={listId}>
                            {c.addresses.filter((a) => isUsableAddress(a.kind)).map((a) => <option key={a.ip} value={a.ip} />)}
                          </datalist>
                        </div>
                      )}
                      {nameProblem && (
                        <p id={nameErrId} className="text-xs text-danger-fg">
                          {nameProblem === 'exists'
                            ? t('discovery.rowNameExists', { name: row.name.trim(), agent: target?.name ?? '' })
                            : t('discovery.rowNameTwice', { name: row.name.trim() })}
                        </p>
                      )}
                      {problem && (
                        <p id={errId} className="text-xs text-danger-fg">
                          {problem === 'port' ? t('discovery.rowNoPort', { name: row.name || c.name }) : t('discovery.rowNoUrl', { name: row.name || c.name })}
                        </p>
                      )}
                      {c.addresses.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {c.addresses.map((a) => (
                            <span
                              key={a.ip}
                              title={a.interface}
                              className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs ${isUsableAddress(a.kind) ? 'border-border bg-surface-2 text-fg-muted' : 'border-dashed border-border text-fg-muted'}`}
                            >
                              {a.interface && <span className="font-medium text-fg">{a.interface}</span>}
                              <span className={`font-mono ${isUsableAddress(a.kind) ? '' : 'line-through decoration-fg-muted/60'}`}>{a.ip}</span>
                              {!isUsableAddress(a.kind) && <span>{t(`discovery.addrKind.${a.kind}`)}</span>}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>
        )}

      </div>
    </Modal>
  );
}
