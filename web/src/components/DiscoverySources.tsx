import { useState, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { KeyRound, Pencil, RefreshCw, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import type { Agent, DiscoverySource } from '../lib/types';
import { SYNC_INTERVALS } from '../lib/discovery';
import Modal from './Modal';
import ConfirmDialog from './ConfirmDialog';
import Button from './Button';
import Callout from './Callout';
import LoadError from './LoadError';
import SettingsSection from './SettingsSection';
import { Checkbox, Field, Input, PasswordInput, Select, Textarea } from './Field';
import { useToast, errMessage } from './toast-context';
import DiscoverImportModal from './DiscoverImportModal';

interface Form {
  name: string;
  url: string;
  token_id: string;
  token_secret: string;
  verify_tls: boolean;
  fingerprint: string;
  ca_pem: string;
  sync_interval: number;
}

const EMPTY: Form = { name: '', url: '', token_id: '', token_secret: '', verify_tls: true, fingerprint: '', ca_pem: '', sync_interval: 0 };

// Matches the Proxmox discoverer's SecretBoundFields on the server.
const SECRET_BOUND = ['url', 'token_id', 'verify_tls', 'fingerprint', 'ca_pem'] as const;

function configOf(f: Form): Record<string, unknown> {
  return {
    url: f.url.trim(),
    token_id: f.token_id.trim(),
    // On edit an empty secret keeps the stored one.
    token_secret: f.token_secret.trim(),
    verify_tls: f.verify_tls,
    fingerprint: f.fingerprint.trim(),
    ca_pem: f.ca_pem.trim(),
  };
}

/**
 * Settings section for server discovery sources (#25): add, edit, test and
 * delete Proxmox VE sources, and run them on demand. The token secret is write
 * only; the API never returns it.
 */
export default function DiscoverySources({ id }: { id?: string }) {
  const { t, i18n } = useTranslation();
  const toast = useToast();
  const [sources, setSources] = useState<DiscoverySource[]>([]);
  const [loadError, setLoadError] = useState<unknown>(null);
  // The source whose warnings are unfolded under its meta line.
  const [warningsOpen, setWarningsOpen] = useState<string | null>(null);
  const [editing, setEditing] = useState<DiscoverySource | null>(null);
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState<Form>(EMPTY);
  // The form as loaded for editing, to tell when the stored secret can't be kept.
  const [initial, setInitial] = useState<Form>(EMPTY);
  const [error, setError] = useState('');
  const [testMsg, setTestMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [skipTest, setSkipTest] = useState(false);
  const [running, setRunning] = useState<string | null>(null);
  const [deleteId, setDeleteId] = useState<string | null>(null);
  // "Import…" after a run: the source to import from and the agents to pick.
  const [importFrom, setImportFrom] = useState<{ sourceId: string; agents: Agent[] } | null>(null);

  const load = useCallback(async () => {
    try { setSources(await api.listDiscoverySources()); setLoadError(null); }
    catch (err) { setLoadError(err); }
  }, []);
  useEffect(() => { load(); }, [load]);

  function openAdd() {
    setEditing(null); setForm(EMPTY); setError(''); setTestMsg(null); setSkipTest(false); setOpen(true);
  }

  function openEdit(s: DiscoverySource) {
    // settings is the stored config minus the secret, which is never sent back.
    const str = (k: string) => (typeof s.settings[k] === 'string' ? (s.settings[k] as string) : '');
    const loaded: Form = {
      name: s.name, url: str('url'), token_id: str('token_id'), token_secret: '',
      verify_tls: s.settings.verify_tls === true, fingerprint: str('fingerprint'), ca_pem: str('ca_pem'),
      sync_interval: s.sync_interval,
    };
    setEditing(s);
    setForm(loaded);
    setInitial(loaded);
    setError(''); setTestMsg(null); setSkipTest(false); setOpen(true);
  }

  const set = <K extends keyof Form>(k: K, v: Form[K]) => { setForm((f) => ({ ...f, [k]: v })); setTestMsg(null); };

  async function handleTest() {
    setTesting(true); setTestMsg(null);
    try {
      const res = editing
        ? await api.testDiscoverySource({ source_id: editing.id, config: configOf(form) })
        : await api.testDiscoverySource({ type: 'proxmox', config: configOf(form) });
      setTestMsg({ ok: res.valid, text: res.valid ? t('discovery.testOk') : res.message });
    } catch (err) {
      setTestMsg({ ok: false, text: errMessage(err, t('discovery.testFailed')) });
    } finally { setTesting(false); }
  }

  async function handleSave() {
    setSaving(true); setError('');
    try {
      if (editing) {
        await api.updateDiscoverySource(editing.id, { name: form.name.trim(), config: configOf(form), sync_interval: form.sync_interval, skip_test: skipTest });
      } else {
        await api.createDiscoverySource({ type: 'proxmox', name: form.name.trim(), config: configOf(form), sync_interval: form.sync_interval, skip_test: skipTest });
      }
      toast.success(t('discovery.saved'));
      setOpen(false);
      load();
    } catch (err) {
      setError(errMessage(err, t('discovery.saveFailed')));
    } finally { setSaving(false); }
  }

  async function handleRun(id: string) {
    setRunning(id);
    try {
      const v = await api.runDiscovery(id);
      // The run's natural next step is the import: offer it right in the toast.
      toast.push(t('discovery.runDone', { count: v.candidates.length }), 'success', v.candidates.length > 0 ? {
        action: { label: t('discovery.importAction'), onClick: () => { void openImport(id); } },
        duration: 10000,
      } : undefined);
    } catch (err) {
      toast.error(errMessage(err, t('discovery.runFailed')));
    } finally { setRunning(null); load(); }
  }

  async function openImport(sourceId: string) {
    try {
      setImportFrom({ sourceId, agents: await api.listAgents() });
    } catch (err) {
      toast.error(errMessage(err, t('discovery.loadFailed')));
    }
  }

  async function handleDelete() {
    if (!deleteId) return;
    try { await api.deleteDiscoverySource(deleteId); toast.success(t('discovery.deleted')); setDeleteId(null); load(); }
    catch (err) { toast.error(errMessage(err, t('discovery.deleteFailed'))); }
  }

  const fmtTime = (iso?: string) => (iso ? new Date(iso).toLocaleString(i18n.resolvedLanguage, { dateStyle: 'medium', timeStyle: 'short' }) : '');
  const fmtTimeFull = (iso?: string) => (iso ? new Date(iso).toLocaleString(i18n.resolvedLanguage) : '');
  const intervalLabel = (s: number) =>
    s === 0 ? t('discovery.syncManual')
      : s < 3600 ? t('discovery.syncEveryMinutes', { count: s / 60 })
        : t('discovery.syncEveryHours', { count: s / 3600 });
  // The server keeps a stored secret only while the endpoint and TLS checks stay
  // the same, so the secret is never sent somewhere it wasn't meant for.
  const norm = (v: string | boolean) => (typeof v === 'string' ? v.trim() : v);
  const secretBound = !!editing && SECRET_BOUND.some((k) => norm(form[k]) !== norm(initial[k]));
  const needSecret = !editing || secretBound;
  const canSave = form.name.trim() && form.url.trim() && form.token_id.trim() && (!needSecret || form.token_secret.trim());

  // Endpoint and token ID shown as two separate values, so no connecting word
  // has to be translated. Falls back to the server's summary for other types.
  const parts = (src: DiscoverySource) => {
    const url = typeof src.settings.url === 'string' ? src.settings.url : '';
    const token = typeof src.settings.token_id === 'string' ? src.settings.token_id : '';
    return url ? { endpoint: url, token } : { endpoint: src.summary, token: '' };
  };
  const missingFields = !form.name.trim() || !form.url.trim() || !form.token_id.trim() || (needSecret && !form.token_secret.trim());

  return (
    <SettingsSection
      id={id}
      title={t('discovery.sectionTitle')}
      help="server-discovery"
      action={<Button variant="secondary" size="sm" className="max-sm:h-10" onClick={openAdd} disabled={!!loadError}>{t('discovery.addSource')}</Button>}
    >
      {loadError ? (
        <LoadError error={loadError} onRetry={load} what={t('discovery.sectionTitle')} />
      ) : sources.length === 0 ? (
        // The explanation only matters before the first source exists.
        <p className="max-w-prose text-sm text-fg-muted">{t('discovery.sectionSub')}</p>
      ) : (
        <ul className="divide-y divide-border rounded-lg border border-border">
          {sources.map((s) => {
            const { endpoint, token } = parts(s);
            return (
              <li key={s.id} className="flex flex-col gap-3 px-4 py-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="whitespace-nowrap font-medium text-fg">{s.name}</span>
                    <span className="whitespace-nowrap rounded border border-border px-1.5 py-0.5 text-xs text-fg-muted">{s.type_name}</span>
                  </div>
                  {endpoint && (
                    <div className="mt-1 flex min-w-0 items-center gap-3 text-xs text-fg-muted">
                      <span className="min-w-0 truncate font-mono" title={endpoint}>{endpoint}</span>
                      {token && (
                        <span className="inline-flex min-w-0 max-w-[50%] items-center gap-1" title={`${t('discovery.tokenId')}: ${token}`}>
                          <KeyRound className="h-3.5 w-3.5 flex-shrink-0" aria-label={t('discovery.tokenId')} />
                          <span className="truncate font-mono">{token}</span>
                        </span>
                      )}
                    </div>
                  )}
                  <p className="mt-1 text-xs text-fg-muted">
                    {s.last_run_at
                      ? <span title={fmtTimeFull(s.last_run_at)}>{t('discovery.lastRun', { when: fmtTime(s.last_run_at), count: s.candidates, imported: s.imported })}</span>
                      : t('discovery.neverRun')}
                    {' · '}{intervalLabel(s.sync_interval)}
                    {s.missing > 0 && <span className="text-warning-fg">{' · '}{t('discovery.missingCount', { count: s.missing })}</span>}
                    {(s.warnings?.length ?? 0) > 0 && (
                      <>
                        {' · '}
                        <button type="button" aria-expanded={warningsOpen === s.id} onClick={() => setWarningsOpen(warningsOpen === s.id ? null : s.id)}
                          className="font-medium text-warning-fg underline decoration-dotted underline-offset-2 hover:no-underline">
                          {t('discovery.warnings.count', { count: s.warnings!.length })}
                        </button>
                      </>
                    )}
                  </p>
                  {warningsOpen === s.id && (s.warnings?.length ?? 0) > 0 && (
                    <ul className="mt-1 space-y-0.5 text-xs text-warning-fg">
                      {s.warnings!.map((w) => <li key={w} className="break-words">{w}</li>)}
                    </ul>
                  )}
                  {s.last_error && <p className="mt-1 break-words text-xs text-danger-fg">{t('discovery.lastError', { error: s.last_error })}</p>}
                </div>
                <div className="flex flex-shrink-0 flex-wrap gap-2">
                  <Button variant="secondary" size="sm" className="max-sm:h-10" onClick={() => handleRun(s.id)} loading={running === s.id}>
                    {running !== s.id && <RefreshCw className="h-4 w-4" aria-hidden="true" />}
                    {running === s.id ? t('discovery.running') : t('discovery.runNow')}
                  </Button>
                  {/* On phones Edit and Delete shrink to icon buttons so all three actions fit one row. */}
                  <Button variant="ghost" size="sm" className="max-sm:h-10 max-sm:w-10 max-sm:px-0" onClick={() => openEdit(s)} title={t('discovery.edit')}>
                    <Pencil className="h-4 w-4" aria-hidden="true" />
                    <span className="max-sm:sr-only">{t('discovery.edit')}</span>
                  </Button>
                  <Button variant="danger-ghost" size="sm" className="max-sm:h-10 max-sm:w-10 max-sm:px-0" onClick={() => setDeleteId(s.id)} title={t('common.delete')}>
                    <Trash2 className="h-4 w-4" aria-hidden="true" />
                    <span className="max-sm:sr-only">{t('common.delete')}</span>
                  </Button>
                </div>
              </li>
            );
          })}
        </ul>
      )}

      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title={editing ? t('discovery.editTitle') : t('discovery.addTitle')}
        description={t('discovery.modalSub')}
        wide
        footer={
          <>
            {missingFields && <span className="mr-auto text-xs text-fg-muted">{t('discovery.requiredHint')}</span>}
            <Button variant="secondary" onClick={() => setOpen(false)}>{t('common.cancel')}</Button>
            <Button variant="secondary" onClick={handleTest} loading={testing} disabled={!form.url.trim() || !form.token_id.trim() || (needSecret && !form.token_secret.trim())}>{t('discovery.test')}</Button>
            <Button onClick={handleSave} loading={saving} disabled={!canSave}>{t('common.save')}</Button>
          </>
        }
      >
        <div className="space-y-4">
          {error && <Callout tone="danger">{error}</Callout>}
          <Field label={t('common.name')}><Input value={form.name} onChange={(e) => set('name', e.target.value)} placeholder={t('discovery.namePh')} /></Field>
          <Field label={t('discovery.url')} hint={t('discovery.urlHint')}>
            <Input value={form.url} onChange={(e) => set('url', e.target.value)} className="font-mono placeholder:font-sans" placeholder="https://pve.lan:8006" />
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t('discovery.tokenId')} hint={t('discovery.tokenIdHint')}>
              <Input value={form.token_id} onChange={(e) => set('token_id', e.target.value)} className="font-mono" placeholder="nurproxy@pve!discovery" />
            </Field>
            <Field label={t('discovery.tokenSecret')} hint={editing ? (secretBound ? t('discovery.tokenSecretRequired') : t('discovery.tokenSecretKeep')) : undefined}>
              <PasswordInput value={form.token_secret} onChange={(e) => set('token_secret', e.target.value)} className="font-mono" autoComplete="off" />
            </Field>
          </div>
          <Callout tone="neutral">{t('discovery.permissionsHint')}</Callout>
          <Checkbox label={t('discovery.verifyTls')} checked={form.verify_tls} onChange={(e) => set('verify_tls', e.target.checked)} />
          <Field label={t('discovery.fingerprint')} hint={t('discovery.fingerprintHint')}>
            <Input value={form.fingerprint} onChange={(e) => set('fingerprint', e.target.value)} className="font-mono" placeholder="AB:CD:…" />
          </Field>
          <Field label={t('discovery.caPem')} hint={t('discovery.caPemHint')}>
            <Textarea value={form.ca_pem} onChange={(e) => set('ca_pem', e.target.value)} rows={3} className="font-mono text-xs" placeholder="-----BEGIN CERTIFICATE-----" />
          </Field>
          {!form.verify_tls && !form.fingerprint.trim() && <Callout tone="warning">{t('discovery.insecureWarning')}</Callout>}
          <Field label={t('discovery.syncInterval')} hint={t('discovery.syncIntervalHint')} className="max-w-sm">
            <Select value={String(form.sync_interval)} onChange={(e) => set('sync_interval', Number(e.target.value))}>
              {SYNC_INTERVALS.map((s) => <option key={s} value={s}>{intervalLabel(s)}</option>)}
            </Select>
          </Field>
          <Checkbox label={t('discovery.skipTest')} checked={skipTest} onChange={(e) => setSkipTest(e.target.checked)} />
          {testMsg && <Callout tone={testMsg.ok ? 'success' : 'danger'}>{testMsg.text}</Callout>}
        </div>
      </Modal>

      <ConfirmDialog
        open={deleteId !== null}
        onClose={() => setDeleteId(null)}
        onConfirm={handleDelete}
        title={t('discovery.deleteTitle')}
        message={t('discovery.deleteMsg')}
        confirmLabel={t('common.delete')}
        danger
      />

      {importFrom && (
        <DiscoverImportModal
          open
          onClose={() => setImportFrom(null)}
          agent={null}
          agents={importFrom.agents}
          sources={sources}
          sourceId={importFrom.sourceId}
          onImported={load}
        />
      )}
    </SettingsSection>
  );
}
