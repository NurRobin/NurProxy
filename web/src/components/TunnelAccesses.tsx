import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { CheckCircle2, Pencil, Trash2 } from 'lucide-react';
import { api, ApiError, type TunnelTestResult } from '../lib/api';
import { buildConfig, configChanged, initialValues, missingField, type ConfigValues } from '../lib/provider-form';
import { tunnelAccessSaveError, tunnelFormType, tunnelRefusal, type TunnelAccess, type TunnelType } from '../lib/tunnel';
import { serverErrorText } from '../lib/server-errors';
import type { Agent } from '../lib/types';
import Modal from './Modal';
import ConfirmDialog from './ConfirmDialog';
import Button from './Button';
import Callout from './Callout';
import LoadError from './LoadError';
import { Field, Input } from './Field';
import SettingsSection, { FieldError } from './SettingsSection';
import { ProviderConfigFields, ProviderPermissions, ProviderTypePicker } from './ProviderConfigForm';
import { useToast } from './toast-context';

/** Translation namespace of the tunnel types' form texts. */
const TEXT_PREFIX = 'tunnelAccess.types';

// Row actions are 32px on desktop and grow to 40px touch targets on phones.
const rowAction = 'max-sm:h-10';

type Draft = {
  /** null: a new access. */
  access: TunnelAccess | null;
  typeId: string;
  name: string;
  values: ConfigValues;
  /** Stored non-secret settings of an access being edited; null while they load. */
  stored: Record<string, unknown> | null;
};

/** The test answer as text: the missing permission named, or the server's message. */
function testFailure(t: ReturnType<typeof useTranslation>['t'], r: TunnelTestResult): string {
  if (r.permission) return t('tunnelAccess.missingPermission', { permission: r.permission });
  return serverErrorText(t, r.message, t('tunnelAccess.testFailed'));
}

/**
 * Settings section "Tunnel accesses": the credentials NurProxy uses to create
 * tunnels (Cloudflare Tunnel first). They are kept apart from the DNS
 * providers, with a token of their own (REQ-766, AC-766.2).
 */
export default function TunnelAccesses({ id }: { id: string }) {
  const { t } = useTranslation();
  const toast = useToast();
  const [accesses, setAccesses] = useState<TunnelAccess[]>([]);
  const [types, setTypes] = useState<TunnelType[]>([]);
  const [loadError, setLoadError] = useState<unknown>(null);
  // An orchestrator without tunnel support: the section stays away.
  const [unsupported, setUnsupported] = useState(false);

  const [draft, setDraft] = useState<Draft | null>(null);
  const [fieldError, setFieldError] = useState<{ key: string; message: string } | null>(null);
  const [nameError, setNameError] = useState('');
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testResult, setTestResult] = useState<{ ok: boolean; text: string } | null>(null);
  // A refused account change of an access in use, with the agents whose tunnels block it (null while they load).
  const [accountInUse, setAccountInUse] = useState<{ accessId: string; agents: Agent[] | null } | null>(null);

  const [deleteAccess, setDeleteAccess] = useState<TunnelAccess | null>(null);
  const [deleting, setDeleting] = useState(false);
  // An access that still carries tunnels, with the agents that use it.
  const [inUse, setInUse] = useState<{ access: TunnelAccess; agents: Agent[] | null } | null>(null);

  const load = useCallback(async () => {
    try {
      const [list, ts] = await Promise.all([api.listTunnelAccesses(), api.listTunnelTypes()]);
      setAccesses(list);
      setTypes(ts);
      setLoadError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) setUnsupported(true);
      else setLoadError(err);
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const draftType = draft ? types.find((x) => x.id === draft.typeId) : undefined;
  const formType = draftType ? tunnelFormType(draftType) : undefined;
  const editing = !!draft?.access;

  function openAdd() {
    const first = types[0];
    setDraft({ access: null, typeId: first?.id ?? '', name: '', values: first ? initialValues(tunnelFormType(first)) : {}, stored: {} });
    setFieldError(null); setNameError(''); setTestResult(null); setAccountInUse(null);
  }

  function openEdit(a: TunnelAccess) {
    const type = types.find((x) => x.id === a.type);
    setDraft({ access: a, typeId: a.type, name: a.name, values: type ? initialValues(tunnelFormType(type)) : {}, stored: null });
    setFieldError(null); setNameError(''); setTestResult(null); setAccountInUse(null);
    api.getTunnelAccess(a.id)
      .then((full) => {
        const stored = full.public_config ?? {};
        setDraft((d) => d && d.access?.id === a.id ? { ...d, stored, values: type ? initialValues(tunnelFormType(type), stored) : d.values } : d);
      })
      .catch(() => setDraft((d) => d && d.access?.id === a.id ? { ...d, stored: {} } : d));
  }

  function patchDraft(p: Partial<Draft>) {
    setDraft((d) => d && { ...d, ...p });
    setTestResult(null);
  }

  /** The config to send, or null after marking the first missing field. */
  function configOrNull(): Record<string, string> | null {
    if (!draft || !formType) return null;
    const missing = missingField(formType, draft.values, editing);
    if (missing) { setFieldError({ key: missing.key, message: t('providerForm.required') }); return null; }
    return buildConfig(formType, draft.values);
  }

  /** Whether an edit changes the stored settings (otherwise only the name is sent). */
  const settingsChanged = !!draft && !!formType && (!editing || (draft.stored !== null && configChanged(formType, draft.values, draft.stored)));

  async function handleTest() {
    if (!draft || !formType) return;
    const config = configOrNull();
    if (!config) return;
    setTesting(true);
    try {
      const r = draft.access
        ? await api.testExistingTunnelAccess(draft.access.id, settingsChanged ? config : undefined)
        : await api.testTunnelAccess({ type: draft.typeId, config });
      if (r.valid) setTestResult({ ok: true, text: t('tunnelAccess.testOk') });
      else {
        if (r.config_field) setFieldError({ key: r.config_field, message: serverErrorText(t, r.message) });
        setTestResult({ ok: false, text: testFailure(t, r) });
      }
    } catch (err) {
      setTestResult({ ok: false, text: serverErrorText(t, err, t('tunnelAccess.testFailed')) });
    } finally {
      setTesting(false);
    }
  }

  async function handleSave() {
    if (!draft || !formType) return;
    const name = draft.name.trim() || (editing ? '' : formType.name);
    if (!name) { setNameError(t('tunnelAccess.nameRequired')); return; }
    const config = settingsChanged ? configOrNull() : undefined;
    if (config === null) return;
    setSaving(true);
    setAccountInUse(null);
    try {
      if (draft.access) {
        await api.updateTunnelAccess(draft.access.id, { ...(name !== draft.access.name ? { name } : {}), ...(config ? { config } : {}) });
        toast.success(t('tunnelAccess.saved', { name }));
      } else {
        await api.createTunnelAccess({ type: draft.typeId, name, config });
        toast.success(t('tunnelAccess.added', { name }));
      }
      setDraft(null);
      void load();
    } catch (err) {
      const failed = tunnelAccessSaveError(err instanceof ApiError ? err.data : undefined);
      if (failed.field) {
        setFieldError({ key: failed.field.key, message: t(failed.field.reason === 'accountInUse' ? 'tunnelAccess.accountInUseField' : 'providerForm.required') });
      }
      if (failed.accountInUse && draft.access) {
        const access = draft.access;
        setTestResult(null);
        setAccountInUse({ accessId: access.id, agents: null });
        void load();
        agentsOf(access)
          .then((agents) => setAccountInUse((cur) => cur && cur.accessId === access.id ? { ...cur, agents } : cur))
          .catch(() => setAccountInUse((cur) => cur && cur.accessId === access.id ? { ...cur, agents: [] } : cur));
      } else {
        setTestResult({
          ok: false,
          text: failed.permission ? t('tunnelAccess.missingPermission', { permission: failed.permission }) : serverErrorText(t, err, t('tunnelAccess.saveFailed')),
        });
      }
    } finally {
      setSaving(false);
    }
  }

  /** Agents whose tunnel runs at the access (GET /agents/{id}/tunnel of each tunnel edge). */
  async function agentsOf(access: TunnelAccess): Promise<Agent[]> {
    const agents = (await api.listAgents()).filter((a) => a.dns_mode === 'tunnel');
    const rows = await Promise.all(agents.map((a) => api.getAgentTunnel(a.id).then((tun) => ({ a, tun })).catch(() => null)));
    return rows.filter((r) => r && r.tun.tunnel_provider_id === access.id).map((r) => r!.a);
  }

  function showInUse(access: TunnelAccess) {
    setInUse({ access, agents: null });
    agentsOf(access)
      .then((agents) => setInUse((cur) => cur && cur.access.id === access.id ? { ...cur, agents } : cur))
      .catch(() => setInUse((cur) => cur && cur.access.id === access.id ? { ...cur, agents: [] } : cur));
  }

  function requestDelete(a: TunnelAccess) {
    if (a.tunnels > 0) showInUse(a);
    else setDeleteAccess(a);
  }

  async function handleDelete() {
    if (!deleteAccess) return;
    const a = deleteAccess;
    setDeleting(true);
    try {
      await api.deleteTunnelAccess(a.id);
      toast.success(t('tunnelAccess.deleted', { name: a.name }));
      setDeleteAccess(null);
      void load();
    } catch (err) {
      setDeleteAccess(null);
      if (err instanceof ApiError && tunnelRefusal(err.data)?.code === 'tunnel_provider_in_use') {
        showInUse(a);
        void load();
      } else {
        toast.error(serverErrorText(t, err, t('tunnelAccess.deleteFailed')));
      }
    } finally {
      setDeleting(false);
    }
  }

  if (unsupported) return null;

  return (
    <>
      <SettingsSection
        id={id}
        title={t('tunnelAccess.title')}
        description={t('tunnelAccess.description')}
        action={(
          <Button variant="secondary" size="sm" className={rowAction} disabled={!!loadError || types.length === 0} onClick={openAdd}>
            {t('tunnelAccess.add')}
          </Button>
        )}
      >
        {loadError ? (
          <LoadError error={loadError} onRetry={load} what={t('tunnelAccess.title')} />
        ) : accesses.length === 0 ? (
          <p className="text-sm text-fg-muted">{t('tunnelAccess.none')}</p>
        ) : (
          <ul className="divide-y divide-border rounded-lg border border-border">
            {accesses.map((a) => (
              <li key={a.id} className="flex items-center justify-between gap-3 px-4 py-3">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <span className="truncate font-medium text-fg">{a.name}</span>
                  <span className="whitespace-nowrap rounded border border-border px-1.5 py-0.5 text-xs text-fg-muted">
                    {t(`${TEXT_PREFIX}.${a.type}.name`, { defaultValue: a.type_name || a.type })}
                  </span>
                  <span className="whitespace-nowrap text-xs text-fg-muted">{t('tunnelAccess.tunnelCount', { count: a.tunnels })}</span>
                </div>
                <div className="flex flex-shrink-0 items-center gap-1">
                  <Button variant="ghost" size="sm" className={rowAction} onClick={() => openEdit(a)} title={t('tunnelAccess.edit')}>
                    <Pencil className="h-4 w-4" aria-hidden="true" />
                    <span className="max-sm:sr-only">{t('tunnelAccess.edit')}</span>
                  </Button>
                  <Button variant="danger-ghost" size="sm" className={rowAction} onClick={() => requestDelete(a)} title={t('common.delete')}>
                    <Trash2 className="h-4 w-4" aria-hidden="true" />
                    <span className="max-sm:sr-only">{t('common.delete')}</span>
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </SettingsSection>

      <Modal
        open={draft !== null}
        onClose={() => setDraft(null)}
        title={editing ? t('tunnelAccess.editTitle') : t('tunnelAccess.addTitle')}
        description={t('tunnelAccess.dialogNote')}
        wide
        footer={(
          <>
            <Button variant="secondary" className="mr-auto" onClick={handleTest} loading={testing} disabled={!formType || (editing && draft?.stored === null)}>
              {t('tunnelAccess.test')}
            </Button>
            <Button variant="secondary" onClick={() => setDraft(null)}>{t('common.cancel')}</Button>
            <Button onClick={handleSave} loading={saving} disabled={!formType || (editing && draft?.stored === null)}>
              {editing ? t('common.save') : t('tunnelAccess.addButton')}
            </Button>
          </>
        )}
      >
        {draft && (
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void handleSave(); }}>
            {!editing && types.length > 0 && (
              <ProviderTypePicker
                types={types.map(tunnelFormType)}
                value={draft.typeId}
                textPrefix={TEXT_PREFIX}
                onChange={(typeId) => {
                  const type = types.find((x) => x.id === typeId);
                  patchDraft({ typeId, values: type ? initialValues(tunnelFormType(type)) : {} });
                  setFieldError(null);
                }}
              />
            )}
            <Field label={t('common.name')} htmlFor="tunnel-access-name" hint={nameError ? undefined : t('tunnelAccess.nameHint')} className="max-w-sm">
              <Input
                id="tunnel-access-name"
                value={draft.name}
                onChange={(e) => { patchDraft({ name: e.target.value }); setNameError(''); }}
                placeholder={formType?.name}
                autoComplete="off"
                aria-invalid={nameError ? true : undefined}
              />
              <FieldError>{nameError}</FieldError>
            </Field>
            {!formType ? (
              <p className="text-sm text-fg-muted">{t('providerForm.typeUnavailable', { type: draft.typeId })}</p>
            ) : editing && draft.stored === null ? (
              <p className="text-sm text-fg-muted">{t('providerForm.loadingSettings')}</p>
            ) : (
              <>
                <ProviderConfigFields
                  type={formType}
                  values={draft.values}
                  onChange={(values) => { patchDraft({ values }); setFieldError(null); setAccountInUse(null); }}
                  editing={editing}
                  fieldError={fieldError}
                  idPrefix="tunnel-access"
                  textPrefix={TEXT_PREFIX}
                />
                <ProviderPermissions type={formType} textPrefix={TEXT_PREFIX} />
                {draftType?.terminates_tls && <Callout tone="info">{t('tunnelAccess.tlsNote', { name: t(`${TEXT_PREFIX}.${draftType.id}.name`, { defaultValue: draftType.name }) })}</Callout>}
              </>
            )}
            {accountInUse && accountInUse.accessId === draft.access?.id && (
              <Callout tone="danger" title={t('tunnel.refusal.tunnel_provider_account_in_use.title')}>
                <p>{t('tunnel.refusal.tunnel_provider_account_in_use.body')}</p>
                <p className="mt-1"><span className="font-semibold">{t('tunnel.nextStep')}</span> {t('tunnel.refusal.tunnel_provider_account_in_use.next')}</p>
                {accountInUse.agents === null ? (
                  <p className="mt-1.5">{t('common.loading')}</p>
                ) : accountInUse.agents.length > 0 && (
                  <ul className="mt-1.5 list-disc space-y-0.5 pl-5">
                    {accountInUse.agents.map((a) => (
                      <li key={a.id}><Link to={`/agents?agent=${encodeURIComponent(a.name)}`} className="font-medium underline underline-offset-2" onClick={() => setDraft(null)}>{a.name}</Link></li>
                    ))}
                  </ul>
                )}
              </Callout>
            )}
            {testResult && (
              testResult.ok
                ? <p className="flex items-center gap-1.5 text-sm text-success-fg" role="status"><CheckCircle2 className="h-4 w-4" aria-hidden="true" />{testResult.text}</p>
                : <Callout tone="danger">{testResult.text}</Callout>
            )}
            <button type="submit" hidden />
          </form>
        )}
      </Modal>

      <ConfirmDialog
        open={deleteAccess !== null}
        onClose={() => setDeleteAccess(null)}
        onConfirm={handleDelete}
        loading={deleting}
        danger
        title={t('tunnelAccess.deleteTitle')}
        message={deleteAccess ? t('tunnelAccess.deleteMessage', { name: deleteAccess.name }) : ''}
        confirmLabel={t('common.delete')}
      />

      <Modal
        open={inUse !== null}
        onClose={() => setInUse(null)}
        title={t('tunnelAccess.inUseTitle')}
        footer={<Button variant="secondary" onClick={() => setInUse(null)}>{t('common.close')}</Button>}
      >
        {inUse && (
          <div className="space-y-3 text-sm">
            <p>{t('tunnelAccess.inUseBody', { name: inUse.access.name, count: Math.max(inUse.access.tunnels, inUse.agents?.length ?? 0) })}</p>
            <p className="text-fg-muted">{t('tunnelAccess.inUseNext')}</p>
            {inUse.agents === null ? (
              <p className="text-fg-muted">{t('common.loading')}</p>
            ) : inUse.agents.length > 0 && (
              <ul className="list-disc space-y-0.5 pl-5">
                {inUse.agents.map((a) => (
                  <li key={a.id}><Link to={`/agents?agent=${encodeURIComponent(a.name)}`} className="font-medium underline underline-offset-2" onClick={() => setInUse(null)}>{a.name}</Link></li>
                ))}
              </ul>
            )}
          </div>
        )}
      </Modal>
    </>
  );
}
