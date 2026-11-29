import { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation, Trans } from 'react-i18next';
import { Check, Moon, Sun, Trash2, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { LANGUAGES } from '../lib/i18n';
import { cn } from '../lib/cn';
import type { Provider, Zone, Setting } from '../lib/types';
import type { HealthResponse, TestProviderZone } from '../lib/api';
import Modal from '../components/Modal';
import ConfirmDialog from '../components/ConfirmDialog';
import Button from '../components/Button';
import Callout from '../components/Callout';
import { Checkbox, Field, Input, PasswordInput, Select } from '../components/Field';
import MultiSelect from '../components/MultiSelect';
import DiscoverySources from '../components/DiscoverySources';
import SettingsSection from '../components/SettingsSection';
import { useToast, errMessage } from '../components/toast-context';
import { useUIVariant, UI_VARIANTS } from '../lib/ui-variant-context';
import { useTheme, type Theme } from '../lib/theme-context';

const CF_TOKEN_URL = 'https://dash.cloudflare.com/?to=/:account/api-tokens';

// Let's Encrypt staging directory — issued certs are untrusted, but issuance
// does not count against production rate limits (#76).
const LE_STAGING_URL = 'https://acme-staging-v02.api.letsencrypt.org/directory';

// Row actions are 32px on desktop and grow to 40px touch targets on phones.
const rowAction = 'max-sm:h-10';

/**
 * Footer of a section that holds server settings: says whether there are
 * unsaved changes (which also explains a disabled Save) next to the button.
 */
function SaveFooter({ dirty, saving, onSave }: { dirty: boolean; saving: boolean; onSave: () => void }) {
  const { t } = useTranslation();
  return (
    <>
      <span className={cn('inline-flex items-center gap-1.5 text-xs', dirty ? 'text-warning-fg' : 'text-fg-muted')} aria-live="polite">
        {dirty && <span className="h-1.5 w-1.5 rounded-full bg-warning" aria-hidden="true" />}
        {dirty ? t('settings.unsaved') : t('settings.noChanges')}
      </span>
      <Button onClick={onSave} loading={saving} disabled={!dirty} className="max-sm:h-10">{t('common.save')}</Button>
    </>
  );
}

export default function Settings() {
  const toast = useToast();
  const { t, i18n } = useTranslation();
  const { variant, setVariant } = useUIVariant();
  const { theme, setTheme } = useTheme();
  const [providers, setProviders] = useState<Provider[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState(true);

  // Add provider modal
  const [showAddProvider, setShowAddProvider] = useState(false);
  const [provApiToken, setProvApiToken] = useState('');
  const [provTestLoading, setProvTestLoading] = useState(false);
  const [provTestError, setProvTestError] = useState('');
  const [provZones, setProvZones] = useState<TestProviderZone[]>([]);
  const [selectedZones, setSelectedZones] = useState<Set<string>>(new Set());
  const [provSaveLoading, setProvSaveLoading] = useState(false);
  const [provModalStep, setProvModalStep] = useState<'token' | 'zones'>('token');
  const provType = 'cloudflare';

  const [deleteProviderId, setDeleteProviderId] = useState<string | null>(null);
  const [deleteZoneId, setDeleteZoneId] = useState<string | null>(null);
  const [zoneCascadeDomains, setZoneCascadeDomains] = useState<string[] | null>(null);

  // Server settings: the edited value next to the last saved one, so each
  // section knows whether its Save has anything to do.
  const [reconcilerInterval, setReconcilerInterval] = useState('');
  const [savedInterval, setSavedInterval] = useState('');
  const [reconcilerSaving, setReconcilerSaving] = useState(false);
  const [safeAutoRepair, setSafeAutoRepair] = useState(true);
  const [savedSafeAutoRepair, setSavedSafeAutoRepair] = useState(true);
  const [safeAutoRepairSaving, setSafeAutoRepairSaving] = useState(false);

  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeStaging, setAcmeStaging] = useState(false);
  const [savedAcme, setSavedAcme] = useState({ email: '', staging: false });
  const [acmeSaving, setAcmeSaving] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [passwordLoading, setPasswordLoading] = useState(false);

  const [apiKeyInfo, setApiKeyInfo] = useState<{ exists: boolean; masked?: string }>({ exists: false });
  const [apiKeyPlaintext, setApiKeyPlaintext] = useState('');
  const [confirmKeyAction, setConfirmKeyAction] = useState<'regenerate' | 'revoke' | null>(null);
  const [keyBusy, setKeyBusy] = useState(false);

  const fetchData = useCallback(async () => {
    try {
      const [p, z, s, h, k] = await Promise.all([
        api.listProviders(), api.listAllZones(), api.getSettings(), api.health(), api.getAPIKey(),
      ]);
      setProviders(p); setZones(z); setHealth(h); setApiKeyInfo(k);
      const value = (key: string) => s.find((st: Setting) => st.key === key)?.value;
      const rec = value('reconciler_interval') ?? '';
      setReconcilerInterval(rec); setSavedInterval(rec);
      const repair = value('safe_auto_repair') !== 'false';
      setSafeAutoRepair(repair); setSavedSafeAutoRepair(repair);
      const email = value('acme_email') ?? '';
      const staging = value('acme_directory') === LE_STAGING_URL;
      setAcmeEmail(email); setAcmeStaging(staging); setSavedAcme({ email, staging });
    } catch (err) {
      toast.error(errMessage(err, t('settings.loadFailed')));
    } finally {
      setLoading(false);
    }
  }, [toast, t]);

  useEffect(() => { fetchData(); }, [fetchData]);

  function resetProviderModal() {
    setProvApiToken(''); setProvTestLoading(false); setProvTestError('');
    setProvZones([]); setSelectedZones(new Set()); setProvSaveLoading(false); setProvModalStep('token');
  }

  async function handleTestToken() {
    setProvTestLoading(true);
    setProvTestError('');
    try {
      const result = await api.testProvider({ type: provType, config: { api_token: provApiToken } });
      if (!result.valid) { setProvTestError(result.message); return; }
      if (result.zones && result.zones.length > 0) {
        setProvZones(result.zones);
        setSelectedZones(new Set(result.zones.map((z) => z.id)));
        setProvModalStep('zones');
      } else {
        setProvTestError(t('settings.tokenNoZones'));
      }
    } catch (err) {
      setProvTestError(errMessage(err, t('setup.connFailed')));
    } finally {
      setProvTestLoading(false);
    }
  }

  async function handleSaveZones() {
    if (selectedZones.size === 0) return;
    setProvSaveLoading(true);
    try {
      const provider = await api.createProvider({ type: provType, name: provType, config: { api_token: provApiToken } });
      const zonesToCreate = provZones.filter((z) => selectedZones.has(z.id)).map((z) => ({ external_id: z.id, name: z.name }));
      await api.createZonesBatch({ provider_id: provider.id, zones: zonesToCreate });
      toast.success(t('setup.zonesAdded', { count: zonesToCreate.length }));
      setShowAddProvider(false);
      resetProviderModal();
      fetchData();
    } catch (err) {
      setProvTestError(errMessage(err, t('setup.saveFailed')));
    } finally {
      setProvSaveLoading(false);
    }
  }

  async function handleDeleteProvider() {
    if (!deleteProviderId) return;
    try { await api.deleteProvider(deleteProviderId); toast.success(t('settings.providerDeleted')); setDeleteProviderId(null); fetchData(); }
    catch (err) { toast.error(errMessage(err, t('settings.providerDeleteFailed'))); }
  }
  async function handleDeleteZone() {
    if (!deleteZoneId) return;
    try { await api.deleteZone(deleteZoneId); toast.success(t('settings.zoneRemoved')); setDeleteZoneId(null); fetchData(); }
    catch (err) {
      // 409 = domains still reference this zone: offer the opt-in cascade (#104).
      if (err instanceof ApiError && err.status === 409) {
        const data = err.data as { domains?: string[] } | undefined;
        setZoneCascadeDomains(data?.domains ?? []);
      } else {
        toast.error(errMessage(err, t('settings.zoneRemoveFailed')));
      }
    }
  }

  async function handleCascadeDeleteZone() {
    if (!deleteZoneId) return;
    try {
      await api.deleteZone(deleteZoneId, true);
      toast.success(t('common.cascadeScheduled'));
      setZoneCascadeDomains(null); setDeleteZoneId(null); fetchData();
    } catch (err) { toast.error(errMessage(err, t('settings.zoneRemoveFailed'))); }
  }

  async function handleSaveReconciler() {
    setReconcilerSaving(true);
    try {
      await api.updateSetting('reconciler_interval', reconcilerInterval);
      setSavedInterval(reconcilerInterval);
      toast.success(t('settings.intervalSaved'));
    }
    catch (err) { toast.error(errMessage(err, t('settings.saveFailedGeneric'))); }
    finally { setReconcilerSaving(false); }
  }

  async function handleSaveSafeAutoRepair() {
    setSafeAutoRepairSaving(true);
    try {
      await api.updateSetting('safe_auto_repair', safeAutoRepair ? 'true' : 'false');
      setSavedSafeAutoRepair(safeAutoRepair);
      toast.success(t('settings.safeAutoRepairSaved'));
    } catch (err) {
      toast.error(errMessage(err, t('settings.saveFailedGeneric')));
    } finally {
      setSafeAutoRepairSaving(false);
    }
  }

  async function handleSaveAcme() {
    setAcmeSaving(true);
    const email = acmeEmail.trim();
    try {
      await api.updateSetting('acme_email', email);
      // Empty directory = Let's Encrypt production (the default); the staging
      // toggle writes the LE staging URL so operators can test issuance
      // without burning production rate limits.
      await api.updateSetting('acme_directory', acmeStaging ? LE_STAGING_URL : '');
      setAcmeEmail(email);
      setSavedAcme({ email, staging: acmeStaging });
      toast.success(t('settings.acmeSaved'));
    } catch (err) { toast.error(errMessage(err, t('settings.saveFailedGeneric'))); }
    finally { setAcmeSaving(false); }
  }

  async function handleChangePassword() {
    setPasswordError('');
    if (!currentPassword) { setPasswordError(t('settings.pwCurrentRequired')); return; }
    if (newPassword.length < 8) { setPasswordError(t('settings.pwTooShort')); return; }
    if (newPassword !== confirmPassword) { setPasswordError(t('settings.pwMismatch')); return; }
    setPasswordLoading(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      toast.success(t('settings.pwUpdated'));
      setCurrentPassword(''); setNewPassword(''); setConfirmPassword('');
    } catch (err) {
      setPasswordError(errMessage(err, t('settings.pwFailed')));
    } finally {
      setPasswordLoading(false);
    }
  }

  async function handleGenerateAPIKey() {
    setApiKeyPlaintext('');
    setKeyBusy(true);
    try {
      const res = await api.generateAPIKey();
      setApiKeyPlaintext(res.api_key);
      setApiKeyInfo(await api.getAPIKey());
      setConfirmKeyAction(null);
    } catch (err) {
      toast.error(errMessage(err, t('settings.keyGenFailed')));
    } finally {
      setKeyBusy(false);
    }
  }
  async function handleRevokeAPIKey() {
    setApiKeyPlaintext('');
    setKeyBusy(true);
    try {
      await api.revokeAPIKey();
      toast.success(t('settings.keyRevoked'));
      setApiKeyInfo({ exists: false });
      setConfirmKeyAction(null);
    }
    catch (err) { toast.error(errMessage(err, t('settings.keyRevokeFailed'))); }
    finally { setKeyBusy(false); }
  }

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;

  const intervalDirty = reconcilerInterval !== savedInterval;
  const repairDirty = safeAutoRepair !== savedSafeAutoRepair;
  const acmeDirty = acmeEmail.trim() !== savedAcme.email || acmeStaging !== savedAcme.staging;
  const themes: { id: Theme; icon: typeof Sun }[] = [{ id: 'light', icon: Sun }, { id: 'dark', icon: Moon }];

  return (
    // Settings is a form page: cap its width so fields, hints and label/value
    // pairs stay close together in every shell, also the full-width ones.
    <div className="max-w-4xl space-y-6">
      <div>
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('settings.title')}</h1>
        <p className="mt-1 text-sm text-fg-muted">{t('settings.subtitle')}</p>
      </div>

      <SettingsSection title={t('settings.appearance')} description={t('settings.appearanceSub')}>
        <div className="grid gap-3 sm:grid-cols-2">
          {UI_VARIANTS.map((v) => {
            const active = v.id === variant;
            return (
              <button
                key={v.id}
                type="button"
                aria-pressed={active}
                onClick={() => setVariant(v.id)}
                className={cn(
                  'flex flex-col items-stretch justify-start rounded-xl border p-4 text-left transition-colors',
                  active ? 'border-accent bg-accent-soft' : 'border-border bg-surface-2 hover:border-border-strong',
                )}
              >
                <span className="flex items-center justify-between gap-2">
                  <span className="font-medium text-fg">{t(`appearanceVariants.${v.id}.name`)}</span>
                  {active && <span className="rounded-full bg-accent px-2 py-0.5 text-xs font-semibold text-accent-fg">{t('settings.active')}</span>}
                </span>
                {/* On phones only the active layout keeps its description, so the four cards stay short. */}
                <span className={cn('mt-1 text-pretty text-sm text-fg-muted', !active && 'max-sm:hidden')}>{t(`appearanceVariants.${v.id}.description`)}</span>
              </button>
            );
          })}
        </div>
        <div className="flex flex-wrap items-start gap-x-6 gap-y-4">
          <Field label={t('settings.language')} className="w-full max-w-sm">
            <Select value={i18n.resolvedLanguage} onChange={(e) => i18n.changeLanguage(e.target.value)}>
              {LANGUAGES.map((l) => <option key={l.code} value={l.code}>{l.label}</option>)}
            </Select>
          </Field>
          <div>
            <span className="mb-1.5 block text-sm font-medium text-fg" id="settings-theme-label">{t('settings.theme')}</span>
            <div role="radiogroup" aria-labelledby="settings-theme-label" className="inline-flex rounded-lg border border-border-input bg-bg p-0.5">
              {themes.map(({ id, icon: Icon }) => {
                const active = theme === id;
                return (
                  <button
                    key={id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    onClick={() => setTheme(id)}
                    className={cn(
                      'inline-flex h-[34px] items-center gap-2 rounded-md px-3 text-sm transition-colors max-sm:h-10',
                      active ? 'bg-surface font-medium text-fg shadow-card' : 'text-fg-muted hover:text-fg',
                    )}
                  >
                    <Icon className="h-4 w-4" aria-hidden="true" />
                    {id === 'light' ? t('settings.themeLight') : t('settings.themeDark')}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </SettingsSection>

      <SettingsSection
        title={t('settings.dnsProviders')}
        action={<Button variant="secondary" size="sm" className={rowAction} onClick={() => { resetProviderModal(); setShowAddProvider(true); }}>{t('settings.addProvider')}</Button>}
      >
        {providers.length === 0 ? (
          <p className="text-sm text-fg-muted">{t('settings.noProviders')}</p>
        ) : (
          <ul className="divide-y divide-border rounded-lg border border-border">
            {providers.map((p) => {
              const providerZones = zones.filter((z) => z.provider_id === p.id);
              return (
                <li key={p.id} className="px-4 py-3">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="truncate font-medium text-fg">{p.name}</span>
                      <span className="whitespace-nowrap rounded border border-border px-1.5 py-0.5 text-xs text-fg-muted">{p.type}</span>
                      {p.is_default && <span className="whitespace-nowrap rounded bg-accent-soft px-1.5 py-0.5 text-xs text-accent">{t('settings.default')}</span>}
                    </div>
                    <Button variant="danger-ghost" size="sm" className={cn('flex-shrink-0', rowAction)} onClick={() => setDeleteProviderId(p.id)}>
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
                      {t('common.delete')}
                    </Button>
                  </div>
                  {providerZones.length > 0 ? (
                    <ul className="mt-2 border-l-2 border-border pl-3">
                      {providerZones.map((z) => (
                        <li key={z.id} className="flex items-center justify-between gap-3">
                          <span className="min-w-0 truncate text-sm text-fg-muted">{z.name}</span>
                          <Button
                            variant="ghost"
                            size="sm"
                            className={cn('w-8 flex-shrink-0 px-0 hover:text-danger-fg max-sm:w-10', rowAction)}
                            onClick={() => setDeleteZoneId(z.id)}
                            aria-label={t('settings.removeZoneLabel', { zone: z.name })}
                            title={t('settings.removeZoneLabel', { zone: z.name })}
                          >
                            <X className="h-4 w-4" aria-hidden="true" />
                          </Button>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-1 text-xs text-fg-muted">{t('settings.noZones')}</p>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </SettingsSection>

      <DiscoverySources />

      <SettingsSection
        title={t('settings.reconciler')}
        help="reconciler"
        description={t('settings.reconcilerSub')}
        footer={<SaveFooter dirty={intervalDirty} saving={reconcilerSaving} onSave={handleSaveReconciler} />}
      >
        <Field label={t('settings.intervalSeconds')} className="w-40">
          <Input type="number" value={reconcilerInterval} onChange={(e) => setReconcilerInterval(e.target.value)} min={5} />
        </Field>
      </SettingsSection>

      <SettingsSection
        title={t('settings.safeAutoRepair')}
        description={t('settings.safeAutoRepairSub')}
        footer={<SaveFooter dirty={repairDirty} saving={safeAutoRepairSaving} onSave={handleSaveSafeAutoRepair} />}
      >
        <Checkbox
          label={t('settings.safeAutoRepairEnabled')}
          checked={safeAutoRepair}
          disabled={safeAutoRepairSaving}
          onChange={(event) => setSafeAutoRepair(event.target.checked)}
          hint={<span className="max-w-prose">{t('settings.safeAutoRepairHint')}</span>}
        />
      </SettingsSection>

      <SettingsSection
        title={t('settings.tls')}
        description={t('settings.tlsSub')}
        footer={<SaveFooter dirty={acmeDirty} saving={acmeSaving} onSave={handleSaveAcme} />}
      >
        {!savedAcme.email && <Callout tone="warning">{t('settings.acmeEmailMissing')}</Callout>}
        <Field label={t('settings.acmeEmail')} hint={t('settings.acmeEmailHint')} className="max-w-sm">
          <Input type="email" value={acmeEmail} onChange={(e) => setAcmeEmail(e.target.value)} placeholder="you@example.com" autoComplete="email" />
        </Field>
        <Checkbox label={t('settings.acmeStaging')} checked={acmeStaging} onChange={(e) => setAcmeStaging(e.target.checked)} hint={t('settings.acmeStagingHelp')} />
        <div className="max-w-2xl">
          <Callout tone="neutral" title={t('settings.tlsPrivacyTitle')}>{t('settings.tlsPrivacyBody')}</Callout>
        </div>
      </SettingsSection>

      <SettingsSection
        title={t('settings.authentication')}
        footer={<Button onClick={handleChangePassword} loading={passwordLoading} className="max-sm:h-10">{t('settings.changePassword')}</Button>}
      >
        <div className="max-w-sm space-y-3">
          <Field label={t('settings.currentPassword')}><PasswordInput value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} autoComplete="current-password" /></Field>
          <Field label={t('settings.newPassword')}><PasswordInput value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder={t('login.phMin')} autoComplete="new-password" /></Field>
          <Field label={t('settings.confirmNewPassword')}><PasswordInput value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} autoComplete="new-password" /></Field>
        </div>
        {passwordError && <div className="max-w-sm"><Callout tone="danger">{passwordError}</Callout></div>}
      </SettingsSection>

      <SettingsSection
        title={t('settings.adminApiKey')}
        help="admin-api-key"
        description={<Trans i18nKey="settings.adminApiKeySub" components={[<code className="rounded bg-surface-2 px-1 text-fg" />]} />}
      >
        {apiKeyPlaintext && (
          <Callout tone="success" title={t('settings.copyNow')}>
            <code className="mt-1 block break-all font-mono text-xs">{apiKeyPlaintext}</code>
          </Callout>
        )}
        {apiKeyInfo.exists ? (
          <div className="flex flex-col gap-3 rounded-lg border border-border px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0 text-sm">
              <span className="text-fg-muted">{t('settings.activeKey')}</span>{' '}
              <code className="break-all font-mono text-fg">{apiKeyInfo.masked ?? '••••'}</code>
            </div>
            <div className="flex flex-shrink-0 gap-2">
              <Button variant="secondary" size="sm" className={cn('max-sm:flex-1', rowAction)} onClick={() => setConfirmKeyAction('regenerate')}>{t('settings.regenerate')}</Button>
              <Button variant="danger-ghost" size="sm" className={cn('max-sm:flex-1', rowAction)} onClick={() => setConfirmKeyAction('revoke')}>{t('settings.revoke')}</Button>
            </div>
          </div>
        ) : (
          <div>
            <Button onClick={handleGenerateAPIKey} loading={keyBusy} className="max-sm:h-10">{t('settings.generateKey')}</Button>
          </div>
        )}
      </SettingsSection>

      <SettingsSection title={t('settings.system')}>
        <dl className="grid grid-cols-[8rem_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
          <dt className="text-fg-muted">{t('settings.versionLabel')}</dt>
          <dd className="break-all font-mono text-fg">{health?.version || t('settings.unknown')}</dd>
          <dt className="text-fg-muted">{t('settings.statusLabel')}</dt>
          <dd>
            {health ? (
              <span className={cn('inline-flex items-center gap-1.5', health.status === 'ok' ? 'text-success-fg' : 'text-warning-fg')}>
                <span className={cn('h-2 w-2 rounded-full', health.status === 'ok' ? 'bg-success' : 'bg-warning')} aria-hidden="true" />
                {health.status === 'ok' ? t('settings.statusOk') : health.status}
              </span>
            ) : (
              <span className="text-fg-muted">{t('settings.unknown')}</span>
            )}
          </dd>
        </dl>
      </SettingsSection>

      <Modal
        open={showAddProvider}
        onClose={() => setShowAddProvider(false)}
        title={t('settings.addProviderTitle')}
        wide
        footer={provModalStep === 'token' ? (
          <>
            {!provApiToken && <span className="mr-auto text-xs text-fg-muted">{t('settings.tokenNeeded')}</span>}
            <Button variant="secondary" onClick={() => setShowAddProvider(false)}>{t('common.cancel')}</Button>
            <Button onClick={handleTestToken} loading={provTestLoading} disabled={!provApiToken}>{t('common.connect')}</Button>
          </>
        ) : (
          <>
            {selectedZones.size === 0 && <span className="mr-auto text-xs text-fg-muted">{t('settings.zonesNeeded')}</span>}
            <Button variant="secondary" onClick={() => { setProvModalStep('token'); setProvZones([]); }}>{t('common.back')}</Button>
            <Button onClick={handleSaveZones} loading={provSaveLoading} disabled={selectedZones.size === 0}>{t('setup.addZones', { count: selectedZones.size })}</Button>
          </>
        )}
      >
        <div className="space-y-4">
          {provModalStep === 'token' && (
            <>
              <div>
                <span className="mb-1.5 block text-sm font-medium text-fg">{t('setup.provider')}</span>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                  <span className="inline-flex items-center gap-2 rounded-lg border border-accent bg-accent-soft px-3 py-1.5 text-sm font-medium text-fg">
                    <Check className="h-4 w-4 text-accent" aria-hidden="true" />
                    Cloudflare
                  </span>
                  <span className="rounded-full border border-dashed border-border-strong px-2.5 py-0.5 text-xs text-fg-muted">{t('setup.moreSoon')}</span>
                </div>
              </div>
              <Field label={t('setup.apiToken')} help="api-token" hint={<Trans i18nKey="settings.tokenHint" components={[<strong />, <strong />]} />}>
                <PasswordInput value={provApiToken} onChange={(e) => { setProvApiToken(e.target.value); setProvTestError(''); }} onKeyDown={(e) => { if (e.key === 'Enter' && provApiToken) handleTestToken(); }} className="font-mono placeholder:font-sans" placeholder={t('settings.tokenPlaceholder')} />
              </Field>
              <Callout tone="neutral">
                <Trans i18nKey="settings.providerCallout" components={[<a href={CF_TOKEN_URL} target="_blank" rel="noreferrer" className="font-medium text-fg underline" />, <Link to="/help/cloudflare-token" className="font-medium text-fg underline" />]} />
              </Callout>
              {provTestError && <Callout tone="danger">{provTestError}</Callout>}
            </>
          )}
          {provModalStep === 'zones' && (
            <>
              <Callout tone="success">{t('setup.tokenValid', { count: provZones.length })}</Callout>
              {provTestError && <Callout tone="danger">{provTestError}</Callout>}
              <div>
                <span className="mb-2 block text-sm font-medium text-fg">{t('settings.zonesToAdd')}</span>
                <MultiSelect
                  items={provZones.map((z) => ({ id: z.id, label: z.name, meta: `${z.id.slice(0, 8)}…` }))}
                  selected={selectedZones}
                  onChange={setSelectedZones}
                />
              </div>
            </>
          )}
        </div>
      </Modal>

      <ConfirmDialog open={deleteProviderId !== null} onClose={() => setDeleteProviderId(null)} onConfirm={handleDeleteProvider} title={t('settings.deleteProviderTitle')} message={t('settings.deleteProviderMsg')} confirmLabel={t('common.delete')} danger confirmText={providers.find((p) => p.id === deleteProviderId)?.name} />
      <ConfirmDialog open={deleteZoneId !== null && zoneCascadeDomains === null} onClose={() => setDeleteZoneId(null)} onConfirm={handleDeleteZone} title={t('settings.removeZoneTitle')} message={t('settings.removeZoneMsg')} confirmLabel={t('common.remove')} danger />
      <ConfirmDialog open={zoneCascadeDomains !== null} onClose={() => { setZoneCascadeDomains(null); setDeleteZoneId(null); }} onConfirm={handleCascadeDeleteZone} title={t('common.cascadeTitle')} message={`${t('common.cascadeMessage')} ${(zoneCascadeDomains ?? []).join(', ')}`} confirmLabel={t('common.cascadeConfirm')} danger />
      <ConfirmDialog
        open={confirmKeyAction === 'regenerate'}
        onClose={() => setConfirmKeyAction(null)}
        onConfirm={handleGenerateAPIKey}
        title={t('settings.regenerateTitle')}
        message={t('settings.regenerateMsg')}
        confirmLabel={t('settings.regenerate')}
        loading={keyBusy}
        danger
      />
      <ConfirmDialog
        open={confirmKeyAction === 'revoke'}
        onClose={() => setConfirmKeyAction(null)}
        onConfirm={handleRevokeAPIKey}
        title={t('settings.revokeTitle')}
        message={t('settings.revokeMsg')}
        confirmLabel={t('settings.revoke')}
        loading={keyBusy}
        danger
      />
    </div>
  );
}
