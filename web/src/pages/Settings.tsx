import { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation, Trans } from 'react-i18next';
import { Check, Moon, Pencil, Plus, Sun, Trash2, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { LANGUAGES } from '../lib/i18n';
import { cn } from '../lib/cn';
import type { Provider, Zone, Setting } from '../lib/types';
import type { HealthResponse, ProviderZoneCandidate, TestProviderZone } from '../lib/api';
import Modal from '../components/Modal';
import ConfirmDialog from '../components/ConfirmDialog';
import Button from '../components/Button';
import Callout from '../components/Callout';
import { Checkbox, Field, Input, PasswordInput, Select } from '../components/Field';
import MultiSelect from '../components/MultiSelect';
import DiscoverySources from '../components/DiscoverySources';
import SettingsSection, { FieldError, SaveFooter } from '../components/SettingsSection';
import NotificationSettings from '../components/NotificationSettings';
import { CommandBlock } from '../components/CommandBlock';
import { useToast, errMessage } from '../components/toast-context';
import { useUIVariant, UI_VARIANTS } from '../lib/ui-variant-context';
import { useTheme, type Theme } from '../lib/theme-context';

const CF_TOKEN_URL = 'https://dash.cloudflare.com/?to=/:account/api-tokens';

// Let's Encrypt staging directory — issued certs are untrusted, but issuance
// does not count against production rate limits (#76).
const LE_STAGING_URL = 'https://acme-staging-v02.api.letsencrypt.org/directory';

// Row actions are 32px on desktop and grow to 40px touch targets on phones.
const rowAction = 'max-sm:h-10';

// Mirrors the server's acme_email rule closely enough to catch typos before
// saving; the server has the final word.
const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;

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
  // Zones that block a provider delete (known locally or from the 409).
  const [providerBlockingZones, setProviderBlockingZones] = useState<{ name: string; zones: string[] } | null>(null);

  // Edit provider (rename / rotate token) and add-zones modals.
  const [editProvider, setEditProvider] = useState<Provider | null>(null);
  const [editName, setEditName] = useState('');
  const [editToken, setEditToken] = useState('');
  const [editErrors, setEditErrors] = useState<{ name?: string; token?: string }>({});
  const [editSaving, setEditSaving] = useState(false);
  const [zonesProvider, setZonesProvider] = useState<Provider | null>(null);
  const [zoneCandidates, setZoneCandidates] = useState<ProviderZoneCandidate[] | null>(null);
  const [zoneCandidatesError, setZoneCandidatesError] = useState('');
  const [zonePick, setZonePick] = useState<Set<string>>(new Set());
  const [zonesSaving, setZonesSaving] = useState(false);
  const [deleteZoneId, setDeleteZoneId] = useState<string | null>(null);
  const [zoneCascadeDomains, setZoneCascadeDomains] = useState<string[] | null>(null);

  // Server settings: the edited value next to the last saved one, so each
  // section knows whether its Save has anything to do.
  const [reconcilerInterval, setReconcilerInterval] = useState('');
  const [savedInterval, setSavedInterval] = useState('');
  const [reconcilerSaving, setReconcilerSaving] = useState(false);
  const [intervalError, setIntervalError] = useState('');
  const [safeAutoRepair, setSafeAutoRepair] = useState(true);
  const [savedSafeAutoRepair, setSavedSafeAutoRepair] = useState(true);
  const [safeAutoRepairSaving, setSafeAutoRepairSaving] = useState(false);

  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeStaging, setAcmeStaging] = useState(false);
  const [savedAcme, setSavedAcme] = useState({ email: '', staging: false });
  const [acmeSaving, setAcmeSaving] = useState(false);
  const [acmeEmailError, setAcmeEmailError] = useState('');

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [passwordLoading, setPasswordLoading] = useState(false);
  const [passwordChanged, setPasswordChanged] = useState(false);
  const [confirmLogoutAll, setConfirmLogoutAll] = useState(false);
  const [logoutAllBusy, setLogoutAllBusy] = useState(false);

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

  // A provider with zones cannot be deleted (the API answers 409); say so
  // up front with the zone names instead of offering a delete that fails.
  function requestDeleteProvider(p: Provider) {
    const names = zones.filter((z) => z.provider_id === p.id).map((z) => z.name);
    if (names.length > 0) setProviderBlockingZones({ name: p.name, zones: names });
    else setDeleteProviderId(p.id);
  }

  async function handleDeleteProvider() {
    if (!deleteProviderId) return;
    try { await api.deleteProvider(deleteProviderId); toast.success(t('settings.providerDeleted')); setDeleteProviderId(null); fetchData(); }
    catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const data = err.data as { zones?: string[] } | undefined;
        const name = providers.find((p) => p.id === deleteProviderId)?.name ?? '';
        setDeleteProviderId(null);
        setProviderBlockingZones({ name, zones: data?.zones ?? [] });
        fetchData();
      } else {
        toast.error(errMessage(err, t('settings.providerDeleteFailed')));
      }
    }
  }

  function openEditProvider(p: Provider) {
    setEditProvider(p); setEditName(p.name); setEditToken(''); setEditErrors({});
  }

  // A new token is tested against the provider before anything is saved, so a
  // typo never replaces a working token.
  async function handleSaveProvider() {
    if (!editProvider) return;
    const name = editName.trim();
    if (!name) { setEditErrors({ name: t('settings.providerNameRequired') }); return; }
    setEditErrors({});
    setEditSaving(true);
    try {
      const data: { name?: string; config?: unknown } = {};
      if (name !== editProvider.name) data.name = name;
      if (editToken.trim()) {
        const config = { api_token: editToken.trim() };
        const res = await api.testExistingProvider(editProvider.id, config);
        if (!res.valid) { setEditErrors({ token: t('settings.tokenRejected', { message: res.message }) }); return; }
        data.config = config;
      }
      if (data.name !== undefined || data.config !== undefined) {
        await api.renameOrRotateProvider(editProvider.id, data);
        toast.success(data.config ? t('settings.providerTokenRotated') : t('settings.providerSaved'));
        fetchData();
      }
      setEditProvider(null);
    } catch (err) {
      const field = err instanceof ApiError ? (err.data as { field?: string } | undefined)?.field : undefined;
      if (field === 'name') setEditErrors({ name: errMessage(err) });
      else if (field === 'config') setEditErrors({ token: errMessage(err) });
      else toast.error(errMessage(err, t('settings.saveFailedGeneric')));
    } finally {
      setEditSaving(false);
    }
  }

  async function openAddZones(p: Provider) {
    setZonesProvider(p); setZoneCandidates(null); setZoneCandidatesError(''); setZonePick(new Set());
    try {
      const res = await api.testExistingProvider(p.id);
      if (!res.valid) { setZoneCandidatesError(t('settings.tokenRejected', { message: res.message })); return; }
      if (!res.zones) { setZoneCandidatesError(res.message); return; }
      setZoneCandidates(res.zones);
    } catch (err) {
      setZoneCandidatesError(errMessage(err, t('setup.connFailed')));
    }
  }

  async function handleAddZones() {
    if (!zonesProvider || !zoneCandidates || zonePick.size === 0) return;
    setZonesSaving(true);
    try {
      const picked = zoneCandidates.filter((z) => zonePick.has(z.id)).map((z) => ({ external_id: z.id, name: z.name }));
      await api.createZonesBatch({ provider_id: zonesProvider.id, zones: picked });
      toast.success(t('setup.zonesAdded', { count: picked.length }));
      setZonesProvider(null);
      fetchData();
    } catch (err) {
      setZoneCandidatesError(errMessage(err, t('setup.saveFailed')));
    } finally {
      setZonesSaving(false);
    }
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
    const n = Number(reconcilerInterval.trim());
    if (!Number.isInteger(n) || n < 5 || n > 86400) { setIntervalError(t('settings.intervalInvalid')); return; }
    setIntervalError('');
    setReconcilerSaving(true);
    try {
      await api.updateSetting('reconciler_interval', String(n));
      setReconcilerInterval(String(n)); setSavedInterval(String(n));
      toast.success(t('settings.intervalSaved'));
    }
    catch (err) {
      if (err instanceof ApiError && err.status === 400) setIntervalError(errMessage(err));
      else toast.error(errMessage(err, t('settings.saveFailedGeneric')));
    }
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
    const email = acmeEmail.trim();
    if (email && !EMAIL_RE.test(email)) { setAcmeEmailError(t('settings.acmeEmailInvalid')); return; }
    setAcmeEmailError('');
    setAcmeSaving(true);
    try {
      try {
        await api.updateSetting('acme_email', email);
      } catch (err) {
        if (err instanceof ApiError && err.status === 400) { setAcmeEmailError(t('settings.acmeEmailInvalid')); return; }
        throw err;
      }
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
    setPasswordChanged(false);
    try {
      await api.changePassword(currentPassword, newPassword);
      setPasswordChanged(true);
      setCurrentPassword(''); setNewPassword(''); setConfirmPassword('');
    } catch (err) {
      setPasswordError(errMessage(err, t('settings.pwFailed')));
    } finally {
      setPasswordLoading(false);
    }
  }

  async function handleLogoutAll() {
    setLogoutAllBusy(true);
    try {
      await api.logoutAll();
      // This session ended too: reload into the login screen.
      window.location.assign('/');
    } catch (err) {
      toast.error(errMessage(err, t('settings.signOutEverywhereFailed')));
      setLogoutAllBusy(false);
      setConfirmLogoutAll(false);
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
                    <div className="flex flex-shrink-0 items-center gap-1">
                      <Button variant="ghost" size="sm" className={rowAction} onClick={() => openAddZones(p)} title={t('settings.addZones')}>
                        <Plus className="h-4 w-4" aria-hidden="true" />
                        <span className="max-sm:sr-only">{t('settings.addZones')}</span>
                      </Button>
                      <Button variant="ghost" size="sm" className={rowAction} onClick={() => openEditProvider(p)} title={t('settings.editProvider')}>
                        <Pencil className="h-4 w-4" aria-hidden="true" />
                        <span className="max-sm:sr-only">{t('settings.editProvider')}</span>
                      </Button>
                      <Button variant="danger-ghost" size="sm" className={rowAction} onClick={() => requestDeleteProvider(p)} title={t('common.delete')}>
                        <Trash2 className="h-4 w-4" aria-hidden="true" />
                        <span className="max-sm:sr-only">{t('common.delete')}</span>
                      </Button>
                    </div>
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
        <Field label={t('settings.intervalSeconds')} htmlFor="reconciler-interval" className="max-w-xs">
          <Input
            id="reconciler-interval"
            type="number"
            inputMode="numeric"
            className="w-40"
            value={reconcilerInterval}
            onChange={(e) => { setReconcilerInterval(e.target.value); setIntervalError(''); }}
            min={5}
            max={86400}
            aria-invalid={!!intervalError}
            aria-describedby={intervalError ? 'reconciler-interval-error' : undefined}
          />
          <FieldError id="reconciler-interval-error">{intervalError}</FieldError>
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
        <Field label={t('settings.acmeEmail')} htmlFor="acme-email" hint={acmeEmailError ? undefined : t('settings.acmeEmailHint')} className="max-w-sm">
          <Input
            id="acme-email"
            type="email"
            value={acmeEmail}
            onChange={(e) => { setAcmeEmail(e.target.value); setAcmeEmailError(''); }}
            onBlur={() => { const v = acmeEmail.trim(); setAcmeEmailError(v && !EMAIL_RE.test(v) ? t('settings.acmeEmailInvalid') : ''); }}
            placeholder="you@example.com"
            autoComplete="email"
            aria-invalid={!!acmeEmailError}
            aria-describedby={acmeEmailError ? 'acme-email-error' : undefined}
          />
          <FieldError id="acme-email-error">{acmeEmailError}</FieldError>
        </Field>
        <Checkbox label={t('settings.acmeStaging')} checked={acmeStaging} onChange={(e) => setAcmeStaging(e.target.checked)} hint={t('settings.acmeStagingHelp')} />
        <div className="max-w-2xl">
          <Callout tone="neutral" title={t('settings.tlsPrivacyTitle')}>{t('settings.tlsPrivacyBody')}</Callout>
        </div>
      </SettingsSection>

      <NotificationSettings />

      <SettingsSection
        title={t('settings.authentication')}
        footer={(
          <>
            <Button variant="danger-ghost" onClick={() => setConfirmLogoutAll(true)} className="mr-auto max-sm:h-10">{t('settings.signOutEverywhere')}</Button>
            <Button onClick={handleChangePassword} loading={passwordLoading} className="max-sm:h-10">{t('settings.changePassword')}</Button>
          </>
        )}
      >
        <div className="max-w-sm space-y-3">
          <Field label={t('settings.currentPassword')}><PasswordInput value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} autoComplete="current-password" /></Field>
          <Field label={t('settings.newPassword')}><PasswordInput value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder={t('login.phMin')} autoComplete="new-password" /></Field>
          <Field label={t('settings.confirmNewPassword')}><PasswordInput value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} autoComplete="new-password" /></Field>
        </div>
        {passwordError && <div className="max-w-sm"><Callout tone="danger">{passwordError}</Callout></div>}
        {passwordChanged && <div className="max-w-sm"><Callout tone="success">{t('settings.pwUpdated')}</Callout></div>}
      </SettingsSection>

      <SettingsSection
        title={t('settings.adminApiKey')}
        help="admin-api-key"
        description={<Trans i18nKey="settings.adminApiKeySub" components={[<code className="rounded bg-surface-2 px-1 text-fg" />]} />}
      >
        {apiKeyPlaintext && <CommandBlock text={apiKeyPlaintext} label={t('settings.copyNow')} />}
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

      <Modal
        open={editProvider !== null}
        onClose={() => setEditProvider(null)}
        title={t('settings.editProviderTitle')}
        footer={(
          <>
            <Button variant="secondary" onClick={() => setEditProvider(null)}>{t('common.cancel')}</Button>
            <Button onClick={handleSaveProvider} loading={editSaving} disabled={!editName.trim() || (editName.trim() === editProvider?.name && !editToken.trim())}>{t('common.save')}</Button>
          </>
        )}
      >
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); handleSaveProvider(); }}>
          <Field label={t('common.name')} htmlFor="provider-name">
            <Input id="provider-name" value={editName} onChange={(e) => { setEditName(e.target.value); setEditErrors((p) => ({ ...p, name: undefined })); }} aria-invalid={!!editErrors.name} />
            <FieldError>{editErrors.name}</FieldError>
          </Field>
          <Field label={t('settings.newToken')} htmlFor="provider-token" help="api-token" hint={editErrors.token ? undefined : t('settings.newTokenHint')}>
            <PasswordInput id="provider-token" value={editToken} onChange={(e) => { setEditToken(e.target.value); setEditErrors((p) => ({ ...p, token: undefined })); }} className="font-mono placeholder:font-sans" placeholder={t('settings.newTokenPlaceholder')} autoComplete="off" aria-invalid={!!editErrors.token} />
            <FieldError>{editErrors.token}</FieldError>
          </Field>
          <button type="submit" hidden />
        </form>
      </Modal>

      <Modal
        open={zonesProvider !== null}
        onClose={() => setZonesProvider(null)}
        title={t('settings.addZonesTitle', { name: zonesProvider?.name ?? '' })}
        footer={(
          <>
            <Button variant="secondary" onClick={() => setZonesProvider(null)}>{t('common.cancel')}</Button>
            <Button onClick={handleAddZones} loading={zonesSaving} disabled={zonePick.size === 0}>{t('setup.addZones', { count: zonePick.size })}</Button>
          </>
        )}
      >
        <div className="space-y-3">
          {zoneCandidatesError && <Callout tone="danger">{zoneCandidatesError}</Callout>}
          {!zoneCandidates && !zoneCandidatesError && <p className="text-sm text-fg-muted">{t('settings.zonesLoading')}</p>}
          {zoneCandidates && (
            zoneCandidates.every((z) => z.added) ? (
              <p className="text-sm text-fg-muted">{t('settings.allZonesAdded')}</p>
            ) : (
              <ul className="max-h-72 space-y-0.5 overflow-y-auto">
                {zoneCandidates.map((z) => (
                  <li key={z.id}>
                    <Checkbox
                      label={<span className="flex items-center gap-2">{z.name}{z.added && <span className="rounded border border-border px-1.5 text-xs text-fg-faint">{t('settings.zoneAlreadyAdded')}</span>}</span>}
                      checked={z.added || zonePick.has(z.id)}
                      disabled={z.added}
                      onChange={(e) => setZonePick((prev) => { const next = new Set(prev); if (e.target.checked) next.add(z.id); else next.delete(z.id); return next; })}
                    />
                  </li>
                ))}
              </ul>
            )
          )}
        </div>
      </Modal>

      <Modal
        open={providerBlockingZones !== null}
        onClose={() => setProviderBlockingZones(null)}
        title={t('settings.providerHasZonesTitle')}
        footer={<Button onClick={() => setProviderBlockingZones(null)}>{t('common.close')}</Button>}
      >
        <p className="text-sm text-fg-muted">{t('settings.providerHasZonesMsg', { name: providerBlockingZones?.name ?? '', count: providerBlockingZones?.zones.length ?? 0 })}</p>
        <ul className="mt-3 list-disc space-y-0.5 pl-5 font-mono text-sm text-fg">
          {(providerBlockingZones?.zones ?? []).map((z) => <li key={z}>{z}</li>)}
        </ul>
      </Modal>

      <ConfirmDialog
        open={confirmLogoutAll}
        onClose={() => setConfirmLogoutAll(false)}
        onConfirm={handleLogoutAll}
        title={t('settings.signOutEverywhereTitle')}
        message={t('settings.signOutEverywhereMsg')}
        confirmLabel={t('settings.signOutEverywhere')}
        loading={logoutAllBusy}
        danger
      />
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
