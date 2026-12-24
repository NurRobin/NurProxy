import { useState, useEffect, useCallback, useMemo, useRef, type MouseEvent as ReactMouseEvent, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useTranslation, Trans } from 'react-i18next';
import { AlertTriangle, Check, CheckCircle2, Moon, Pencil, Plus, Sun, Trash2, X, XCircle } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { LANGUAGES, changeLanguage } from '../lib/i18n';
import { cn } from '../lib/cn';
import type { Provider, Zone, Setting } from '../lib/types';
import type { DNSCleanup, HealthResponse, ProviderZoneCandidate, SystemInfo, TestProviderZone } from '../lib/api';
import Modal from '../components/Modal';
import ConfirmDialog from '../components/ConfirmDialog';
import Button from '../components/Button';
import Callout from '../components/Callout';
import LoadError from '../components/LoadError';
import { Checkbox, Field, Input, PasswordInput, Select } from '../components/Field';
import MultiSelect from '../components/MultiSelect';
import DiscoverySources from '../components/DiscoverySources';
import TunnelAccesses from '../components/TunnelAccesses';
import SettingsSection, { FieldError, SaveFooter } from '../components/SettingsSection';
import AgentUrlSection from '../components/AgentUrlSection';
import NotificationSettings from '../components/NotificationSettings';
import ApiKeys from '../components/ApiKeys';
import { CommandBlock } from '../components/CommandBlock';
import { useToast } from '../components/toast-context';
import { useUIVariant, UI_VARIANTS } from '../lib/ui-variant-context';
import { useTheme, type Theme } from '../lib/theme-context';
import { caProblem, clockTime, dnsCleanupFailures, notifyFailure, refreshAttention, useAttention } from '../lib/attention';
import { AuditRetentionSection, SessionSection, SyncSection } from '../components/TimingSettings';
import { ErrorPageSettings } from '../components/ErrorPageSettings';
import DnsCleanupDetails from '../components/DnsCleanupDetails';
import { serverErrorText } from '../lib/server-errors';
import { useUnsavedGuard } from '../lib/useUnsavedGuard';
import { addProviderWithZones, buildConfig, configChanged, initialValues, keptCount, keptZones, missingField, parseZoneNames, type ConfigValues, type KeptZones, type PendingProvider, type ProviderType } from '../lib/provider-form';
import { ManualZonesInput, ProviderConfigFields, ProviderPermissions, ProviderTypePicker } from '../components/ProviderConfigForm';

// Let's Encrypt staging directory — issued certs are untrusted, but issuance
// does not count against production rate limits (#76).
const LE_STAGING_URL = 'https://acme-staging-v02.api.letsencrypt.org/directory';

// Row actions are 32px on desktop and grow to 40px touch targets on phones.
const rowAction = 'max-sm:h-10';

// Mirrors the server's acme_email rule closely enough to catch typos before
// saving; the server has the final word.
const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;

// The page's sections in reading order, grouped as the nav shows them. The ids
// are the deep-link anchors (/settings#api-key).
const NAV_GROUPS: { id: string; label: string; sections: { id: string; title: string }[] }[] = [
  { id: 'look', label: 'settings.groupAppearance', sections: [{ id: 'appearance', title: 'settings.appearance' }] },
  { id: 'connections', label: 'settings.groupConnections', sections: [{ id: 'providers', title: 'settings.dnsProviders' }, { id: 'tunnels', title: 'tunnelAccess.title' }, { id: 'discovery', title: 'discovery.sectionTitle' }, { id: 'agent-url', title: 'settings.agentUrl.title' }] },
  { id: 'certs', label: 'settings.groupCertsAlerts', sections: [{ id: 'tls', title: 'settings.tls' }, { id: 'notifications', title: 'settings.notifTitle' }] },
  { id: 'security', label: 'settings.groupSecurity', sections: [{ id: 'password', title: 'settings.passwordTitle' }, { id: 'sessions', title: 'settings.sessions' }, { id: 'api-key', title: 'settings.adminApiKey' }] },
  { id: 'sys', label: 'settings.groupSystem', sections: [{ id: 'error-page', title: 'settings.errorPage.title' }, { id: 'sync', title: 'settings.reconciler' }, { id: 'audit-retention', title: 'settings.auditRetention.title' }, { id: 'repair', title: 'settings.safeAutoRepair' }, { id: 'system', title: 'settings.system' }] },
];
const SECTION_IDS = NAV_GROUPS.flatMap((g) => g.sections.map((s) => s.id));

function scrollToSection(id: string, smooth = true) {
  const el = document.getElementById(id);
  if (!el) return;
  el.scrollIntoView({ behavior: smooth ? 'smooth' : 'auto', block: 'start' });
  history.replaceState(history.state, '', `#${id}`);
}

/** One health check from /health as a localized line. */
function healthLine(t: ReturnType<typeof useTranslation>['t'], key: string, value: string, health: HealthResponse | null): { label: string; ok: boolean; text: string } {
  const known = ['database', 'acme_ca', 'agent_dns_cleanup', 'domain_dns_cleanup', 'notifications'].includes(key);
  const label = known ? t(`settings.check.${key}`) : key;
  if (value === 'ok') return { label, ok: true, text: t('settings.statusOk') };
  // The label already says "CA"; the line carries since + cause only.
  if (key === 'acme_ca') return { label, ok: false, text: caProblem(t, health)?.detail || t('settings.statusFailing') };
  if (key === 'database') return { label, ok: false, text: t('settings.checkDbDown') };
  if (key === 'notifications') {
    const since = health?.since?.notifications;
    return { label, ok: false, text: [t('settings.notifDelivery.failed'), since ? t('banner.since', { time: clockTime(since) }) : ''].filter(Boolean).join(' · ') };
  }
  const nums = value.match(/\d+/g)?.map(Number) ?? [];
  if (key.endsWith('_dns_cleanup') && nums.length > 0) {
    if (value.startsWith('ok')) return { label, ok: true, text: t('settings.checkCleanupQueued', { count: nums[0] }) };
    return { label, ok: false, text: t('settings.checkCleanupFailing', { count: nums[0], failing: nums[1] ?? 0 }) };
  }
  return { label, ok: false, text: value };
}

export default function Settings() {
  const toast = useToast();
  const { t, i18n } = useTranslation();
  const location = useLocation();
  const { variant, setVariant } = useUIVariant();
  const { theme, setTheme } = useTheme();
  const [providers, setProviders] = useState<Provider[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [providersError, setProvidersError] = useState<unknown>(null);
  const [settingsError, setSettingsError] = useState<unknown>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState(false);
  const [healthChecking, setHealthChecking] = useState(false);
  const [loading, setLoading] = useState(true);
  const [activeSection, setActiveSection] = useState(SECTION_IDS[0]);

  // Add provider modal. Its form comes from the provider type's description.
  const [providerTypes, setProviderTypes] = useState<ProviderType[]>([]);
  const [providerTypesError, setProviderTypesError] = useState<unknown>(null);
  const [showAddProvider, setShowAddProvider] = useState(false);
  const [provTypeId, setProvTypeId] = useState('');
  const [provValues, setProvValues] = useState<ConfigValues>({});
  const [provFieldError, setProvFieldError] = useState<{ key: string; message: string } | null>(null);
  const [provZoneText, setProvZoneText] = useState('');
  const [provTestLoading, setProvTestLoading] = useState(false);
  const [provTestError, setProvTestError] = useState('');
  const [provZones, setProvZones] = useState<TestProviderZone[]>([]);
  const [selectedZones, setSelectedZones] = useState<Set<string>>(new Set());
  const [provSaveLoading, setProvSaveLoading] = useState(false);
  // A provider stored by a failed attempt that could not be removed again.
  const provPending = useRef<PendingProvider | null>(null);
  const [provModalStep, setProvModalStep] = useState<'token' | 'zones'>('token');
  // Optional; prefilled from the first zone so two accounts don't both read "cloudflare".
  const [provName, setProvName] = useState('');
  const provType = providerTypes.find((p) => p.id === provTypeId) ?? providerTypes[0];
  const provManual = !!provType && !provType.lists_zones;
  const provManualZones = parseZoneNames(provZoneText);

  const [deleteProviderId, setDeleteProviderId] = useState<string | null>(null);
  // A provider that still has zones: each zone with how many domains use it.
  const [providerWithZones, setProviderWithZones] = useState<{ id: string; name: string; zones: { name: string; domains: number }[] } | null>(null);
  const [providerZonesBusy, setProviderZonesBusy] = useState(false);
  const [providerZonesTyped, setProviderZonesTyped] = useState('');

  // Edit provider (rename / change settings) and add-zones modals.
  const [editProvider, setEditProvider] = useState<Provider | null>(null);
  const [editName, setEditName] = useState('');
  const [editValues, setEditValues] = useState<ConfigValues>({});
  // The stored non-secret settings; null while they load.
  const [editStored, setEditStored] = useState<Record<string, unknown> | null>(null);
  const [editErrors, setEditErrors] = useState<{ name?: string; config?: string; field?: { key: string; message: string } }>({});
  const [editSaving, setEditSaving] = useState(false);
  const [zonesProvider, setZonesProvider] = useState<Provider | null>(null);
  const [zoneCandidates, setZoneCandidates] = useState<ProviderZoneCandidate[] | null>(null);
  const [zoneCandidatesError, setZoneCandidatesError] = useState('');
  const [zonePick, setZonePick] = useState<Set<string>>(new Set());
  const [zoneText, setZoneText] = useState('');
  const [zonesSaving, setZonesSaving] = useState(false);
  const [deleteZoneId, setDeleteZoneId] = useState<string | null>(null);
  const [zoneCascadeDomains, setZoneCascadeDomains] = useState<string[] | null>(null);

  // Server settings: the edited value next to the last saved one, so each
  // section knows whether its Save has anything to do.
  // GET /settings as key → value, for the sections that keep their own form state.
  const [stored, setStored] = useState<Record<string, string>>({});
  const [syncDirty, setSyncDirty] = useState(false);
  const [sessionDirty, setSessionDirty] = useState(false);
  const [retentionDirty, setRetentionDirty] = useState(false);
  const [errorPageDirty, setErrorPageDirty] = useState(false);
  const [agentUrlDirty, setAgentUrlDirty] = useState(false);
  const mergeStored = useCallback((changed: Record<string, string>) => setStored((prev) => ({ ...prev, ...changed })), []);
  // The old DNS records still queued for deletion; null when unknown (older orchestrator, load failed).
  const [cleanups, setCleanups] = useState<DNSCleanup[] | null>(null);
  const [safeAutoRepair, setSafeAutoRepair] = useState(true);
  const [savedSafeAutoRepair, setSavedSafeAutoRepair] = useState(true);
  const [safeAutoRepairSaving, setSafeAutoRepairSaving] = useState(false);
  const [mcpEnabled, setMcpEnabled] = useState(false);
  const [mcpSaving, setMcpSaving] = useState(false);

  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeStaging, setAcmeStaging] = useState(false);
  const [savedAcme, setSavedAcme] = useState({ email: '', staging: false });
  const [acmeSaving, setAcmeSaving] = useState(false);
  const [acmeEmailError, setAcmeEmailError] = useState('');
  // Staging certificates still in use after switching to production.
  const [stagingCerts, setStagingCerts] = useState(0);
  const [reissuing, setReissuing] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [passwordLoading, setPasswordLoading] = useState(false);
  const [passwordChanged, setPasswordChanged] = useState(false);
  const [confirmLogoutAll, setConfirmLogoutAll] = useState(false);
  const [logoutAllBusy, setLogoutAllBusy] = useState(false);

  const [apiKeyCount, setApiKeyCount] = useState<number | null>(null);
  const [system, setSystem] = useState<SystemInfo | null>(null);

  const [notifDirty, setNotifDirty] = useState(false);
  // Failover timings only matter once a domain has a backup server.
  const hasBackups = useAttention().domains.some((d) => (d.backup_server_ids?.length ?? 0) > 0);

  const loadProviders = useCallback(async () => {
    try {
      const [p, z] = await Promise.all([api.listProviders(), api.listAllZones()]);
      setProviders(p); setZones(z); setProvidersError(null);
      // The types only shape the forms; the list above still shows without them.
      api.listProviderTypes().then((types) => { setProviderTypes(types); setProviderTypesError(null); }).catch(setProviderTypesError);
    } catch (err) {
      setProvidersError(err);
    }
  }, []);

  const loadSettings = useCallback(async () => {
    try {
      const s = await api.getSettings();
      const value = (key: string) => s.find((st: Setting) => st.key === key)?.value;
      setStored(Object.fromEntries(s.map((st: Setting) => [st.key, st.value])));
      const repair = value('safe_auto_repair') !== 'false';
      setSafeAutoRepair(repair); setSavedSafeAutoRepair(repair);
      setMcpEnabled(value('mcp_enabled') === 'true');
      const email = value('acme_email') ?? '';
      const staging = value('acme_directory') === LE_STAGING_URL;
      setAcmeEmail(email); setAcmeStaging(staging); setSavedAcme({ email, staging });
      setSettingsError(null);
    } catch (err) {
      setSettingsError(err);
    }
  }, []);

  const loadHealth = useCallback(async () => {
    setHealthChecking(true);
    try { setHealth(await api.health()); setHealthError(false); }
    catch { setHealthError(true); }
    finally { setHealthChecking(false); }
  }, []);

  const loadSystem = useCallback(async () => {
    try { setSystem(await api.systemInfo()); } catch { /* the backup command falls back to a placeholder */ }
  }, []);

  useEffect(() => {
    Promise.allSettled([loadProviders(), loadSettings(), loadHealth(), loadSystem()]).finally(() => setLoading(false));
  }, [loadProviders, loadSettings, loadHealth, loadSystem]);

  // The error cards say "retrying": while any part failed to load, ask again
  // every few seconds so the page recovers by itself after an outage.
  const anyLoadFailed = !!settingsError || !!providersError || healthError;
  useEffect(() => {
    if (loading || !anyLoadFailed) return;
    const timer = window.setInterval(() => {
      if (settingsError) void loadSettings();
      if (providersError) void loadProviders();
      if (healthError) void loadHealth();
      if (!system) void loadSystem();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [loading, anyLoadFailed, settingsError, providersError, healthError, system, loadSettings, loadProviders, loadHealth, loadSystem]);

  // Deep links: /settings#tls scrolls to that section once the page is there.
  useEffect(() => {
    if (loading) return;
    const id = decodeURIComponent(location.hash.slice(1));
    if (!id) return;
    // Once more after the cards that load their own data have grown.
    const timers = [0, 600].map((ms) => setTimeout(() => scrollToSection(id, false), ms));
    return () => timers.forEach(clearTimeout);
  }, [loading, location.hash]);

  // The nav marks the last section whose top has passed the upper third of
  // the viewport; at the very bottom of the page, the last section.
  useEffect(() => {
    if (loading) return;
    const update = () => {
      const els = SECTION_IDS.map((id) => document.getElementById(id)).filter((el): el is HTMLElement => !!el);
      const last = els[els.length - 1];
      if (!last) return;
      const atBottom = last.getBoundingClientRect().bottom <= window.innerHeight + 2;
      const line = window.innerHeight * 0.3;
      const current = atBottom ? last : [...els].reverse().find((el) => el.getBoundingClientRect().top <= line) ?? els[0];
      setActiveSection(current.id);
    };
    update();
    // Capture phase: shells may scroll an inner container instead of the window.
    window.addEventListener('scroll', update, { passive: true, capture: true });
    return () => window.removeEventListener('scroll', update, { capture: true });
  }, [loading]);

  // Which records hang is only worth a request while /health says some fail.
  const cleanupFailing = dnsCleanupFailures(health);
  useEffect(() => {
    if (cleanupFailing === 0) { setCleanups(null); return; }
    let cancelled = false;
    api.listDNSCleanups()
      .then((res) => { if (!cancelled) setCleanups(Array.isArray(res.cleanups) ? res.cleanups : null); })
      .catch(() => { if (!cancelled) setCleanups(null); });
    return () => { cancelled = true; };
  }, [cleanupFailing]);
  const repairDirty = safeAutoRepair !== savedSafeAutoRepair;
  const acmeDirty = acmeEmail.trim() !== savedAcme.email || acmeStaging !== savedAcme.staging;
  const passwordDirty = !!(currentPassword || newPassword || confirmPassword);
  const guard = useUnsavedGuard(syncDirty || sessionDirty || retentionDirty || errorPageDirty || agentUrlDirty || repairDirty || acmeDirty || passwordDirty || notifDirty);

  function resetProviderModal(typeId = provType?.id ?? '') {
    const type = providerTypes.find((p) => p.id === typeId);
    setProvTypeId(typeId); setProvValues(type ? initialValues(type) : {}); setProvFieldError(null); setProvZoneText('');
    setProvTestLoading(false); setProvTestError('');
    setProvZones([]); setSelectedZones(new Set()); setProvSaveLoading(false); setProvModalStep('token'); setProvName('');
  }

  async function handleTestToken() {
    if (!provType) return;
    const missing = missingField(provType, provValues);
    if (missing) { setProvFieldError({ key: missing.key, message: t('providerForm.required') }); return; }
    setProvTestLoading(true);
    setProvTestError('');
    try {
      const result = await api.testProvider({ type: provType.id, config: buildConfig(provType, provValues) });
      if (!result.valid) { setProvTestError(serverErrorText(t, result.message)); return; }
      if (!provType.lists_zones || result.lists_zones === false) {
        setProvModalStep('zones');
      } else if (result.zones && result.zones.length > 0) {
        setProvZones(result.zones);
        setSelectedZones(new Set(result.zones.map((z) => z.id)));
        setProvName((prev) => prev || result.zones![0].name);
        setProvModalStep('zones');
      } else {
        setProvTestError(t('settings.tokenNoZones'));
      }
    } catch (err) {
      setProvTestError(serverErrorText(t, err, t('setup.connFailed')));
    } finally {
      setProvTestLoading(false);
    }
  }

  // Zones to add in the second step: the ones picked from the provider's list,
  // or the names typed in for a provider that cannot list them.
  const provChosenZones = provManual
    ? provManualZones.zones.map((name) => ({ external_id: name, name }))
    : provZones.filter((z) => selectedZones.has(z.id)).map((z) => ({ external_id: z.id, name: z.name }));
  const provZonesReady = provChosenZones.length > 0 && (!provManual || provManualZones.invalid.length === 0);

  const keptText = (kept: KeptZones[]) => kept.map((k) => t('setup.zonesKept', { provider: k.provider, zones: k.zones.join(', ') })).join(' ');

  async function handleSaveZones() {
    if (!provType || !provZonesReady) return;
    setProvSaveLoading(true);
    try {
      const name = provName.trim() || provChosenZones[0]?.name || provType.id;
      const provider = await addProviderWithZones(api, provPending, {
        type: provType.id, name, config: buildConfig(provType, provValues), zones: provChosenZones,
      });
      const kept = keptText(provider.kept);
      if (provider.id === null) {
        setProvTestError(`${t('settings.providerNotNeeded')} ${kept}`);
        return;
      }
      toast.success(t('settings.providerAdded', { name: provider.name || name, count: provChosenZones.length - keptCount(provider.kept) }));
      if (kept) toast.push(kept, 'info');
      setShowAddProvider(false);
      resetProviderModal();
      loadProviders();
    } catch (err) {
      setProvTestError(serverErrorText(t, err, t('setup.saveFailed')));
    } finally {
      setProvSaveLoading(false);
    }
  }

  // A provider with zones cannot be deleted on its own. Show its zones with
  // how many domains use each; empty zones can go along with the provider.
  async function requestDeleteProvider(p: Provider) {
    const own = zones.filter((z) => z.provider_id === p.id);
    if (own.length === 0) { setDeleteProviderId(p.id); return; }
    let counts = new Map<string, number>();
    try {
      const domains = await api.listDomains();
      counts = domains.reduce((m, d) => m.set(d.zone_id, (m.get(d.zone_id) ?? 0) + 1), new Map<string, number>());
    } catch { /* counts unknown: the server still refuses zones with domains */ }
    setProviderZonesTyped('');
    setProviderWithZones({ id: p.id, name: p.name, zones: own.map((z) => ({ name: z.name, domains: counts.get(z.id) ?? 0 })) });
  }

  async function handleDeleteProvider() {
    if (!deleteProviderId) return;
    try { await api.deleteProvider(deleteProviderId); toast.success(t('settings.providerDeleted')); setDeleteProviderId(null); loadProviders(); }
    catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        const p = providers.find((x) => x.id === deleteProviderId);
        setDeleteProviderId(null);
        await loadProviders();
        if (p) requestDeleteProvider(p);
      } else {
        toast.error(serverErrorText(t, err, t('settings.providerDeleteFailed')));
      }
    }
  }

  async function handleDeleteProviderWithZones() {
    if (!providerWithZones) return;
    setProviderZonesBusy(true);
    try {
      await api.deleteProviderWithZones(providerWithZones.id);
      toast.success(t('settings.providerAndZonesDeleted', { count: providerWithZones.zones.length }));
      setProviderWithZones(null);
      loadProviders();
      refreshAttention();
    } catch (err) {
      const used = err instanceof ApiError ? (err.data as { zones_with_domains?: string[] } | undefined)?.zones_with_domains : undefined;
      if (used && used.length > 0) {
        setProviderWithZones((prev) => prev && { ...prev, zones: prev.zones.map((z) => ({ ...z, domains: used.includes(z.name) ? Math.max(z.domains, 1) : z.domains })) });
      } else {
        toast.error(serverErrorText(t, err, t('settings.providerDeleteFailed')));
      }
    } finally {
      setProviderZonesBusy(false);
    }
  }

  const editType = editProvider ? providerTypes.find((p) => p.id === editProvider.type) : undefined;
  const editConfigChanged = !!editType && editStored !== null && configChanged(editType, editValues, editStored);

  function openEditProvider(p: Provider) {
    setEditProvider(p); setEditName(p.name); setEditErrors({}); setEditStored(null);
    const type = providerTypes.find((x) => x.id === p.type);
    setEditValues(type ? initialValues(type) : {});
    api.getProvider(p.id)
      .then((full) => {
        const stored = full.public_config ?? {};
        setEditStored(stored);
        if (type) setEditValues(initialValues(type, stored));
      })
      .catch(() => setEditStored({}));
  }

  // Changed settings are tested against the provider before anything is
  // saved, so a typo never replaces a working configuration. Secret fields
  // left empty keep their stored value.
  async function handleSaveProvider() {
    if (!editProvider) return;
    const name = editName.trim();
    if (!name) { setEditErrors({ name: t('settings.providerNameRequired') }); return; }
    if (editType && editConfigChanged) {
      const missing = missingField(editType, editValues, true);
      if (missing) { setEditErrors({ field: { key: missing.key, message: t('providerForm.required') } }); return; }
    }
    setEditErrors({});
    setEditSaving(true);
    try {
      const data: { name?: string; config?: unknown } = {};
      if (name !== editProvider.name) data.name = name;
      if (editType && editConfigChanged) {
        const config = buildConfig(editType, editValues);
        const res = await api.testExistingProvider(editProvider.id, config);
        if (!res.valid) { setEditErrors({ config: t('providerForm.rejected', { message: serverErrorText(t, res.message) }) }); return; }
        data.config = config;
      }
      if (data.name !== undefined || data.config !== undefined) {
        await api.renameOrRotateProvider(editProvider.id, data);
        toast.success(data.config ? t('providerForm.settingsSaved') : t('settings.providerSaved'));
        loadProviders();
      }
      setEditProvider(null);
    } catch (err) {
      const body = err instanceof ApiError ? (err.data as { field?: string; config_field?: string } | undefined) : undefined;
      if (body?.field === 'name') setEditErrors({ name: serverErrorText(t, err) });
      else if (body?.config_field) setEditErrors({ field: { key: body.config_field, message: serverErrorText(t, err) } });
      else if (body?.field === 'config') setEditErrors({ config: serverErrorText(t, err) });
      else toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric')));
    } finally {
      setEditSaving(false);
    }
  }

  // New zones come preselected, like in Add provider: the usual reason to open
  // this is "the token can see a zone I just created".
  async function openAddZones(p: Provider) {
    setZonesProvider(p); setZoneCandidates(null); setZoneCandidatesError(''); setZonePick(new Set()); setZoneText('');
    // Without a zone list the names are typed in; nothing to fetch.
    if (p.lists_zones === false) return;
    try {
      const res = await api.testExistingProvider(p.id);
      if (!res.valid) { setZoneCandidatesError(t('settings.tokenRejected', { message: serverErrorText(t, res.message) })); return; }
      if (!res.zones) { setZoneCandidatesError(serverErrorText(t, res.message)); return; }
      setZoneCandidates(res.zones);
      setZonePick(new Set(res.zones.filter((z) => !z.added).map((z) => z.id)));
    } catch (err) {
      setZoneCandidatesError(serverErrorText(t, err, t('setup.connFailed')));
    }
  }

  const zonesManual = zonesProvider?.lists_zones === false;
  const zonesTyped = parseZoneNames(zoneText);
  const zonesToAdd = zonesManual
    ? zonesTyped.zones.map((name) => ({ external_id: name, name }))
    : (zoneCandidates ?? []).filter((z) => zonePick.has(z.id)).map((z) => ({ external_id: z.id, name: z.name }));
  const zonesAddReady = zonesToAdd.length > 0 && (!zonesManual || zonesTyped.invalid.length === 0);

  async function handleAddZones() {
    if (!zonesProvider || !zonesAddReady) return;
    setZonesSaving(true);
    try {
      const picked = zonesToAdd;
      const kept = keptZones(await api.createZonesBatch({ provider_id: zonesProvider.id, zones: picked }));
      const added = picked.length - keptCount(kept);
      if (added === 0) {
        setZoneCandidatesError(keptText(kept));
        return;
      }
      toast.success(t('setup.zonesAdded', { count: added }));
      if (kept.length > 0) toast.push(keptText(kept), 'info');
      setZonesProvider(null);
      loadProviders();
    } catch (err) {
      setZoneCandidatesError(serverErrorText(t, err, t('setup.saveFailed')));
    } finally {
      setZonesSaving(false);
    }
  }
  async function handleDeleteZone() {
    if (!deleteZoneId) return;
    try { await api.deleteZone(deleteZoneId); toast.success(t('settings.zoneRemoved')); setDeleteZoneId(null); loadProviders(); }
    catch (err) {
      // 409 = domains still reference this zone: offer the opt-in cascade (#104).
      if (err instanceof ApiError && err.status === 409) {
        const data = err.data as { domains?: string[] } | undefined;
        setZoneCascadeDomains(data?.domains ?? []);
      } else {
        toast.error(serverErrorText(t, err, t('settings.zoneRemoveFailed')));
      }
    }
  }

  async function handleCascadeDeleteZone() {
    if (!deleteZoneId) return;
    try {
      await api.deleteZone(deleteZoneId, true);
      toast.success(t('common.cascadeScheduled'));
      setZoneCascadeDomains(null); setDeleteZoneId(null); loadProviders();
      refreshAttention();
    } catch (err) { toast.error(serverErrorText(t, err, t('settings.zoneRemoveFailed'))); }
  }

  async function handleSaveSafeAutoRepair() {
    setSafeAutoRepairSaving(true);
    try {
      await api.updateSetting('safe_auto_repair', safeAutoRepair ? 'true' : 'false');
      setSavedSafeAutoRepair(safeAutoRepair);
      toast.success(t('settings.safeAutoRepairSaved'));
    } catch (err) {
      toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric')));
    } finally {
      setSafeAutoRepairSaving(false);
    }
  }

  async function handleToggleMcp(on: boolean) {
    setMcpSaving(true);
    try {
      await api.updateSetting('mcp_enabled', on ? 'true' : 'false');
      setMcpEnabled(on);
      toast.success(on ? t('settings.mcpOn') : t('settings.mcpOff'));
    } catch (err) {
      toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric')));
    } finally {
      setMcpSaving(false);
    }
  }

  async function handleSaveAcme() {
    const email = acmeEmail.trim();
    if (email && !EMAIL_RE.test(email)) { setAcmeEmailError(t('settings.acmeEmailInvalid')); return; }
    setAcmeEmailError('');
    setAcmeSaving(true);
    const leftStaging = savedAcme.staging && !acmeStaging;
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
      // Only when the toggle moved: a directory set through the API (another CA) survives an email change.
      if (acmeStaging !== savedAcme.staging) await api.updateSetting('acme_directory', acmeStaging ? LE_STAGING_URL : '');
      setAcmeEmail(email);
      setSavedAcme({ email, staging: acmeStaging });
      toast.success(t('settings.acmeSaved'));
      refreshAttention();
      // Back on production: certificates issued by staging stay untrusted
      // until they renew, so offer to replace them right away.
      if (leftStaging) {
        try {
          const certs = await api.listCertificates();
          const n = certs.filter((c) => c.staging).length;
          if (n > 0) setStagingCerts(n);
        } catch { /* nothing to offer */ }
      }
    } catch (err) { toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric'))); }
    finally { setAcmeSaving(false); }
  }

  async function handleReissueStaging() {
    setReissuing(true);
    try {
      const res = await api.reissueStagingCertificates();
      toast.success(t('settings.stagingReissued', { count: res.count }));
      setStagingCerts(0);
      refreshAttention();
    } catch (err) {
      toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric')));
    } finally {
      setReissuing(false);
    }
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
      setPasswordError(serverErrorText(t, err, t('settings.pwFailed')));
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
      toast.error(serverErrorText(t, err, t('settings.signOutEverywhereFailed')));
      setLogoutAllBusy(false);
      setConfirmLogoutAll(false);
    }
  }

  // Open problems that live on this page, one line each, pinned on top.
  const problems = useMemo(() => {
    const out: { id: string; text: string; detail?: string; action: string; target: string }[] = [];
    if (!settingsError && !loading && !savedAcme.email && !health?.acme_dry_run) {
      out.push({ id: 'email', text: t('settings.problemNoEmail'), action: t('settings.problemNoEmailAction'), target: 'tls' });
    }
    const ca = caProblem(t, health);
    if (ca) out.push({ id: 'ca', text: ca.title, detail: [ca.detail, ca.hint].filter(Boolean).join(' · '), action: t('settings.problemDetails'), target: 'system' });
    const cleanup = dnsCleanupFailures(health);
    if (cleanup > 0) {
      // Names the first record that hangs; the rest is in the System section.
      const first = cleanups?.find((c) => c.attempts > 0);
      const detail = first ? [`${first.record_type} ${first.fqdn}`, cleanup > 1 ? t('settings.cleanup.more', { count: cleanup - 1 }) : ''].filter(Boolean).join(' ') : undefined;
      out.push({ id: 'dns-cleanup', text: t('attention.dnsCleanupFailing', { count: cleanup }), detail, action: t('settings.problemDetails'), target: 'system' });
    }
    if (notifyFailure(health)) out.push({ id: 'notifications', text: t('attention.notifyFailing'), action: t('settings.problemDetails'), target: 'notifications' });
    return out;
  }, [settingsError, loading, savedAcme.email, health, cleanups, t]);

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;

  const themes: { id: Theme; icon: typeof Sun }[] = [{ id: 'light', icon: Sun }, { id: 'dark', icon: Moon }];
  const jump = (id: string) => (e: ReactMouseEvent) => { e.preventDefault(); scrollToSection(id); };
  const mcpUrl = `${window.location.origin}/mcp`;
  const mcpExample = JSON.stringify({ mcpServers: { nurproxy: { type: 'http', url: mcpUrl, headers: { Authorization: 'Bearer <API key>' } } } }, null, 2);
  const checks = Object.entries(health?.checks ?? {}).map(([k, v]) => ({ key: k, ...healthLine(t, k, v, health) }));
  // "OK" only when every check is fine, not just when the server is up.
  const healthOk = health?.status === 'ok' && checks.every((c) => c.ok);
  const serverSettings = (node: ReactNode) => (settingsError ? null : node);
  // The records behind one cleanup check ("agent_dns_cleanup" → kind "agent"), failing ones only.
  const cleanupsOf = (check: string) => (cleanups ?? []).filter((c) => `${c.kind}_dns_cleanup` === check && c.attempts > 0);

  return (
    <div className="max-w-6xl space-y-6">
      <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('settings.title')}</h1>

      {problems.length > 0 && (
        <ul className="divide-y divide-warning-border overflow-hidden rounded-xl border border-warning-border bg-warning-soft" aria-label={t('settings.problems')}>
          {problems.map((p) => (
            <li key={p.id} className="flex items-start gap-2.5 px-4 py-2.5 text-sm text-warning-fg">
              <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" aria-hidden="true" />
              <span className="min-w-0 flex-1"><span className="font-medium">{p.text}</span>{p.detail && <span> · {p.detail}</span>}</span>
              <a href={`#${p.target}`} onClick={jump(p.target)} className="flex-shrink-0 font-medium underline">{p.action}</a>
            </li>
          ))}
        </ul>
      )}

      {!!settingsError && <LoadError error={settingsError} onRetry={loadSettings} what={t('settings.title')} />}

      <div className="grid gap-6 lg:grid-cols-[11rem_minmax(0,1fr)] lg:gap-8">
        <div className="lg:hidden">
          <label htmlFor="settings-jump" className="sr-only">{t('settings.jumpTo')}</label>
          <Select id="settings-jump" value={activeSection} onChange={(e) => { setActiveSection(e.target.value); scrollToSection(e.target.value); }}>
            {NAV_GROUPS.map((g) => (
              <optgroup key={g.id} label={t(g.label)}>
                {g.sections.map((s) => <option key={s.id} value={s.id}>{t(s.title)}</option>)}
              </optgroup>
            ))}
          </Select>
        </div>

        <nav aria-label={t('settings.sectionsNav')} className="hidden lg:sticky lg:top-4 lg:block lg:self-start">
          {NAV_GROUPS.map((g) => (
            <div key={g.id} className="mb-4 last:mb-0">
              {g.sections.length > 1 && <p className="mb-1 px-3 text-xs font-semibold text-fg-faint">{t(g.label)}</p>}
              <ul className="space-y-0.5">
                {g.sections.map((s) => (
                  <li key={s.id}>
                    <a
                      href={`#${s.id}`}
                      onClick={jump(s.id)}
                      aria-current={activeSection === s.id ? 'location' : undefined}
                      className={cn(
                        'block rounded-lg px-3 py-1.5 text-sm transition-colors',
                        activeSection === s.id ? 'bg-surface-2 font-medium text-fg' : 'text-fg-muted hover:bg-surface-2 hover:text-fg',
                      )}
                    >
                      {t(s.title)}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>

        <div className="min-w-0 max-w-4xl space-y-6">
          <SettingsSection id="appearance" title={t('settings.appearance')}>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              {UI_VARIANTS.map((v) => {
                const active = v.id === variant;
                return (
                  <button
                    key={v.id}
                    type="button"
                    aria-pressed={active}
                    title={t(`appearanceVariants.${v.id}.description`)}
                    onClick={() => setVariant(v.id)}
                    className={cn(
                      'flex flex-col items-start rounded-xl border px-3 py-2.5 text-left transition-colors max-sm:min-h-14',
                      active ? 'border-accent bg-accent-soft' : 'border-border bg-surface-2 hover:border-border-strong',
                    )}
                  >
                    <span className="flex w-full items-center justify-between gap-2 font-medium text-fg">
                      {t(`appearanceVariants.${v.id}.name`)}
                      {active && <Check className="h-4 w-4 text-accent" aria-hidden="true" />}
                    </span>
                    <span className="text-xs text-fg-muted">{t(`settings.layoutShort.${v.id}`)}</span>
                  </button>
                );
              })}
            </div>
            <div className="flex flex-wrap items-start gap-x-6 gap-y-4">
              <Field label={t('settings.language')} className="w-full max-w-sm">
                <Select value={i18n.resolvedLanguage} onChange={(e) => { void changeLanguage(e.target.value); }}>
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
            id="providers"
            title={t('settings.dnsProviders')}
            action={(
              <Button
                variant="secondary"
                size="sm"
                className={rowAction}
                disabled={!!providersError}
                title={providersError ? t('settings.addProviderBlocked') : undefined}
                onClick={() => { resetProviderModal(); setShowAddProvider(true); }}
              >
                {t('settings.addProvider')}
              </Button>
            )}
          >
            {providersError ? (
              <LoadError error={providersError} onRetry={loadProviders} what={t('settings.dnsProviders')} />
            ) : providers.length === 0 ? (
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

          <TunnelAccesses id="tunnels" />

          <DiscoverySources id="discovery" />

          {serverSettings(
            <AgentUrlSection id="agent-url" stored={stored} onSaved={mergeStored} onDirtyChange={setAgentUrlDirty} />,
          )}

          {serverSettings(
            <SettingsSection
              id="tls"
              title={t('settings.tls')}
              footer={<SaveFooter dirty={acmeDirty} saving={acmeSaving} onSave={handleSaveAcme} />}
            >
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
              <Checkbox label={t('settings.acmeStaging')} checked={acmeStaging} onChange={(e) => setAcmeStaging(e.target.checked)} />
              <details className="group max-w-2xl text-sm">
                <summary className="cursor-pointer text-fg-muted underline decoration-dotted underline-offset-2 hover:text-fg">{t('help.learnMore')}</summary>
                <div className="mt-2 space-y-2 text-fg-muted">
                  <p>{t('settings.tlsPrivacyBody')}</p>
                  <p>{t('settings.acmeStagingHelp')}</p>
                </div>
              </details>
            </SettingsSection>,
          )}

          <NotificationSettings id="notifications" onDirtyChange={setNotifDirty} />

          <SettingsSection
            id="password"
            title={t('settings.passwordTitle')}
            footer={<Button onClick={handleChangePassword} loading={passwordLoading} disabled={!passwordDirty} className="max-sm:h-10">{t('settings.changePassword')}</Button>}
          >
            <form className="max-w-sm space-y-3" onSubmit={(e) => { e.preventDefault(); handleChangePassword(); }}>
              <input type="text" name="username" autoComplete="username" value="admin" readOnly hidden />
              <Field label={t('settings.currentPassword')}><PasswordInput value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} autoComplete="current-password" /></Field>
              <Field label={t('settings.newPassword')}><PasswordInput value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder={t('login.phMin')} autoComplete="new-password" /></Field>
              <Field label={t('settings.confirmNewPassword')}><PasswordInput value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} autoComplete="new-password" /></Field>
              <button type="submit" hidden />
            </form>
            {passwordError && <div className="max-w-sm"><Callout tone="danger">{passwordError}</Callout></div>}
            {passwordChanged && <div className="max-w-sm"><Callout tone="success">{t('settings.pwUpdated')}</Callout></div>}
          </SettingsSection>

          <SessionSection
            id="sessions"
            stored={stored}
            defaults={settingsError ? undefined : system?.setting_defaults}
            onSaved={mergeStored}
            onDirtyChange={setSessionDirty}
            action={<Button variant="danger-ghost" size="sm" onClick={() => setConfirmLogoutAll(true)} className={rowAction}>{t('settings.signOutEverywhere')}</Button>}
          />

          <ApiKeys id="api-key" onCount={setApiKeyCount}>
            {serverSettings(
              <div className="space-y-3 border-t border-border pt-4">
                <Checkbox
                  label={t('settings.mcpToggle')}
                  checked={mcpEnabled}
                  disabled={mcpSaving}
                  onChange={(e) => handleToggleMcp(e.target.checked)}
                  hint={mcpEnabled && apiKeyCount === 0 ? <span className="text-warning-fg">{t('settings.mcpNeedsKey')}</span> : undefined}
                />
                {mcpEnabled && (
                  <>
                    <CommandBlock text={mcpUrl} label={t('settings.mcpEndpoint')} />
                    <details className="text-sm">
                      <summary className="cursor-pointer text-fg-muted underline decoration-dotted underline-offset-2 hover:text-fg">{t('settings.mcpExample')}</summary>
                      <div className="mt-2"><CommandBlock text={mcpExample} label={t('settings.mcpConfigFile')} placeholders={['<API key>']} wrap={false} /></div>
                    </details>
                  </>
                )}
              </div>,
            )}
          </ApiKeys>

          {serverSettings(<ErrorPageSettings id="error-page" onDirtyChange={setErrorPageDirty} />)}

          {serverSettings(
            <SyncSection id="sync" stored={stored} defaults={system?.setting_defaults} onSaved={mergeStored} onDirtyChange={setSyncDirty} hasBackups={hasBackups} />,
          )}

          {serverSettings(
            <AuditRetentionSection id="audit-retention" stored={stored} defaults={system?.setting_defaults} onSaved={mergeStored} onDirtyChange={setRetentionDirty} />,
          )}

          {serverSettings(
            <SettingsSection
              id="repair"
              title={t('settings.safeAutoRepair')}
              footer={<SaveFooter dirty={repairDirty} saving={safeAutoRepairSaving} onSave={handleSaveSafeAutoRepair} />}
            >
              <Checkbox
                label={t('settings.safeAutoRepairEnabled')}
                checked={safeAutoRepair}
                disabled={safeAutoRepairSaving}
                onChange={(event) => setSafeAutoRepair(event.target.checked)}
                hint={t('settings.safeAutoRepairSub')}
              />
            </SettingsSection>,
          )}

          <SettingsSection id="system" title={t('settings.system')}>
            <dl className="grid grid-cols-[9rem_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm max-sm:grid-cols-1 max-sm:gap-y-0.5">
              <dt className="text-fg-muted">{t('settings.versionLabel')}</dt>
              <dd className="break-all font-mono text-fg max-sm:mb-2">{health?.version || t('settings.unknown')}</dd>
              <dt className="text-fg-muted">{t('settings.statusLabel')}</dt>
              <dd className="max-sm:mb-2">
                {healthError ? (
                  <span className="inline-flex flex-wrap items-center gap-x-2 text-danger-fg">
                    <XCircle className="h-4 w-4" aria-hidden="true" />
                    {t('settings.healthUnreachable')}
                    <button type="button" className="font-medium underline" onClick={loadHealth} disabled={healthChecking}>{t('common.retry')}</button>
                  </span>
                ) : health ? (
                  <span className={cn('inline-flex items-center gap-1.5', healthOk ? 'text-success-fg' : 'text-warning-fg')}>
                    <span className={cn('h-2 w-2 rounded-full', healthOk ? 'bg-success' : 'bg-warning')} aria-hidden="true" />
                    {healthOk ? t('settings.statusOk') : t('settings.statusDegraded')}
                  </span>
                ) : (
                  <span className="text-fg-muted">{t('settings.unknown')}</span>
                )}
              </dd>
              {!healthError && checks.map((c) => (
                <div key={c.key} className="contents">
                  <dt className="text-fg-muted">{c.label}</dt>
                  <dd className={cn('inline-flex min-w-0 items-start gap-1.5 max-sm:mb-2', c.ok ? 'text-fg' : 'text-warning-fg')}>
                    {c.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 flex-shrink-0 text-success-fg" aria-hidden="true" /> : <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" aria-hidden="true" />}
                    {!c.ok && cleanupsOf(c.key).length > 0
                      ? <DnsCleanupDetails summary={c.text} cleanups={cleanupsOf(c.key)} onProviders={jump('providers')} />
                      : <span className="min-w-0 break-words">{c.text}</span>}
                  </dd>
                </div>
              ))}
            </dl>
            <div className="space-y-1.5 border-t border-border pt-4">
              {system?.data_dir ? (
                <CommandBlock text={`sudo nurproxy backup --data-dir ${system.data_dir}`} label={t('settings.backupLabel')} />
              ) : (
                <>
                  <CommandBlock text={`sudo nurproxy backup --data-dir ${t('login.dataDirPlaceholder')}`} label={t('settings.backupLabel')} placeholders={[t('login.dataDirPlaceholder')]} />
                  <p className="text-xs text-fg-muted">{t('login.dataDirHint')}</p>
                </>
              )}
              <p className="text-xs text-fg-muted">
                <Link to="/help/backup" className="font-medium underline">{t('settings.backupLink')}</Link>
              </p>
            </div>
          </SettingsSection>
        </div>
      </div>

      <Modal
        open={showAddProvider}
        onClose={() => setShowAddProvider(false)}
        title={t('settings.addProviderTitle')}
        wide
        footer={provModalStep === 'token' ? (
          <>
            <Button variant="secondary" onClick={() => setShowAddProvider(false)}>{t('common.cancel')}</Button>
            <Button onClick={handleTestToken} loading={provTestLoading} disabled={!provType}>{t('common.connect')}</Button>
          </>
        ) : (
          <>
            {!provZonesReady && <span className="mr-auto text-xs text-fg-muted">{t('settings.zonesNeeded')}</span>}
            <Button variant="secondary" onClick={() => { setProvModalStep('token'); setProvZones([]); }}>{t('common.back')}</Button>
            <Button onClick={handleSaveZones} loading={provSaveLoading} disabled={!provZonesReady}>{t('setup.addZones', { count: provChosenZones.length })}</Button>
          </>
        )}
      >
        <div className="space-y-4">
          {provModalStep === 'token' && (
            !provType ? (
              providerTypesError
                ? <LoadError error={providerTypesError} onRetry={loadProviders} what={t('providerForm.typesTitle')} />
                : <p className="text-sm text-fg-muted">{t('settings.zonesLoading')}</p>
            ) : (
              <>
                <ProviderTypePicker types={providerTypes} value={provType.id} onChange={(id) => resetProviderModal(id)} />
                <ProviderConfigFields
                  type={provType}
                  values={provValues}
                  onChange={(v) => { setProvValues(v); setProvFieldError(null); setProvTestError(''); }}
                  fieldError={provFieldError}
                  onSubmit={handleTestToken}
                  idPrefix="new-provider"
                />
                <ProviderPermissions type={provType} />
                {provTestError && <Callout tone="danger">{provTestError}</Callout>}
              </>
            )
          )}
          {provModalStep === 'zones' && provType && (
            <>
              <Callout tone="success">{provManual ? t('providerForm.connected') : t('setup.tokenValid', { count: provZones.length })}</Callout>
              {provTestError && <Callout tone="danger">{provTestError}</Callout>}
              <Field label={t('settings.providerName')} htmlFor="new-provider-name" className="max-w-sm">
                <Input id="new-provider-name" value={provName} onChange={(e) => setProvName(e.target.value)} placeholder={provChosenZones[0]?.name ?? provType.id} autoComplete="off" />
              </Field>
              {provManual ? (
                <ManualZonesInput id="new-provider-zones" value={provZoneText} onChange={setProvZoneText} already={zones.map((z) => z.name)} />
              ) : (
                <div>
                  <span className="mb-2 block text-sm font-medium text-fg">{t('settings.zonesToAdd')}</span>
                  <MultiSelect
                    items={provZones.map((z) => ({ id: z.id, label: z.name, meta: `${z.id.slice(0, 8)}…` }))}
                    selected={selectedZones}
                    onChange={setSelectedZones}
                  />
                </div>
              )}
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
            <Button onClick={handleSaveProvider} loading={editSaving} disabled={!editName.trim() || (editName.trim() === editProvider?.name && !editConfigChanged)}>{t('common.save')}</Button>
          </>
        )}
      >
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); handleSaveProvider(); }}>
          <Field label={t('common.name')} htmlFor="provider-name">
            <Input id="provider-name" value={editName} onChange={(e) => { setEditName(e.target.value); setEditErrors((p) => ({ ...p, name: undefined })); }} aria-invalid={!!editErrors.name} />
            <FieldError>{editErrors.name}</FieldError>
          </Field>
          {editType ? (
            editStored === null ? (
              <p className="text-sm text-fg-muted">{t('providerForm.loadingSettings')}</p>
            ) : (
              <>
                <ProviderConfigFields
                  type={editType}
                  values={editValues}
                  onChange={(v) => { setEditValues(v); setEditErrors((p) => ({ ...p, config: undefined, field: undefined })); }}
                  editing
                  fieldError={editErrors.field}
                  idPrefix="provider"
                />
                <ProviderPermissions type={editType} />
              </>
            )
          ) : editProvider && (
            <p className="text-sm text-fg-muted">{t('providerForm.typeUnavailable', { type: editProvider.type })}</p>
          )}
          {editErrors.config && <Callout tone="danger">{editErrors.config}</Callout>}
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
            <Button onClick={handleAddZones} loading={zonesSaving} disabled={!zonesAddReady}>{t('setup.addZones', { count: zonesToAdd.length })}</Button>
          </>
        )}
      >
        <div className="space-y-3">
          {zoneCandidatesError && <Callout tone="danger">{zoneCandidatesError}</Callout>}
          {zonesManual ? (
            <ManualZonesInput id="add-zones-manual" value={zoneText} onChange={setZoneText} already={zones.filter((z) => z.provider_id === zonesProvider?.id).map((z) => z.name)} />
          ) : (
            <>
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
            </>
          )}
        </div>
      </Modal>

      <Modal
        open={providerWithZones !== null}
        onClose={() => setProviderWithZones(null)}
        title={t('settings.deleteProviderTitle')}
        footer={providerWithZones && providerWithZones.zones.every((z) => z.domains === 0) ? (
          <>
            <Button variant="secondary" onClick={() => setProviderWithZones(null)}>{t('common.cancel')}</Button>
            <Button variant="danger" loading={providerZonesBusy} disabled={providerZonesTyped.trim() !== providerWithZones.name} onClick={handleDeleteProviderWithZones}>{t('settings.deleteProviderAndZones')}</Button>
          </>
        ) : <Button onClick={() => setProviderWithZones(null)}>{t('common.close')}</Button>}
      >
        {providerWithZones && (
          <>
            <p className="text-sm text-fg-muted">
              {providerWithZones.zones.every((z) => z.domains === 0)
                ? t('settings.providerZonesGoToo', { name: providerWithZones.name, count: providerWithZones.zones.length })
                : t('settings.providerZonesInUse', { name: providerWithZones.name })}
            </p>
            <ul className="mt-3 space-y-0.5 text-sm">
              {providerWithZones.zones.map((z) => (
                <li key={z.name} className="flex items-center justify-between gap-3">
                  <span className="font-mono text-fg">{z.name}</span>
                  {z.domains > 0 && <span className="text-xs text-warning-fg">{t('settings.zoneDomainCount', { count: z.domains })}</span>}
                </li>
              ))}
            </ul>
            {/* The same typed confirmation as deleting a provider without zones: the bigger step never has the lower bar. */}
            {providerWithZones.zones.every((z) => z.domains === 0) && (
              <form className="mt-4" onSubmit={(e) => { e.preventDefault(); if (providerZonesTyped.trim() === providerWithZones.name) void handleDeleteProviderWithZones(); }}>
                <label className="block text-sm text-fg-muted" htmlFor="provider-zones-confirm">
                  <Trans i18nKey="confirm.typeToConfirm" values={{ text: providerWithZones.name }} components={[<span className="font-mono font-semibold text-fg" />]} />
                </label>
                <Input id="provider-zones-confirm" value={providerZonesTyped} onChange={(e) => setProviderZonesTyped(e.target.value)} className="mt-1.5 font-mono" autoComplete="off" spellCheck={false} autoFocus />
              </form>
            )}
          </>
        )}
      </Modal>

      <ConfirmDialog
        open={guard.pending}
        onClose={guard.stay}
        onConfirm={guard.proceed}
        title={t('settings.leaveTitle')}
        message={t('settings.leaveMsg')}
        confirmLabel={t('settings.leaveConfirm')}
        danger
      />
      <ConfirmDialog
        open={stagingCerts > 0}
        onClose={() => setStagingCerts(0)}
        onConfirm={handleReissueStaging}
        title={t('settings.stagingReplaceTitle', { count: stagingCerts })}
        message={t('settings.stagingReplaceMsg')}
        confirmLabel={t('settings.stagingReplaceConfirm')}
        loading={reissuing}
      />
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
    </div>
  );
}
