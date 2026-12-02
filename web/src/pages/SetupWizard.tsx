import { useState, useEffect, useCallback, type ReactNode } from 'react';
import { useTranslation, Trans } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { api } from '../lib/api';
import { cn } from '../lib/cn';
import type { Agent, Zone } from '../lib/types';
import type { TestProviderZone } from '../lib/api';
import { Check, ChevronRight, Minus, Plus, TriangleAlert, ListChecks } from 'lucide-react';
import Button, { Spinner } from '../components/Button';
import { Field, Input } from '../components/Field';
import Callout from '../components/Callout';
import HelpTip from '../components/HelpTip';
import BrandMark from '../components/BrandMark';
import MultiSelect from '../components/MultiSelect';
import { AddAgentBody, ApproveAgentDialog } from '../components/AddAgentPanel';
import { useHelp } from '../components/help-context';
import { errMessage } from '../components/toast-context';
import { buildConfig, initialValues, missingField, parseZoneNames, type ConfigValues, type ProviderType } from '../lib/provider-form';
import { ManualZonesInput, ProviderConfigFields, ProviderPermissions, ProviderTypePicker } from '../components/ProviderConfigForm';

interface SetupWizardProps {
  onComplete: () => void;
}

const STEPS = [
  { key: 'provider', labelKey: 'setup.stepProvider' },
  { key: 'tls', labelKey: 'setup.stepTls' },
  { key: 'agent', labelKey: 'setup.stepAgent' },
  { key: 'done', labelKey: 'setup.stepDone' },
] as const;

type StepKey = (typeof STEPS)[number]['key'];
type StepState = 'done' | 'skipped' | 'current' | 'upcoming';

const STEP_STATE_LABEL: Record<StepState, string> = {
  done: 'setup.stepStateDone',
  skipped: 'setup.stepStateSkipped',
  current: 'setup.stepStateCurrent',
  upcoming: 'setup.stepStateUpcoming',
};


interface Summary {
  zones: string[];
  acmeEmail: string;
  agents: string[];
  servers: number;
}

// Loose shape check, the same one an <input type="email"> applies: catches
// "kein-mail" or a missing domain before Let's Encrypt refuses the account.
const EMAIL_RE = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;

// Wizard progress survives a reload. The server state decides which steps are
// done; the stored step only remembers how far the user got past skipped ones.
const PROGRESS_KEY = 'nurproxy-setup-progress';

function readProgress(): { step: number; skipped: StepKey[] } | null {
  try {
    const raw = sessionStorage.getItem(PROGRESS_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

function writeProgress(step: number, skipped: Set<StepKey>) {
  try { sessionStorage.setItem(PROGRESS_KEY, JSON.stringify({ step, skipped: [...skipped] })); } catch { /* storage unavailable */ }
}

function clearProgress() {
  try { sessionStorage.removeItem(PROGRESS_KEY); } catch { /* storage unavailable */ }
}

export default function SetupWizard({ onComplete }: SetupWizardProps) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { openHelp } = useHelp();
  const [currentStep, setCurrentStep] = useState(0);
  // False until the server state told us where to resume.
  const [resumed, setResumed] = useState(false);
  // Steps left with "Skip"; every other step before currentStep counts as done.
  const [skipped, setSkipped] = useState<Set<StepKey>>(new Set());

  // Provider step
  const [providerTypes, setProviderTypes] = useState<ProviderType[]>([]);
  const [providerTypesFailed, setProviderTypesFailed] = useState(false);
  const [provTypeId, setProvTypeId] = useState('');
  const [provValues, setProvValues] = useState<ConfigValues>({});
  const [provFieldError, setProvFieldError] = useState<{ key: string; message: string } | null>(null);
  const [provZoneText, setProvZoneText] = useState('');
  const [provTestLoading, setProvTestLoading] = useState(false);
  const [provTestError, setProvTestError] = useState('');
  const [provZones, setProvZones] = useState<TestProviderZone[]>([]);
  const [selectedZones, setSelectedZones] = useState<Set<string>>(new Set());
  const [provSaveLoading, setProvSaveLoading] = useState(false);
  const [provError, setProvError] = useState('');
  // The config the created provider was saved with, so a retry reuses it.
  const [createdProvider, setCreatedProvider] = useState<{ id: string; config: string } | null>(null);
  const [zonesCreated, setZonesCreated] = useState<string[]>([]);
  const [provStep, setProvStep] = useState<'token' | 'zones' | 'saved'>('token');
  const provType = providerTypes.find((p) => p.id === provTypeId) ?? providerTypes[0];
  const provManual = !!provType && !provType.lists_zones;
  const provManualZones = parseZoneNames(provZoneText);

  useEffect(() => {
    api.listProviderTypes()
      .then((types) => {
        setProviderTypes(types);
        if (types[0]) { setProvTypeId(types[0].id); setProvValues(initialValues(types[0])); }
      })
      .catch(() => setProviderTypesFailed(true));
  }, []);

  function pickProviderType(id: string) {
    const type = providerTypes.find((p) => p.id === id);
    setProvTypeId(id); setProvValues(type ? initialValues(type) : {}); setProvFieldError(null); setProvTestError(''); setProvZoneText('');
  }

  // Agent step
  const [agents, setAgents] = useState<Agent[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const stepKey = STEPS[currentStep].key;

  // TLS / ACME step
  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeSaved, setAcmeSaved] = useState('');
  const [acmeSaving, setAcmeSaving] = useState(false);
  const [acmeError, setAcmeError] = useState('');
  const [acmeTouched, setAcmeTouched] = useState(false);
  const [adoptAgent, setAdoptAgent] = useState<Agent | null>(null);
  const [adoptedNames, setAdoptedNames] = useState<string[]>([]);
  const agentAdopted = adoptedNames.length > 0;
  const [addAnother, setAddAnother] = useState(false);

  // Done step: what the server actually has, which may include objects set up
  // before the wizard ran. null until loaded (or when loading failed).
  const [serverSummary, setServerSummary] = useState<Summary | null>(null);
  const [summaryLoaded, setSummaryLoaded] = useState(false);

  const [completing, setCompleting] = useState(false);

  // Resume where the server state says the setup stands, so a reload on step 2
  // neither shows step 1 again nor invites connecting the same account twice.
  useEffect(() => {
    let cancelled = false;
    Promise.all([api.listAllZones(), api.getSettings(), api.listAgents()])
      .then(([zs, settings, ags]) => {
        if (cancelled) return;
        const email = settings.find((st) => st.key === 'acme_email')?.value ?? '';
        const adopted = ags.filter((a) => a.status !== 'pending');
        if (zs.length > 0) { setZonesCreated(zs.map((z) => z.name)); setProvStep('saved'); }
        if (email) { setAcmeEmail(email); setAcmeSaved(email); }
        if (adopted.length > 0) setAdoptedNames(adopted.map((a) => a.name || a.fqdn));
        const done: Record<StepKey, boolean> = { provider: zs.length > 0, tls: !!email, agent: adopted.length > 0, done: false };
        const firstOpen = STEPS.findIndex((st) => !done[st.key]);
        const stored = readProgress();
        const step = Math.min(Math.max(firstOpen, stored?.step ?? 0), STEPS.length - 1);
        setCurrentStep(step);
        setSkipped(new Set((stored?.skipped ?? []).filter((k) => !done[k])));
      })
      .catch(() => { /* start at step 1 */ })
      .finally(() => { if (!cancelled) setResumed(true); });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (resumed) writeProgress(currentStep, skipped);
  }, [resumed, currentStep, skipped]);

  const fetchZones = useCallback(async () => {
    try { setZones(await api.listAllZones()); } catch { /* ignore */ }
  }, []);
  const pollAgents = useCallback(async () => {
    try { setAgents(await api.listAgents()); } catch { /* ignore */ }
  }, []);

  // The agent step polls the agent list itself (AddAgentBody); zones once.
  useEffect(() => {
    if (stepKey === 'agent') fetchZones();
  }, [stepKey, fetchZones]);

  useEffect(() => {
    if (stepKey !== 'done') return;
    let cancelled = false;
    Promise.all([api.listAllZones(), api.getSettings(), api.listAgents()])
      .then(async ([zs, settings, ags]) => {
        const managed = ags.filter((a) => a.status !== 'pending');
        const servers = await Promise.all(managed.map((a) => api.listServers(a.id).catch(() => [])));
        if (cancelled) return;
        setServerSummary({
          zones: zs.map((z) => z.name),
          acmeEmail: settings.find((s) => s.key === 'acme_email')?.value ?? '',
          agents: managed.map((a) => a.name || a.fqdn),
          servers: servers.reduce((n, list) => n + list.length, 0),
        });
      })
      .catch(() => { /* fall back to what this session did */ })
      .finally(() => { if (!cancelled) setSummaryLoaded(true); });
    return () => { cancelled = true; };
  }, [stepKey]);

  function goNext() {
    const key = STEPS[currentStep].key;
    setSkipped((prev) => { const next = new Set(prev); next.delete(key); return next; });
    setCurrentStep(currentStep + 1);
  }

  function skipStep() {
    const key = STEPS[currentStep].key;
    setSkipped((prev) => new Set(prev).add(key));
    setCurrentStep(currentStep + 1);
  }

  function goBack() {
    setCurrentStep(currentStep - 1);
  }

  function stepState(i: number): StepState {
    if (i === currentStep) return 'current';
    if (i > currentStep) return 'upcoming';
    return skipped.has(STEPS[i].key) ? 'skipped' : 'done';
  }

  async function handleTestToken() {
    if (!provType) return;
    const missing = missingField(provType, provValues);
    if (missing) { setProvFieldError({ key: missing.key, message: t('providerForm.required') }); return; }
    setProvTestLoading(true);
    setProvTestError('');
    setProvZones([]);
    try {
      const result = await api.testProvider({ type: provType.id, config: buildConfig(provType, provValues) });
      if (!result.valid) { setProvTestError(result.message); return; }
      if (!provType.lists_zones || result.lists_zones === false) {
        setProvStep('zones');
      } else if (result.zones && result.zones.length > 0) {
        setProvZones(result.zones);
        setSelectedZones(new Set(result.zones.map((z) => z.id)));
        setProvStep('zones');
      } else {
        setProvTestError(t('setup.noZones'));
      }
    } catch (err) {
      setProvTestError(errMessage(err, t('setup.connFailed')));
    } finally {
      setProvTestLoading(false);
    }
  }

  const provChosenZones = provManual
    ? provManualZones.zones.map((name) => ({ external_id: name, name }))
    : provZones.filter((z) => selectedZones.has(z.id)).map((z) => ({ external_id: z.id, name: z.name }));
  const provZonesReady = provChosenZones.length > 0 && (!provManual || provManualZones.invalid.length === 0);

  async function handleSaveZones() {
    if (!provType || !provZonesReady) return;
    setProvSaveLoading(true);
    setProvError('');
    try {
      const chosen = provChosenZones;
      // Zones that are already connected (the same account entered again) are
      // reused; a provider is only added for zones that are new.
      const known = new Set((await api.listAllZones()).map((z) => z.external_id));
      const fresh = chosen.filter((z) => !known.has(z.external_id));
      if (fresh.length > 0) {
        // A retry after the zones failed reuses the provider the first attempt created.
        const config = buildConfig(provType, provValues);
        const key = JSON.stringify({ type: provType.id, config });
        const provider = createdProvider?.config === key
          ? createdProvider
          : { id: (await api.createProvider({ type: provType.id, name: provType.id, config })).id, config: key };
        setCreatedProvider(provider);
        await api.createZonesBatch({ provider_id: provider.id, zones: fresh });
      }
      setZonesCreated(chosen.map((z) => z.name));
      setProvStep('saved');
    } catch (err) {
      setProvError(errMessage(err, t('setup.saveFailed')));
    } finally {
      setProvSaveLoading(false);
    }
  }

  async function handleSaveAcme() {
    const email = acmeEmail.trim();
    // An empty field means "skip": nothing is written, so an address that was
    // set before the wizard ran is not wiped.
    if (!email) { skipStep(); return; }
    setAcmeTouched(true);
    if (!EMAIL_RE.test(email)) return;
    setAcmeSaving(true);
    setAcmeError('');
    try {
      // The orchestrator reads the contact email lazily, so no restart needed.
      await api.updateSetting('acme_email', email);
      setAcmeSaved(email);
      goNext();
    } catch (err) {
      setAcmeError(errMessage(err, t('setup.saveFailed')));
    } finally {
      setAcmeSaving(false);
    }
  }

  async function handleFinish(next?: string) {
    setCompleting(true);
    try { await api.updateSetting('setup_complete', 'true'); } catch { /* proceed anyway */ }
    clearProgress();
    // The dashboard's router starts from the current URL once the wizard is gone.
    if (next) navigate(next);
    onComplete();
  }

  const summary: Summary = serverSummary ?? { zones: zonesCreated, acmeEmail: acmeSaved, agents: adoptedNames, servers: 0 };
  // A domain needs an agent; without a server the domain dialog has nothing to
  // point at, so the first stop is adding one and the domain follows from there.
  const firstDomainPath = summary.servers > 0 ? '/domains?new=1' : '/servers?add=1&next=domain';
  const acmeInvalid = acmeEmail.trim() !== '' && !EMAIL_RE.test(acmeEmail.trim());
  const helpLink = 'font-medium text-accent hover:underline';
  const allConfigured = summary.zones.length > 0 && !!summary.acmeEmail && summary.agents.length > 0;

  return (
    // Anchored to the top, not centred, so the header and stepper stay put
    // while the card changes height between steps.
    <div className="min-h-screen bg-bg px-4 pb-12 pt-10 sm:pt-[8vh]">
      <div className="mx-auto w-full max-w-xl">
        <div className="mb-8 flex flex-col items-center text-center">
          <BrandMark size={34} />
          <h1 className="mt-3 font-display text-2xl font-bold tracking-tight text-fg">{t('setup.title')}</h1>
          <p className="mt-1.5 text-sm text-fg-muted">
            <Trans i18nKey="setup.intro" components={[<button type="button" onClick={() => openHelp('getting-started')} className={helpLink} />]} />
          </p>
        </div>

        <ol className="mb-8 grid grid-cols-4">
          {STEPS.map((step, i) => {
            const state = stepState(i);
            const label = t(step.labelKey);
            const isLast = i === STEPS.length - 1;
            return (
              <li key={step.key} className="relative flex flex-col items-center px-1 text-center">
                {i > 0 && (
                  <span
                    aria-hidden="true"
                    className={cn(
                      'absolute left-[calc(-50%+1.375rem)] right-[calc(50%+1.375rem)] top-4 h-px',
                      stepState(i - 1) === 'done' ? 'bg-success' : 'bg-border-strong',
                    )}
                  />
                )}
                <button
                  type="button"
                  onClick={() => { if (i < currentStep) setCurrentStep(i); }}
                  disabled={i >= currentStep}
                  aria-current={state === 'current' ? 'step' : undefined}
                  aria-label={t(STEP_STATE_LABEL[state], { label })}
                  className={cn(
                    'flex h-8 w-8 shrink-0 items-center justify-center rounded-full border text-xs font-bold transition-colors',
                    state === 'current' && 'border-transparent bg-accent text-accent-fg',
                    state === 'done' && 'cursor-pointer border-transparent bg-success-soft text-success-fg hover:brightness-105',
                    state === 'skipped' && 'cursor-pointer border-dashed border-border-strong bg-bg text-fg-muted hover:bg-surface-2',
                    state === 'upcoming' && 'border-border-strong bg-bg text-fg-faint',
                  )}
                >
                  {state === 'done' || (state === 'current' && isLast) ? (
                    <Check className="h-4 w-4" strokeWidth={2.5} aria-hidden="true" />
                  ) : state === 'skipped' ? (
                    <Minus className="h-4 w-4" strokeWidth={2.5} aria-hidden="true" />
                  ) : (
                    i + 1
                  )}
                </button>
                <span
                  aria-hidden="true"
                  className={cn(
                    'mt-2 text-xs leading-4 sm:whitespace-nowrap',
                    state === 'current' ? 'font-semibold text-fg' : state === 'upcoming' ? 'font-medium text-fg-faint' : 'font-medium text-fg-muted',
                  )}
                >
                  {label}
                </span>
                {state === 'skipped' && (
                  <span aria-hidden="true" className="text-[11px] leading-4 text-fg-faint">{t('setup.stepSkipped')}</span>
                )}
              </li>
            );
          })}
        </ol>

        <div className="rounded-xl border border-border bg-surface p-5 shadow-card sm:p-6">
          {!resumed && (
            <div className="flex justify-center py-16 text-fg-muted"><Spinner className="h-6 w-6" /></div>
          )}
          {/* STEP 1 — provider */}
          {resumed && stepKey === 'provider' && (
            <div className="space-y-5">
              <StepHeading title={t('setup.providerTitle')} sub={t('setup.providerSub')} />

              {provError && <Callout tone="danger">{provError}</Callout>}

              {provStep === 'token' && (
                <>
                  {!provType ? (
                    providerTypesFailed
                      ? <div role="alert"><Callout tone="danger">{t('providerForm.typesFailed')}</Callout></div>
                      : <div className="flex justify-center py-6 text-fg-muted"><Spinner className="h-5 w-5" /></div>
                  ) : (
                    <>
                      <ProviderTypePicker types={providerTypes} value={provType.id} onChange={pickProviderType} />
                      <ProviderConfigFields
                        type={provType}
                        values={provValues}
                        onChange={(v) => { setProvValues(v); setProvFieldError(null); setProvTestError(''); }}
                        fieldError={provFieldError}
                        onSubmit={handleTestToken}
                        idPrefix="wiz-provider"
                      />
                      {provTestError && <div role="alert"><Callout tone="danger">{provTestError}</Callout></div>}
                      <ProviderPermissions type={provType} />
                    </>
                  )}

                  <WizardFooter>
                    <Button variant="secondary" onClick={skipStep}>{t('setup.skipForNow')}</Button>
                    <Button onClick={handleTestToken} loading={provTestLoading} disabled={!provType}>
                      {provTestLoading ? t('common.connecting') : t('common.connect')}
                    </Button>
                  </WizardFooter>
                </>
              )}

              {provStep === 'zones' && (
                <>
                  <Callout tone="success">{provManual ? t('providerForm.connected') : t('setup.tokenValid', { count: provZones.length })}</Callout>
                  {provManual ? (
                    <ManualZonesInput id="wiz-zones" value={provZoneText} onChange={setProvZoneText} />
                  ) : (
                    <div>
                      <span className="mb-2 flex items-center gap-1.5 text-sm font-medium text-fg">
                        {t('setup.zonesToManage')} <HelpTip term="zone" />
                      </span>
                      <MultiSelect
                        items={provZones.map((z) => ({ id: z.id, label: z.name, meta: `${z.id.slice(0, 8)}…` }))}
                        selected={selectedZones}
                        onChange={setSelectedZones}
                      />
                      <p className="mt-1.5 text-xs text-fg-muted">{t('setup.manageHint')}</p>
                    </div>
                  )}
                  <WizardFooter onBack={() => { setProvStep('token'); setProvZones([]); }}>
                    <Button onClick={handleSaveZones} loading={provSaveLoading} disabled={!provZonesReady}>
                      {provSaveLoading ? t('setup.adding') : t('setup.addZones', { count: provChosenZones.length })}
                    </Button>
                  </WizardFooter>
                </>
              )}

              {provStep === 'saved' && (
                <>
                  <Callout tone="success" title={t('setup.zonesAdded', { count: zonesCreated.length })}>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {zonesCreated.map((name) => (
                        <span key={name} className="rounded-md bg-success/15 px-2 py-0.5 text-xs font-medium">{name}</span>
                      ))}
                    </div>
                  </Callout>
                  <WizardFooter>
                    <Button onClick={goNext}>{t('common.continue')}</Button>
                  </WizardFooter>
                </>
              )}
            </div>
          )}

          {/* STEP 2 — TLS / ACME contact email */}
          {resumed && stepKey === 'tls' && (
            <div className="space-y-5">
              <StepHeading title={t('setup.tlsTitle')} sub={t('setup.tlsSub')} />

              {acmeError && <div role="alert"><Callout tone="danger">{acmeError}</Callout></div>}

              <div>
                <Field label={t('setup.tlsEmailLabel')} htmlFor="wiz-acme">
                  <Input
                    id="wiz-acme"
                    type="email"
                    value={acmeEmail}
                    onChange={(e) => { setAcmeEmail(e.target.value); setAcmeError(''); }}
                    onBlur={() => setAcmeTouched(true)}
                    onKeyDown={(e) => { if (e.key === 'Enter') handleSaveAcme(); }}
                    placeholder="you@example.com"
                    autoComplete="email"
                    aria-invalid={acmeTouched && acmeInvalid ? true : undefined}
                    aria-describedby={acmeTouched && acmeInvalid ? 'wiz-acme-hint' : undefined}
                  />
                  {acmeTouched && acmeInvalid && (
                    <p id="wiz-acme-hint" className="mt-1.5 text-xs text-danger-fg">{t('setup.tlsEmailInvalid')}</p>
                  )}
                </Field>
                {/* What happens without an address and who gets it: on request only. */}
                <details className="group mt-3 text-xs text-fg-muted">
                  <summary className="inline-flex min-h-8 cursor-pointer list-none items-center gap-1 font-medium hover:text-fg [&::-webkit-details-marker]:hidden">
                    <ChevronRight className="h-3.5 w-3.5 transition-transform group-open:rotate-90" aria-hidden="true" />
                    {t('setup.tlsLearnMore')}
                  </summary>
                  <p className="mt-1 leading-5">{t('setup.tlsEmailHelp')}</p>
                  <p className="mt-1.5 leading-5">{t('setup.tlsPrivacyBody')}</p>
                </details>
              </div>

              <WizardFooter onBack={goBack}>
                {acmeEmail.trim() === '' ? (
                  <Button variant="secondary" onClick={skipStep}>{t('setup.tlsSkip')}</Button>
                ) : (
                  <Button onClick={handleSaveAcme} loading={acmeSaving} disabled={acmeTouched && acmeInvalid}>{t('common.continue')}</Button>
                )}
              </WizardFooter>
            </div>
          )}

          {/* STEP 3 — agent */}
          {resumed && stepKey === 'agent' && (
            <div className="space-y-5">
              <StepHeading title={t('setup.agentTitle')} sub={t('setup.agentSub')} />

              {/* Once an agent is in, the step is done: the install form only comes
                  back, empty, for another agent. */}
              {agentAdopted && (
                <Callout tone="success" title={t('setup.agentConnected', { names: adoptedNames.join(', '), count: adoptedNames.length })}>
                  {!addAnother && (
                    <Button variant="secondary" size="sm" className="mt-2" onClick={() => setAddAnother(true)}>
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" /> {t('setup.connectAnother')}
                    </Button>
                  )}
                </Callout>
              )}

              {/* The same install panel and approve dialog as on the Agents page. */}
              {(!agentAdopted || addAnother) && (
                <AddAgentBody
                  key={adoptedNames.length}
                  agents={agents}
                  zones={zones}
                  onRefresh={pollAgents}
                  onApprove={setAdoptAgent}
                />
              )}
              <ApproveAgentDialog
                agent={adoptAgent}
                agents={agents}
                zones={zones}
                onClose={() => setAdoptAgent(null)}
                onApproved={(_agent, name) => {
                  setAdoptedNames((prev) => [...prev, name]);
                  setAddAnother(false);
                  setAdoptAgent(null);
                  pollAgents();
                }}
              />

              <WizardFooter onBack={goBack}>
                {agentAdopted ? (
                  <Button onClick={goNext}>{t('common.continue')}</Button>
                ) : (
                  <Button variant="secondary" onClick={skipStep}>{t('setup.skipForNow')}</Button>
                )}
              </WizardFooter>
            </div>
          )}

          {/* STEP 4 — done */}
          {resumed && stepKey === 'done' && !summaryLoaded && (
            <div className="flex justify-center py-16 text-fg-muted"><Spinner className="h-6 w-6" /></div>
          )}
          {resumed && stepKey === 'done' && summaryLoaded && (
            <div>
              <div className="text-center">
                <div
                  className={cn(
                    'mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-full',
                    allConfigured ? 'bg-success-soft text-success-fg' : 'bg-surface-2 text-fg-muted',
                  )}
                >
                  {allConfigured
                    ? <Check className="h-6 w-6" strokeWidth={2.5} aria-hidden="true" />
                    : <ListChecks className="h-6 w-6" aria-hidden="true" />}
                </div>
                <h2 className="font-display text-lg font-bold text-fg">{allConfigured ? t('setup.allSet') : t('setup.partialTitle')}</h2>
                {!allConfigured && <p className="mt-1.5 text-sm text-fg-muted">{t('setup.partialSub')}</p>}
              </div>

              <ul className="mt-6 divide-y divide-border rounded-lg border border-border">
                <SummaryItem label={t('setup.summaryZones')} value={summary.zones.length > 0 ? summary.zones.join(', ') : null} />
                <SummaryItem label={t('setup.summaryTls')} value={summary.acmeEmail || null} />
                <SummaryItem label={t('setup.summaryAgents')} value={summary.agents.length > 0 ? summary.agents.join(', ') : null} />
              </ul>
              {!allConfigured && <p className="mt-3 text-xs text-fg-muted">{t('setup.addLater')}</p>}

              {summary.agents.length > 0 ? (
                <div className="mt-6 flex flex-col gap-2">
                  <Button onClick={() => handleFinish(firstDomainPath)} loading={completing} className="w-full">{t('setup.firstDomain')}</Button>
                  <Button variant="ghost" onClick={() => handleFinish()} disabled={completing} className="w-full">{t('setup.goDashboard')}</Button>
                </div>
              ) : (
                <Button onClick={() => handleFinish()} loading={completing} className="mt-6 w-full">{t('setup.goDashboard')}</Button>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function StepHeading({ title, sub }: { title: string; sub: string }) {
  return (
    <div>
      <h2 className="font-display text-lg font-bold text-fg">{title}</h2>
      <p className="mt-1 text-sm text-fg-muted">{sub}</p>
    </div>
  );
}

// WizardFooter keeps the action row identical on every step: Back on the left
// (when there is a previous screen), the forward actions on the right with the
// primary one last.
function WizardFooter({ onBack, children }: { onBack?: () => void; children: ReactNode }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
      {onBack ? <Button variant="secondary" onClick={onBack}>{t('common.back')}</Button> : <span />}
      <div className="ml-auto flex flex-wrap items-center justify-end gap-2">{children}</div>
    </div>
  );
}

function SummaryItem({ label, value }: { label: string; value: string | null }) {
  const { t } = useTranslation();
  return (
    <li className="flex items-center justify-between gap-3 px-4 py-3">
      <span className="shrink-0 text-sm font-medium text-fg">{label}</span>
      {value ? (
        <span className="flex min-w-0 items-center gap-1.5 text-sm text-success-fg">
          <Check className="h-4 w-4 shrink-0" strokeWidth={2.5} aria-hidden="true" />
          <span className="truncate" title={value}>{value}</span>
        </span>
      ) : (
        <span className="flex items-center gap-1.5 text-sm text-warning-fg">
          <TriangleAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
          {t('setup.summaryMissing')}
        </span>
      )}
    </li>
  );
}
