import { useState, useEffect, useRef, useCallback, type ReactNode } from 'react';
import { useTranslation, Trans } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { api } from '../lib/api';
import { agentInstallCommand, agentInstallPlaceholders, ORCHESTRATOR_URL_PLACEHOLDER } from '../lib/install';
import { cn } from '../lib/cn';
import type { Agent, Zone } from '../lib/types';
import type { TestProviderZone } from '../lib/api';
import { Check, Minus, Lock, TriangleAlert, ListChecks } from 'lucide-react';
import Button, { Spinner } from '../components/Button';
import { Field, Input, PasswordInput } from '../components/Field';
import Callout from '../components/Callout';
import HelpTip from '../components/HelpTip';
import BrandMark from '../components/BrandMark';
import MultiSelect from '../components/MultiSelect';
import StatusBadge from '../components/StatusBadge';
import { CommandBlock } from '../components/CommandBlock';
import { formatVersion } from '../lib/utils';
import { useHelp } from '../components/help-context';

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

const CF_TOKEN_URL = 'https://dash.cloudflare.com/?to=/:account/api-tokens';

// localHostname returns the hostname when the URL points at the local machine,
// which an agent on a separate edge server cannot reach.
function localHostname(url: string): string | null {
  try {
    const host = new URL(url.trim()).hostname;
    if (host === 'localhost' || host.endsWith('.localhost') || host === '[::1]' || host.startsWith('127.')) return host;
  } catch { /* not a URL yet */ }
  return null;
}

interface Summary {
  zones: string[];
  acmeEmail: string;
  agents: string[];
  servers: number;
}

// Loose shape check, the same one an <input type="email"> applies: catches
// "kein-mail" or a missing domain before Let's Encrypt refuses the account.
const EMAIL_RE = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;

// zonesForFqdn returns the zones an agent hostname lies in (edge1.example.com
// lies in example.com). Those are the zones the agent's A record can go into.
function zonesForFqdn(fqdn: string, zones: Zone[]): Zone[] {
  const f = fqdn.trim().toLowerCase().replace(/\.$/, '');
  return zones.filter((z) => {
    const n = z.name.toLowerCase();
    return f === n || f.endsWith(`.${n}`);
  });
}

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
  const [provApiToken, setProvApiToken] = useState('');
  const [provTestLoading, setProvTestLoading] = useState(false);
  const [provTestError, setProvTestError] = useState('');
  const [provZones, setProvZones] = useState<TestProviderZone[]>([]);
  const [selectedZones, setSelectedZones] = useState<Set<string>>(new Set());
  const [provSaveLoading, setProvSaveLoading] = useState(false);
  const [provError, setProvError] = useState('');
  const [zonesCreated, setZonesCreated] = useState<string[]>([]);
  const [provStep, setProvStep] = useState<'token' | 'zones' | 'saved'>('token');
  const provType = 'cloudflare';

  // Agent step
  const [agents, setAgents] = useState<Agent[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const stepKey = STEPS[currentStep].key;
  const pollingAgents = stepKey === 'agent';

  // TLS / ACME step
  const [acmeEmail, setAcmeEmail] = useState('');
  const [acmeSaved, setAcmeSaved] = useState('');
  const [acmeSaving, setAcmeSaving] = useState(false);
  const [acmeError, setAcmeError] = useState('');
  const [acmeTouched, setAcmeTouched] = useState(false);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const [orchestratorUrl, setOrchestratorUrl] = useState(window.location.origin);
  const [agentFqdn, setAgentFqdn] = useState('');
  const [waitedLong, setWaitedLong] = useState(false);
  const [adoptingId, setAdoptingId] = useState<string | null>(null);
  const [adoptName, setAdoptName] = useState('');
  const [adoptZoneIds, setAdoptZoneIds] = useState<Set<string>>(new Set());
  const [adoptDnsMode, setAdoptDnsMode] = useState<'static' | 'ddns'>('static');
  const [adoptLoading, setAdoptLoading] = useState(false);
  const [adoptError, setAdoptError] = useState('');
  const [adoptedNames, setAdoptedNames] = useState<string[]>([]);
  const agentAdopted = adoptedNames.length > 0;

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

  useEffect(() => {
    if (STEPS[currentStep].key === 'agent') {
      fetchZones();
      pollAgents();
      pollRef.current = setInterval(pollAgents, 3000);
      const t = setTimeout(() => setWaitedLong(true), 30000);
      return () => {
        if (pollRef.current) clearInterval(pollRef.current);
        clearTimeout(t);
      };
    }
    if (pollRef.current) clearInterval(pollRef.current);
  }, [currentStep, fetchZones, pollAgents]);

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
    if (!provApiToken.trim()) { setProvTestError(t('setup.tokenRequired')); return; }
    setProvTestLoading(true);
    setProvTestError('');
    setProvZones([]);
    try {
      const result = await api.testProvider({ type: provType, config: { api_token: provApiToken } });
      if (!result.valid) { setProvTestError(result.message); return; }
      if (result.zones && result.zones.length > 0) {
        setProvZones(result.zones);
        setSelectedZones(new Set(result.zones.map((z) => z.id)));
        setProvStep('zones');
      } else {
        setProvTestError(t('setup.noZones'));
      }
    } catch (err) {
      setProvTestError(err instanceof Error ? err.message.replace(/^API error \d+:\s*/, '') : t('setup.connFailed'));
    } finally {
      setProvTestLoading(false);
    }
  }

  async function handleSaveZones() {
    if (selectedZones.size === 0) return;
    setProvSaveLoading(true);
    setProvError('');
    try {
      const chosen = provZones.filter((z) => selectedZones.has(z.id)).map((z) => ({ external_id: z.id, name: z.name }));
      // Zones that are already connected (the same token entered again) are
      // reused; a provider is only added for zones that are new.
      const known = new Set((await api.listAllZones()).map((z) => z.external_id));
      const fresh = chosen.filter((z) => !known.has(z.external_id));
      if (fresh.length > 0) {
        const provider = await api.createProvider({ type: provType, name: provType, config: { api_token: provApiToken } });
        await api.createZonesBatch({ provider_id: provider.id, zones: fresh });
      }
      setZonesCreated(chosen.map((z) => z.name));
      setProvStep('saved');
    } catch (err) {
      setProvError(err instanceof Error ? err.message.replace(/^API error \d+:\s*/, '') : t('setup.saveFailed'));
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
      setAcmeError(err instanceof Error ? err.message.replace(/^API error \d+:\s*/, '') : t('setup.saveFailed'));
    } finally {
      setAcmeSaving(false);
    }
  }

  async function startAdopt(agent: Agent) {
    setAdoptingId(agent.id);
    setAdoptName(agent.fqdn);
    // Preselect the zones the agent's hostname lies in, or the only zone there
    // is: approving without a zone leaves the agent without its A record.
    const zs = zones.length > 0 ? zones : await api.listAllZones().catch(() => [] as Zone[]);
    if (zs !== zones) setZones(zs);
    const match = zonesForFqdn(agent.fqdn, zs);
    const pre = match.length > 0 ? match : zs.length === 1 ? zs : [];
    setAdoptZoneIds(new Set(pre.map((z) => z.id)));
    setAdoptDnsMode('static');
    setAdoptError('');
  }

  async function handleConfirmAdopt() {
    if (!adoptingId) return;
    const agent = agents.find((a) => a.id === adoptingId);
    setAdoptLoading(true);
    setAdoptError('');
    try {
      await api.adoptAgent(adoptingId, {
        name: adoptName || undefined,
        zone_ids: adoptZoneIds.size > 0 ? [...adoptZoneIds] : undefined,
        dns_mode: adoptDnsMode,
      });
      setAdoptedNames((prev) => [...prev, adoptName || agent?.fqdn || adoptingId]);
      setAdoptingId(null);
      pollAgents();
    } catch (err) {
      setAdoptError(err instanceof Error ? err.message.replace(/^API error \d+:\s*/, '') : t('setup.adoptFailed'));
    } finally {
      setAdoptLoading(false);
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

  const installCommand = agentInstallCommand(orchestratorUrl, agentFqdn);
  const installMissing = agentInstallPlaceholders(orchestratorUrl, agentFqdn);
  const copyBlockedReason =
    installMissing.length === 2 ? t('setup.copyNeedsBoth')
      : installMissing.length === 1
        ? installMissing[0] === ORCHESTRATOR_URL_PLACEHOLDER ? t('setup.copyNeedsUrl') : t('setup.copyNeedsFqdn')
        : undefined;
  const localHost = localHostname(orchestratorUrl);

  const pendingAgents = agents.filter((a) => a.status === 'pending');

  const summary: Summary = serverSummary ?? { zones: zonesCreated, acmeEmail: acmeSaved, agents: adoptedNames, servers: 0 };
  // A domain needs an agent; without a server the domain dialog has nothing to
  // point at, so the first stop is adding one and the domain follows from there.
  const firstDomainPath = summary.servers > 0 ? '/domains?new=1' : '/servers?add=1&next=domain';
  const acmeInvalid = acmeEmail.trim() !== '' && !EMAIL_RE.test(acmeEmail.trim());
  const adoptAgent = agents.find((a) => a.id === adoptingId);
  const adoptOutsideZones = !!adoptAgent && adoptZoneIds.size > 0
    && zonesForFqdn(adoptAgent.fqdn, zones.filter((z) => adoptZoneIds.has(z.id))).length === 0;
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
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                    <span className="text-fg-muted">{t('setup.provider')}:</span>
                    <span className="font-medium text-fg">Cloudflare</span>
                    <span className="rounded bg-surface-2 px-1.5 py-0.5 text-xs text-fg-muted">{t('setup.moreSoon')}</span>
                  </div>

                  <Field
                    label={t('setup.apiToken')}
                    htmlFor="wiz-token"
                    help="api-token"
                    hint={<Trans i18nKey="setup.tokenHint" components={[<strong className="font-semibold text-fg-muted" />, <strong className="font-semibold text-fg-muted" />]} />}
                  >
                    <PasswordInput
                      id="wiz-token"
                      value={provApiToken}
                      onChange={(e) => { setProvApiToken(e.target.value); setProvTestError(''); }}
                      className="font-mono placeholder:font-sans"
                      placeholder={t('setup.tokenPlaceholder')}
                      autoComplete="off"
                      aria-invalid={provTestError ? true : undefined}
                      onKeyDown={(e) => { if (e.key === 'Enter') handleTestToken(); }}
                    />
                  </Field>

                  {provTestError && <div role="alert"><Callout tone="danger">{provTestError}</Callout></div>}

                  <Callout tone="neutral" title={<span className="font-semibold text-fg">{t('setup.whereTitle')}</span>}>
                    <Trans
                      i18nKey="setup.whereBody"
                      components={[
                        <a href={CF_TOKEN_URL} target="_blank" rel="noreferrer" className="font-medium text-accent hover:underline" />,
                        <strong className="font-semibold text-fg" />,
                        <strong className="font-semibold text-fg" />,
                        <button type="button" onClick={() => openHelp('cloudflare-token')} className={helpLink} />,
                      ]}
                    />
                  </Callout>

                  <WizardFooter>
                    <Button variant="secondary" onClick={skipStep}>{t('setup.skipForNow')}</Button>
                    <Button onClick={handleTestToken} loading={provTestLoading}>
                      {provTestLoading ? t('common.connecting') : t('common.connect')}
                    </Button>
                  </WizardFooter>
                </>
              )}

              {provStep === 'zones' && (
                <>
                  <Callout tone="success">{t('setup.tokenValid', { count: provZones.length })}</Callout>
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
                  <WizardFooter onBack={() => { setProvStep('token'); setProvZones([]); }}>
                    <Button onClick={handleSaveZones} loading={provSaveLoading} disabled={selectedZones.size === 0}>
                      {provSaveLoading ? t('setup.adding') : t('setup.addZones', { count: selectedZones.size })}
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
                    aria-describedby="wiz-acme-hint"
                  />
                  <p id="wiz-acme-hint" className={cn('mt-1.5 text-xs', acmeTouched && acmeInvalid ? 'text-danger-fg' : 'text-fg-faint')}>
                    {acmeTouched && acmeInvalid ? t('setup.tlsEmailInvalid') : t('setup.tlsEmailHelp')}
                  </p>
                </Field>
                <p className="mt-3 flex gap-2 text-xs leading-5 text-fg-muted">
                  <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{t('setup.tlsPrivacyBody')}</span>
                </p>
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

              <div>
                <Field label={t('setup.orchestratorUrl')} htmlFor="wiz-orch" help="orchestrator-url" hint={t('setup.orchestratorHint')}>
                  <Input
                    id="wiz-orch"
                    value={orchestratorUrl}
                    onChange={(e) => setOrchestratorUrl(e.target.value)}
                    className="font-mono placeholder:font-sans"
                    placeholder="https://nurproxy.example.com"
                  />
                </Field>
                {localHost && (
                  <div className="mt-2">
                    <Callout tone="warning">{t('setup.orchestratorLocal', { host: localHost })}</Callout>
                  </div>
                )}
              </div>

              <Field label={t('setup.fqdnLabel')} htmlFor="wiz-fqdn" help="fqdn" hint={t('setup.fqdnHint')}>
                <Input
                  id="wiz-fqdn"
                  value={agentFqdn}
                  onChange={(e) => setAgentFqdn(e.target.value)}
                  className="font-mono placeholder:font-sans"
                  placeholder={t('setup.fqdnPlaceholder')}
                />
              </Field>

              <CommandBlock
                text={installCommand}
                label={t('setup.runThis')}
                explanation={t('setup.installExplain')}
                placeholders={installMissing}
                copyBlockedReason={copyBlockedReason}
              />

              {agentAdopted && (
                <Callout tone="success" title={t('setup.agentAdopted')}>{t('setup.agentAdoptedBody')}</Callout>
              )}

              {pendingAgents.length === 0 ? (
                !agentAdopted && (
                  <div role="status" className="rounded-lg border border-dashed border-border-strong px-4 py-3">
                    <div className="flex items-center gap-3">
                      {pollingAgents && <Spinner className="h-4 w-4 shrink-0 text-accent" />}
                      <div className="min-w-0">
                        <p className="text-sm text-fg">{t('setup.waiting')}</p>
                        <p className="text-xs text-fg-muted">{t('setup.checking')}</p>
                      </div>
                    </div>
                    {waitedLong && (
                      <div className="mt-3">
                        <Callout tone="warning" title={t('setup.notShowing')}>
                          <ul className="mt-1 list-disc space-y-1 pl-4 text-xs">
                            <li>{t('setup.troubleReach', { url: orchestratorUrl.trim() || t('setup.orchestratorFallback') })}</li>
                            <li>{t('setup.troubleFirewall')}</li>
                            <li>{t('setup.troubleLogs')}</li>
                          </ul>
                          <button type="button" onClick={() => openHelp('agent-reachability')} className="mt-1.5 inline-block font-medium underline">{t('setup.troubleGuide')}</button>
                        </Callout>
                      </div>
                    )}
                  </div>
                )
              ) : (
                <div className="space-y-3">
                  <p className="flex items-center gap-1.5 text-sm font-medium text-fg">
                    {t('setup.waitingApproval', { count: pendingAgents.length })} <HelpTip term="adoption" />
                  </p>
                  {pendingAgents.map((agent) => (
                    <div key={agent.id} className="rounded-lg border border-border bg-surface-2 p-4">
                      <div className="flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <p className="truncate font-medium text-fg">{agent.fqdn}</p>
                            <StatusBadge status={agent.status} />
                          </div>
                          <p className="mt-0.5 text-xs text-fg-muted">
                            {agent.public_ip && `IP ${agent.public_ip}`}{agent.version && ` · ${formatVersion(agent.version)}`}
                          </p>
                        </div>
                        {adoptingId !== agent.id && <Button size="sm" onClick={() => startAdopt(agent)}>{t('setup.approve')}</Button>}
                      </div>

                      {adoptingId === agent.id && (
                        <div className="mt-4 space-y-3 border-t border-border pt-4">
                          {adoptError && <div role="alert"><Callout tone="danger">{adoptError}</Callout></div>}
                          <Field label={t('setup.displayName')} htmlFor="wiz-adopt-name">
                            <Input id="wiz-adopt-name" value={adoptName} onChange={(e) => setAdoptName(e.target.value)} placeholder={t('setup.displayNamePh')} />
                          </Field>
                          <Field label={t('setup.dnsZones')} help="zone">
                            <MultiSelect
                              items={zones.map((z) => ({ id: z.id, label: z.name }))}
                              selected={adoptZoneIds}
                              onChange={setAdoptZoneIds}
                              maxHeightClass="max-h-36"
                              emptyHint={t('setup.noZonesYet')}
                            />
                          </Field>
                          {zones.length > 0 && (adoptZoneIds.size === 0 || adoptOutsideZones) && (
                            <Callout tone="warning">
                              {adoptZoneIds.size === 0 ? t('setup.adoptNoZone') : t('setup.adoptOutsideZone', { fqdn: agent.fqdn })}
                            </Callout>
                          )}
                          <Field label={t('setup.dnsMode')} help="dns-mode">
                            <div className="flex gap-4">
                              <label className="flex min-h-8 cursor-pointer items-center gap-2 text-sm text-fg">
                                <input type="radio" name="wiz-dns-mode" checked={adoptDnsMode === 'static'} onChange={() => setAdoptDnsMode('static')} />
                                {t('setup.static')}
                              </label>
                              <label className="flex min-h-8 cursor-pointer items-center gap-2 text-sm text-fg">
                                <input type="radio" name="wiz-dns-mode" checked={adoptDnsMode === 'ddns'} onChange={() => setAdoptDnsMode('ddns')} />
                                {t('setup.ddns')}
                              </label>
                            </div>
                          </Field>
                          <div className="flex justify-end gap-2">
                            <Button variant="secondary" size="sm" onClick={() => setAdoptingId(null)}>{t('common.cancel')}</Button>
                            <Button size="sm" onClick={handleConfirmAdopt} loading={adoptLoading}>{t('setup.approveAgent')}</Button>
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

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
                <p className="mt-1.5 text-sm text-fg-muted">{allConfigured ? t('setup.whatConfigured') : t('setup.partialSub')}</p>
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
