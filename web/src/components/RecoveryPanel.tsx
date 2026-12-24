import { useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronRight, CircleCheck, TriangleAlert } from 'lucide-react';
import type { Agent, HardRecoveryPlan, RecoveryDiagnostic, RecoveryHelperStatus, RecoveryOperation } from '../lib/types';
import { api } from '../lib/api';
import { formatDateTime, formatRelativeTime } from '../lib/utils';
import { diagnosticBreaker, diagnosticHostPath, diagnosticLocation, diagnosticResolutionLabelKey, diagnosticStateLabelKey, hardPlanAvailability, hardRepairHostWide, helperBootstrapCommand, helperEnrollmentNeeded, helperHostNames, helperMissingNoteKey, namedInstance, newestHardPlan, openDiagnostics, parseHelperHello, recoveryErrorCode, recoveryHistory, RecoveryHistoryCardSummary, recoveryOperationTerminal, recoveryPollMs, repairAvailability, type RecoveryErrorKind } from '../lib/recovery-ui';
import { usePolling } from '../lib/usePolling';
import { agentOrchestratorUrl } from '../lib/install';
import { useAgentUrl } from '../lib/useAgentUrl';
import { useToast, errMessage } from './toast-context';
import Button from './Button';
import Callout from './Callout';
import { CommandBlock } from './CommandBlock';
import ConfirmDialog from './ConfirmDialog';
import { Select, Textarea } from './Field';
import { LogLinks } from './LogTailViewer';

interface RecoveryPanelProps {
  agent: Agent;
  onAgentChanged: () => void;
}

/**
 * For a diagnosis that the host's proxy service is not running, the systemctl
 * command that starts it; undefined for anything else. Apache's unit is
 * "httpd" on the Red Hat family and "apache2" elsewhere.
 */
function startServiceCommand(agent: Agent, diagnostic: RecoveryDiagnostic): string | undefined {
  const stopped = diagnostic.code === 'proxy_not_running' || /\bservice (is )?(stopped|not running|inactive)\b/i.test(diagnostic.summary);
  if (!stopped) return undefined;
  const kind = agent.proxy_detection?.kind || /\b(nginx|apache|caddy)\b/i.exec(diagnostic.summary)?.[1]?.toLowerCase();
  // The built-in Caddy belongs to the agent; its own callout says how to bring it back.
  if (!kind || (kind === 'caddy' && agent.proxy_mode !== 'existing')) return undefined;
  const distro = agent.proxy_permissions?.runtime_env?.distro ?? '';
  const unit = kind === 'apache' ? (/rhel|centos|fedora|rocky|alma|amzn/i.test(distro) ? 'httpd' : 'apache2') : kind;
  return `sudo systemctl start ${unit}`;
}

const severityTone = (severity: RecoveryDiagnostic['severity']) =>
  severity === 'critical' || severity === 'error' ? 'danger' : severity === 'warning' ? 'warning' : 'info';

function OperationDetails({ operation }: { operation: RecoveryOperation }) {
  const { t } = useTranslation();
  const details = operation;
  return (
    <div className="mt-2 pl-3">
      <dl className="grid gap-2 text-xs sm:grid-cols-2">
        <div><dt className="text-fg-faint">{t('recovery.action')}</dt><dd className="text-fg-muted">{t(`recovery.actions.${details.action}`)}</dd></div>
        <div><dt className="text-fg-faint">{t('recovery.source')}</dt><dd className="text-fg-muted">{t(`recovery.sources.${details.source}`)}</dd></div>
        <div><dt className="text-fg-faint">{t('recovery.operationId')}</dt><dd className="break-all font-mono text-fg-muted">{details.operation_id}</dd></div>
        <div><dt className="text-fg-faint">{t('recovery.started')}</dt><dd className="text-fg-muted">{formatDateTime(details.started_at)}</dd></div>
        <div><dt className="text-fg-faint">{t('recovery.finished')}</dt><dd className="text-fg-muted">{details.finished_at ? formatDateTime(details.finished_at) : t('recovery.inProgress')}</dd></div>
        <div><dt className="text-fg-faint">{t('recovery.snapshot')}</dt><dd className="break-all text-fg-muted">{details.snapshot_reference || '—'}</dd></div>
        <div><dt className="text-fg-faint">{t('recovery.validation')}</dt><dd className="text-fg-muted">{details.validation_outcome || '—'}</dd></div>
        <div><dt className="text-fg-faint">{t('recovery.rollback')}</dt><dd className="text-fg-muted">{details.rollback_outcome || '—'}</dd></div>
        <div><dt className="text-fg-faint">{t('recovery.operationError')}</dt><dd className={details.error ? 'text-danger-fg' : 'text-fg-muted'}>{details.error || '—'}</dd></div>
      </dl>
      <p className="mt-3 text-xs font-medium text-fg-muted">{t('recovery.steps')}</p>
      {details.steps.length > 0 ? (
        <ol className="mt-1 space-y-1 border-l border-border pl-3">
          {details.steps.map((step, index) => (
            <li key={`${step.at}-${index}`} className="text-xs text-fg-muted">
              <span className="font-medium text-fg">{t(`recovery.states.${step.state}`)}</span> — {step.summary} · {formatDateTime(step.at)}
            </li>
          ))}
        </ol>
      ) : <p className="mt-1 text-xs text-fg-faint">—</p>}
    </div>
  );
}

export default function RecoveryPanel({ agent, onAgentChanged }: RecoveryPanelProps) {
  const { t } = useTranslation();
  const toast = useToast();
  const [active, setActive] = useState<RecoveryDiagnostic[]>([]);
  const [diagnostics, setDiagnostics] = useState<RecoveryDiagnostic[]>([]);
  const [operations, setOperations] = useState<RecoveryOperation[]>([]);
  const [hardPlans, setHardPlans] = useState<HardRecoveryPlan[]>([]);
  const [helperStatus, setHelperStatus] = useState<RecoveryHelperStatus | null>(null);
  const managedBreaker = helperStatus?.enrolled ? helperStatus.managed_apply_breaker : undefined;
  const managedLeftovers = helperStatus?.enrolled ? helperStatus.managed_apply_leftovers : undefined;
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [repair, setRepair] = useState<RecoveryDiagnostic | null>(null);
  const [repairing, setRepairing] = useState(false);
  // Which action failed decides the title: a failed repair, a refused
  // privileged-plan confirmation and a rejected helper enrollment are different
  // problems with different next steps. Enrollment errors sit at the paste field.
  const [operationError, setOperationError] = useState<{ kind: RecoveryErrorKind; code: string; message: string } | null>(null);
  const [policySaving, setPolicySaving] = useState(false);
  const [hardConfirm, setHardConfirm] = useState<{ plan: HardRecoveryPlan; phase: 1 | 2 } | null>(null);
  const [hardConfirming, setHardConfirming] = useState(false);
  const [helperHello, setHelperHello] = useState('');
  const [helperEnrolling, setHelperEnrolling] = useState(false);
  const [enrollOpen, setEnrollOpen] = useState(false);
  // Settings → Address for agents, loaded once a helper could be enrolled so
  // the bootstrap command is ready by the time its card opens.
  const agentUrl = useAgentUrl(!!helperStatus && !helperStatus.enrolled);
  const [helloError, setHelloError] = useState('');
  const [policyOpen, setPolicyOpen] = useState(false);

  const fetchRecovery = useCallback(async () => {
    try {
      const [allList, operationList, hardPlanList, currentHelperStatus] = await Promise.all([
        api.listRecoveryDiagnostics(agent.id, true, 100),
        api.listRecoveryOperations(agent.id),
        api.listHardRecoveryPlans(agent.id),
        api.getRecoveryHelperStatus(agent.id),
      ]);
      setActive(openDiagnostics(allList));
      setDiagnostics(allList);
      setOperations(operationList);
      setHardPlans(hardPlanList);
      setHelperStatus(currentHelperStatus);
      setLoadError('');
    } catch (error) {
      setLoadError(errMessage(error, t('recovery.loadFailed')));
    } finally {
      setLoading(false);
    }
  }, [agent.id, t]);

  const hardExecutionActive = hardPlans.some((plan) => !plan.signed_helper_receipt && (!!plan.signed_execution_grant || plan.confirmation_event_ids.length > 0));
  const nonTerminal = operations.some((operation) => !recoveryOperationTerminal(operation)) || hardExecutionActive;
  // Fast only while a repair or privileged plan runs; the operator's own
  // actions reload right away, so idle the panel only needs to catch findings
  // the agent reports on its own.
  usePolling(fetchRecovery, recoveryPollMs(nonTerminal), { keepAliveWhenHidden: nonTerminal });

  const activeIDs = useMemo(() => new Set(active.map((diagnostic) => diagnostic.id)), [active]);

  async function confirmRepair() {
    if (!repair || !repair.proposed_action) return;
    setRepairing(true);
    setOperationError(null);
    try {
      const operation = await api.createRecoveryRepair(agent.id, repair.id, repair.proposed_action);
      setOperations((current) => [operation, ...current.filter((item) => item.operation_id !== operation.operation_id)]);
      setRepair(null);
      toast.success(t('recovery.repairStarted'));
      await fetchRecovery();
    } catch (error) {
      const code = recoveryErrorCode(error);
      setOperationError({ kind: 'repair', code, message: errMessage(error, t('recovery.repairFailed')) });
      setRepair(null);
    } finally {
      setRepairing(false);
    }
  }

  async function updatePolicy(mode: 'inherit' | 'enabled' | 'disabled') {
    setPolicySaving(true);
    try {
      await api.setAgentSafeAutoRepair(agent.id, mode);
      toast.success(t('recovery.policySaved'));
      onAgentChanged();
    } catch (error) {
      toast.error(errMessage(error, t('recovery.policySaveFailed')));
    } finally {
      setPolicySaving(false);
    }
  }

  async function confirmHardRepair(freshPassword?: string) {
    if (!hardConfirm) return;
    setHardConfirming(true);
    setOperationError(null);
    try {
      const updated = await api.confirmHardRecoveryPlan(
        agent.id,
        hardConfirm.plan.helper_plan_id,
        hardConfirm.phase,
        crypto.randomUUID(),
        hardConfirm.plan.display_plan_hash,
        freshPassword,
      );
      setHardPlans((current) => [updated, ...current.filter((plan) => plan.helper_plan_id !== updated.helper_plan_id)]);
      setHardConfirm(null);
      toast.success(t(hardConfirm.phase === 1 ? 'recovery.hardFirstConfirmed' : 'recovery.hardExecutionAuthorized'));
      await fetchRecovery();
    } catch (error) {
      setOperationError({ kind: 'hard', code: recoveryErrorCode(error), message: errMessage(error, t('recovery.hardConfirmFailed')) });
      setHardConfirm(null);
    } finally {
      setHardConfirming(false);
    }
  }

  async function enrollHelper() {
    const parsed = parseHelperHello(helperHello);
    if (!parsed.ok) {
      setHelloError(parsed.reason === 'empty' ? t('recovery.helperHelloRequired') : t('recovery.helperHelloInvalid', { detail: parsed.detail }));
      return;
    }
    setHelperEnrolling(true);
    setOperationError(null);
    setHelloError('');
    try {
      await api.enrollRecoveryHelper(agent.id, parsed.value);
      setHelperHello('');
      toast.success(t('recovery.helperEnrolled'));
      await fetchRecovery();
    } catch (error) {
      setHelloError(errMessage(error, t('recovery.helperEnrollFailed')));
    } finally {
      setHelperEnrolling(false);
    }
  }

  const overrideMode = agent.safe_auto_repair_override == null
    ? 'inherit'
    : agent.safe_auto_repair_override ? 'enabled' : 'disabled';

  const activeDiagnostics = diagnostics.filter((diagnostic) => activeIDs.has(diagnostic.id));
  const resolvedDiagnostics = diagnostics.filter((diagnostic) => !activeIDs.has(diagnostic.id));
  // The helper pins an existing nginx or apache; for anything else it has nothing to do.
  const helperKind = agent.proxy_mode === 'existing' && (agent.proxy_detection?.kind === 'nginx' || agent.proxy_detection?.kind === 'apache')
    ? agent.proxy_detection.kind : undefined;
  const helperNeeded = helperEnrollmentNeeded(activeDiagnostics, agent);
  // Open findings by weight, counted the way the agent list counts them (error and critical are problems).
  const problemCount = activeDiagnostics.filter((d) => d.severity === 'error' || d.severity === 'critical').length;
  const warningCount = activeDiagnostics.length - problemCount;
  // Nothing open: the whole block is one line, the policy behind "Change".
  const quiet = !loading && !loadError && !operationError && activeDiagnostics.length === 0 && !managedBreaker?.open && !managedLeftovers;
  const policySummary = overrideMode === 'inherit'
    ? t('recovery.policyLineInherit', { state: t(agent.safe_auto_repair_effective ? 'recovery.on' : 'recovery.off') })
    : t('recovery.policyLine', { state: t(overrideMode === 'enabled' ? 'recovery.on' : 'recovery.off') });

  function renderDiagnostic(diagnostic: RecoveryDiagnostic) {
    const isActive = activeIDs.has(diagnostic.id);
    const related = recoveryHistory(operations, diagnostic.id);
    const availability = isActive
      ? repairAvailability(agent, diagnostic, operations)
      : { enabled: false, reason: 'diagnostic_resolved' };
    const location = diagnosticLocation(diagnostic);
    const breaker = diagnosticBreaker(diagnostic);
    const validationEscape = breaker.open && breaker.reason === 'rollback_failed_latched';
    const hardPlan = newestHardPlan(hardPlans, diagnostic.id);
    const hardAvailability = hardPlanAvailability(diagnostic, hardPlan);
    const resolutionLabelKey = diagnosticResolutionLabelKey(diagnostic);
    // A named instance's helper only reloads the shared proxy; host-wide
    // privileged fixes (package, firewall, starting the proxy, unit and path
    // repairs) are not registered there.
    const hostWide = hardRepairHostWide(agent, diagnostic);
    // manualOnly: NurProxy has no action for this finding (not its file, a
    // host-wide change a named instance cannot make, or a privileged change
    // without a helper plan); the operator fixes it on the host.
    const manualOnly = diagnostic.hard_change
      ? hostWide || (!hardPlan && (!diagnostic.repair_eligible || !helperStatus?.enrolled))
      : diagnostic.ownership !== 'nurproxy' || !diagnostic.proposed_action;
    const repairOffered = !manualOnly && (diagnostic.hard_change || !!diagnostic.proposed_action);
    const hostPath = diagnosticHostPath(diagnostic);
    const evidenceLine = diagnostic.evidence.split('\n').map((l) => l.trim()).find(Boolean) ?? '';
    const serviceCommand = startServiceCommand(agent, diagnostic);
    return (
      <article key={diagnostic.id} className="rounded-lg border border-border bg-surface-2 p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              {/* An open finding is said by its severity alone; a closed one says "Resolved". */}
              {!isActive && (
                <span className="rounded bg-success-soft px-2 py-0.5 text-xs font-semibold text-success-fg">
                  {t(diagnosticStateLabelKey(false))}
                </span>
              )}
              {isActive && (
                <span className={`rounded px-2 py-0.5 text-xs font-medium ${
                  severityTone(diagnostic.severity) === 'danger' ? 'bg-danger-soft text-danger-fg' :
                  severityTone(diagnostic.severity) === 'warning' ? 'bg-warning-soft text-warning-fg' : 'bg-info-soft text-info-fg'
                }`}>{t(`recovery.severity.${diagnostic.severity}`)}</span>
              )}
            </div>
            <p className="mt-2 font-medium text-fg">{diagnostic.summary}</p>
            <p className="mt-1 text-xs text-fg-faint">
              {t('recovery.lastSeen')} {formatRelativeTime(diagnostic.last_seen_at)} · {t('recovery.occurrences', { count: diagnostic.occurrences })}
            </p>
            {!isActive && resolutionLabelKey && (
              <p className="mt-2 text-xs font-medium text-success-fg">{t('recovery.resolvedBecause')}: {t(resolutionLabelKey)}</p>
            )}
            {related[0] && (
              <p className="mt-2 text-xs text-fg-muted"><RecoveryHistoryCardSummary operation={related[0]} translate={(key) => t(key)} formatTime={formatRelativeTime} /></p>
            )}
            {isActive && related[0] && (related[0].state === 'rolled_back' || related[0].state === 'rollback_failed') && (
              <LogLinks agent={agent} kinds={['agent']} className="mt-2 flex" />
            )}
          </div>
          {repairOffered && (
            diagnostic.hard_change ? (
              <Button
                size="sm"
                disabled={!hardAvailability.enabled || !hardPlan || !hardAvailability.phase}
                onClick={() => hardPlan && hardAvailability.phase && setHardConfirm({ plan: hardPlan, phase: hardAvailability.phase })}
                title={hardAvailability.reason ? t(`recovery.reasons.${hardAvailability.reason}`, { defaultValue: hardAvailability.reason }) : undefined}
              >
                {hardPlan && hardAvailability.phase
                  ? t(hardAvailability.phase === 1 ? `recovery.hardActions.${hardPlan.action}` : 'recovery.hardConfirmAction', { action: t(`recovery.hardActions.${hardPlan.action}`) })
                  : t('recovery.hardDisabled')}
              </Button>
            ) : (
              <Button size="sm" disabled={!availability.enabled} onClick={() => setRepair(diagnostic)} title={availability.reason ? t(`recovery.reasons.${availability.reason}`) : undefined}>
                {validationEscape ? t('recovery.validateRepair') : t('recovery.repair')}
              </Button>
            )
          )}
        </div>

        {/* A stopped host service: the one command that starts it again. */}
        {isActive && serviceCommand && (
          <div className="mt-3"><CommandBlock text={serviceCommand} label={t('recovery.startService')} /></div>
        )}

        {/* Nothing NurProxy can run: say so in plain words and point at the file. */}
        {isActive && manualOnly && (!serviceCommand || hostPath || evidenceLine) && (
          <div className="mt-3 rounded-md border border-border bg-surface px-3 py-2 text-xs text-fg-muted">
            {!serviceCommand && <p>{t('recovery.manualFix')}</p>}
            {hostWide && <p className="mt-1">{t('recovery.instanceHostWide', { instance: agent.instance })}</p>}
            {hostPath && (
              <p className="mt-1">
                {t('recovery.onHost')} <code className="break-all font-mono text-fg">{hostPath}</code>
              </p>
            )}
            {evidenceLine && <p className="mt-1 break-words font-mono text-fg-faint">{evidenceLine}</p>}
          </div>
        )}
        {isActive && !manualOnly && diagnostic.hard_change && !hardAvailability.enabled && hardAvailability.reason && (
          <p className="mt-3 text-xs text-fg-muted">{t(`recovery.reasons.${hardAvailability.reason}`, { defaultValue: diagnostic.repair_refusal_code || hardAvailability.reason })}</p>
        )}
        {isActive && !manualOnly && !diagnostic.hard_change && !availability.enabled && availability.reason && (
          <p className="mt-3 text-xs text-fg-muted">{t(`recovery.reasons.${availability.reason}`)}</p>
        )}

        {diagnostic.hard_change && hardPlan && !hostWide && (
          <div className="mt-3 rounded border border-warning-border bg-warning-soft p-3 text-xs">
            <p className="font-semibold text-warning-fg">{t(`recovery.hardActions.${hardPlan.action}`)}</p>
            <p className="mt-1 text-fg-muted">{t('recovery.hardTarget')}: <code>{hardPlan.logical_target}</code> · {t('recovery.rollback')}: {hardPlan.rollback_coverage}</p>
            <ol className="mt-2 list-decimal space-y-1 pl-5 text-fg-muted">
              {hardPlan.signed_plan.envelope.payload.steps.map((step, index) => <li key={`${step.kind}-${index}`}>{step.summary}</li>)}
            </ol>
            <p className="mt-2 break-all font-mono text-fg-faint">{t('recovery.planHash')}: {hardPlan.display_plan_hash}</p>
            <p className="mt-1 text-fg-faint">{t('recovery.planExpires')}: {formatDateTime(hardPlan.expires_at)} · {t('recovery.confirmations')}: {hardPlan.confirmation_event_ids.length}/2</p>
          </div>
        )}

        {breaker.open && (
          <div className="mt-3"><Callout tone="danger" title={t('recovery.breakerOpen')}>
            <p>{t(`recovery.breakerReasons.${breaker.reason ?? 'failure_threshold'}`)}</p>
            {breaker.expires_at && <p className="mt-1 text-xs">{t('recovery.breakerExpires', { time: formatDateTime(breaker.expires_at) })}</p>}
            {validationEscape && <p className="mt-1 font-semibold">{t('recovery.manualValidationEscape')}</p>}
          </Callout></div>
        )}

        <details className="group mt-4 border-t border-border pt-3">
          <summary className="flex cursor-pointer list-none items-center gap-1 text-sm font-medium text-fg-muted hover:text-fg [&::-webkit-details-marker]:hidden">
            <ChevronRight className="h-3.5 w-3.5 transition-transform group-open:rotate-90" aria-hidden="true" />
            {t('recovery.viewDetails')}
          </summary>
          <div className="mt-3 space-y-3">
            <dl className="grid gap-2 text-xs sm:grid-cols-2">
              <div><dt className="text-fg-faint">{t('recovery.code')}</dt><dd className="break-all font-mono text-fg-muted">{diagnostic.code} · {diagnostic.subsystem}</dd></div>
              <div><dt className="text-fg-faint">{t('recovery.ownership')}</dt><dd className="text-fg-muted">
                {t(`recovery.ownershipValues.${diagnostic.ownership}`)}
                {diagnostic.ownership_confidence && ` (${t(`recovery.ownershipConfidence.${diagnostic.ownership_confidence}`)})`}
              </dd></div>
              <div><dt className="text-fg-faint">{t('recovery.firstSeen')}</dt><dd className="text-fg-muted">{formatDateTime(diagnostic.first_seen_at)}</dd></div>
              <div><dt className="text-fg-faint">{t('recovery.lastSeen')}</dt><dd className="text-fg-muted">{formatDateTime(diagnostic.last_seen_at)}</dd></div>
              {diagnostic.resolved_at && <div><dt className="text-fg-faint">{t('recovery.resolvedAt')}</dt><dd className="text-fg-muted">{formatDateTime(diagnostic.resolved_at)}</dd></div>}
              {diagnostic.resolution_operation_id && <div><dt className="text-fg-faint">{t('recovery.resolutionOperation')}</dt><dd className="break-all font-mono text-fg-muted">{diagnostic.resolution_operation_id}</dd></div>}
            </dl>
            <p className="break-all font-mono text-xs text-fg-faint">{t('recovery.fingerprint')}: {diagnostic.resource_fingerprint}</p>
            {location && <p className="break-all font-mono text-xs text-fg-muted">{t('recovery.location')}: {location}</p>}
            {diagnostic.evidence && (
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words rounded bg-surface px-3 py-2 font-mono text-xs text-fg-muted">{diagnostic.evidence}</pre>
            )}
            {diagnostic.affected_paths.length > 0 && (
              <div>
                <p className="text-xs font-medium text-fg-muted">{t('recovery.affectedPaths')}</p>
                <ul className="mt-1 space-y-1">{diagnostic.affected_paths.map((path) => <li key={path}><code className="break-all font-mono text-xs text-fg-faint">{path}</code></li>)}</ul>
              </div>
            )}
            {related.length > 0 && (
              <div>
                <p className="text-sm font-medium text-fg">{t('recovery.history', { count: related.length })}</p>
                <div className="mt-2 space-y-2">
                  {related.map((operation) => (
                    <details key={operation.operation_id} className="rounded border border-border bg-surface p-3">
                      <summary className="cursor-pointer text-sm font-medium text-fg-muted"><RecoveryHistoryCardSummary operation={operation} translate={(key) => t(key)} formatTime={formatRelativeTime} /></summary>
                      <OperationDetails operation={operation} />
                    </details>
                  ))}
                </div>
              </div>
            )}
            </div>
        </details>
      </article>
    );
  }

  return (
    <section id="agent-recovery" className="mt-6 scroll-mt-20 border-t border-border pt-6" aria-live={nonTerminal ? 'polite' : undefined}>
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h3 className="text-base font-semibold text-fg">{t('recovery.title')}</h3>
        {activeDiagnostics.length > 0 && (
          <span className="text-sm text-fg-muted">
            {[
              problemCount > 0 && t('recovery.problemCount', { count: problemCount }),
              warningCount > 0 && t('recovery.warningCount', { count: warningCount }),
            ].filter(Boolean).join(' · ')}
          </span>
        )}
      </div>

      {loading ? null : quiet && !policyOpen ? (
        <p className="mt-3 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-sm text-fg-muted">
          <CircleCheck className="h-4 w-4 flex-shrink-0 text-success-fg" aria-hidden="true" />
          <span className="font-medium text-fg">{t('recovery.noProblems')}</span>
          <span aria-hidden="true">·</span>
          <span>{policySummary}</span>
          <span aria-hidden="true">·</span>
          <button type="button" onClick={() => setPolicyOpen(true)} className="font-medium text-accent hover:underline">{t('recovery.change')}</button>
        </p>
      ) : (
      <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <label className="text-sm text-fg" htmlFor={`recovery-policy-${agent.id}`}>{t('recovery.agentPolicy')}</label>
        <Select
          id={`recovery-policy-${agent.id}`}
          controlSize="sm"
          className="w-auto min-w-48"
          value={overrideMode}
          disabled={policySaving}
          onChange={(event) => updatePolicy(event.target.value as 'inherit' | 'enabled' | 'disabled')}
        >
          {/* With "inherit" the effective value is the global one, so it can be named in the option. */}
          <option value="inherit">
            {overrideMode === 'inherit'
              ? t(agent.safe_auto_repair_effective ? 'recovery.policyInheritOn' : 'recovery.policyInheritOff')
              : t('recovery.policyInherit')}
          </option>
          <option value="enabled">{t('recovery.policyEnabled')}</option>
          <option value="disabled">{t('recovery.policyDisabled')}</option>
        </Select>
        {overrideMode !== 'inherit' && (overrideMode === 'enabled') !== !!agent.safe_auto_repair_effective && (
          <p className="w-full text-xs text-fg-muted">
            {t(agent.safe_auto_repair_effective ? 'recovery.effectiveEnabled' : 'recovery.effectiveDisabled')}
          </p>
        )}
      </div>
      )}

      {!agent.recovery_capability && (
        <div className="mt-4"><Callout tone="warning" title={t('recovery.upgradeRequired')}>{t('recovery.upgradeRequiredBody')}</Callout></div>
      )}
      {helperStatus?.enrolled ? (
        <div className="mt-4 flex gap-2.5 rounded-lg border border-border bg-surface-2 px-3.5 py-3 text-sm">
          <CircleCheck className="mt-0.5 h-4 w-4 flex-shrink-0 text-success-fg" aria-hidden="true" />
          <div className="min-w-0">
            <p className="font-medium text-fg">{t('recovery.helperEnrolled')}</p>
            <p className="mt-1 break-all font-mono text-xs text-fg-muted">{helperStatus.helper.helper_instance_id} · {helperStatus.helper.helper_build_id} · {helperStatus.helper.attestation_key_id}</p>
          </div>
        </div>
      ) : helperStatus && (helperNeeded || enrollOpen) ? (
        // The helper only matters for privileged fixes: the card appears when an
        // open finding needs one (or the operator asked for it below).
        <div className="mt-4 rounded-lg border border-border bg-surface-2 px-3.5 py-3 text-sm">
          <div className="flex gap-2.5">
            <TriangleAlert className="mt-0.5 h-4 w-4 flex-shrink-0 text-warning-fg" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <p className="font-medium text-fg">{t('recovery.helperEnrollmentTitle')}</p>
              {!enrollOpen ? (
                <Button className="mt-3" variant="secondary" size="sm" onClick={() => setEnrollOpen(true)}>
                  {t('recovery.helperEnrollOpen')}
                </Button>
              ) : (
                <div className="mt-3 space-y-3">
                  <CommandBlock
                    text={helperBootstrapCommand(agentOrchestratorUrl(agentUrl, window.location.origin), helperKind, agent.instance)}
                    label={t('recovery.helperBootstrapLabel')}
                    explanation={t('recovery.helperEnrollmentBody')}
                  />
                  <Textarea
                    value={helperHello}
                    onChange={(event) => { setHelperHello(event.target.value); setHelloError(''); }}
                    rows={5}
                    className="font-mono sm:text-xs"
                    spellCheck={false}
                    aria-label={t('recovery.helperEnrollmentPlaceholder')}
                    aria-invalid={helloError ? true : undefined}
                    aria-describedby={helloError ? `helper-hello-error-${agent.id}` : undefined}
                    placeholder={t('recovery.helperEnrollmentPlaceholder')}
                  />
                  {helloError && <p id={`helper-hello-error-${agent.id}`} role="alert" className="-mt-1.5 break-words text-xs text-danger-fg">{helloError}</p>}
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" loading={helperEnrolling} onClick={enrollHelper}>
                      {t('recovery.helperEnrollAction')}
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => { setEnrollOpen(false); setHelloError(''); }}>
                      {t('common.cancel')}
                    </Button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}
      {managedBreaker?.open && (
        <div className="mt-4"><Callout tone="danger" title={t('recovery.helperBreakerTitle')}>
          <p>{t('recovery.helperBreakerBody')}</p>
          <p className="mt-2 break-words font-mono text-xs">{managedBreaker.reason}</p>
          <p className="mt-2 text-xs">
            {t('recovery.helperBreakerOperation')}: <code className="font-mono">{managedBreaker.operation_id}</code>
            {managedBreaker.opened_at && <> · {formatRelativeTime(managedBreaker.opened_at)}</>}
          </p>
          <p className="mt-2 text-xs">{t(namedInstance(agent.instance) ? 'recovery.helperBreakerClearInstance' : 'recovery.helperBreakerClear', helperHostNames(agent.instance))}</p>
        </Callout></div>
      )}
      {managedLeftovers && (
        <div className="mt-4"><Callout tone="warning" title={t('recovery.leftoverVhostsTitle')}>
          <p>{t('recovery.leftoverVhostsBody')}</p>
          <p className="mt-2 break-words font-mono text-xs">{managedLeftovers.files}</p>
          <p className="mt-2 text-xs">
            {t('recovery.helperBreakerOperation')}: <code className="font-mono">{managedLeftovers.operation_id}</code>
            {managedLeftovers.reported_at && <> · {formatRelativeTime(managedLeftovers.reported_at)}</>}
          </p>
        </Callout></div>
      )}
      {operationError && (
        <div className="mt-4"><Callout tone="danger" title={t(operationError.kind === 'hard' ? 'recovery.hardConfirmFailed' : 'recovery.repairFailed')}>
          <p>{operationError.message}</p>
          {operationError.code !== 'unknown' && (
            <details className="mt-1 text-xs">
              <summary className="cursor-pointer">{t('recovery.technicalDetails')}</summary>
              <code className="mt-1 block font-mono">{operationError.code}</code>
            </details>
          )}
          <LogLinks agent={agent} kinds={['agent']} className="mt-2 flex" />
        </Callout></div>
      )}
      {loadError && <div className="mt-4"><Callout tone="danger">{loadError}</Callout></div>}

      {loading ? (
        <p className="mt-4 text-sm text-fg-muted">{t('common.loading')}</p>
      ) : (
        <>
          {activeDiagnostics.length === 0 && !managedBreaker?.open && !managedLeftovers && !quiet && !loadError && (
            <div className="mt-4 flex gap-2.5 text-sm">
              <CircleCheck className="mt-0.5 h-4 w-4 flex-shrink-0 text-success-fg" aria-hidden="true" />
              <p className="min-w-0 font-medium text-fg">{t('recovery.noProblems')}</p>
            </div>
          )}
          {helperStatus && !helperStatus.enrolled && !helperNeeded && !enrollOpen && helperKind && (
            <p className="mt-3 text-xs text-fg-muted">
              {t(helperMissingNoteKey(agent), { instance: agent.instance })}{' '}
              <button type="button" onClick={() => setEnrollOpen(true)} className="font-medium text-accent hover:underline">
                {t('recovery.helperEnrollOpen')}
              </button>
            </p>
          )}
          {activeDiagnostics.length > 0 && (
            <div className="mt-4 space-y-3">{activeDiagnostics.map(renderDiagnostic)}</div>
          )}
          {/* Resolved findings are history: folded away so a run of automatic
              repairs does not read as a wall of errors. */}
          {resolvedDiagnostics.length > 0 && (
            <details className="group mt-4">
              <summary className="flex min-h-8 cursor-pointer list-none items-center gap-1 text-xs font-medium text-fg-muted hover:text-fg [&::-webkit-details-marker]:hidden">
                <ChevronRight className="h-3.5 w-3.5 transition-transform group-open:rotate-90" aria-hidden="true" />
                {t('recovery.resolvedHistory', { count: resolvedDiagnostics.length })}
              </summary>
              <div className="mt-2 space-y-3">{resolvedDiagnostics.map(renderDiagnostic)}</div>
            </details>
          )}
        </>
      )}

      <ConfirmDialog
        open={repair !== null}
        onClose={() => !repairing && setRepair(null)}
        onConfirm={confirmRepair}
        title={t(repair && diagnosticBreaker(repair).reason === 'rollback_failed_latched' ? 'recovery.confirmValidationTitle' : 'recovery.confirmTitle')}
        message={t(repair && diagnosticBreaker(repair).reason === 'rollback_failed_latched' ? 'recovery.confirmValidationMessage' : 'recovery.confirmMessage', {
          action: repair?.proposed_action ? t(`recovery.actions.${repair.proposed_action}`) : '',
          paths: repair?.affected_paths.join(', ') || t('recovery.noPaths'),
        })}
        confirmLabel={t(repair && diagnosticBreaker(repair).reason === 'rollback_failed_latched' ? 'recovery.validateRepair' : 'recovery.repair')}
        loading={repairing}
      />
      <ConfirmDialog
        open={hardConfirm !== null}
        onClose={() => !hardConfirming && setHardConfirm(null)}
        onConfirm={confirmHardRepair}
        title={hardConfirm ? t(hardConfirm.phase === 1 ? 'recovery.hardConfirmTitle' : 'recovery.hardFinalConfirmTitle', { action: t(`recovery.hardActions.${hardConfirm.plan.action}`) }) : ''}
        message={hardConfirm ? t(hardConfirm.phase === 1 ? 'recovery.hardConfirmMessage' : 'recovery.hardFinalConfirmMessage', {
          action: t(`recovery.hardActions.${hardConfirm.plan.action}`),
          target: hardConfirm.plan.logical_target,
          coverage: hardConfirm.plan.rollback_coverage,
          steps: hardConfirm.plan.signed_plan.envelope.payload.steps.map((step) => step.summary).join(' → '),
        }) : ''}
        confirmLabel={hardConfirm ? (hardConfirm.phase === 1
          ? t(`recovery.hardActions.${hardConfirm.plan.action}`)
          : t('recovery.hardConfirmAction', { action: t(`recovery.hardActions.${hardConfirm.plan.action}`) })) : ''}
        loading={hardConfirming}
        freshPasswordLabel={hardConfirm?.phase === 2 && (hardConfirm.plan.action === 'install_supported_proxy_package' || hardConfirm.plan.action === 'open_proxy_firewall_ports')
          ? t('recovery.freshPasswordLabel')
          : undefined}
      />
    </section>
  );
}
