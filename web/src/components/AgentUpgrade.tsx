import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { Check, ChevronRight, Circle, CircleCheck, CircleX, Minus, RotateCcw, X } from 'lucide-react';
import { api } from '../lib/api';
import { refreshAttention } from '../lib/attention';
import type { Agent, AgentUpgrade, UpgradeRollout, UpgradeRolloutAgent } from '../lib/types';
import { hostUpdateCommand, isPrerelease, updateOnHost, upgradeActive, upgradeAvailability, upgradeErrorInfo, upgradeTone } from '../lib/upgrade';
import { CommandBlock } from './CommandBlock';
import { formatRelativeTime } from '../lib/utils';
import Button, { Spinner } from './Button';
import Modal from './Modal';
import { Checkbox, Field, Input } from './Field';
import { useToast, errMessage } from './toast-context';
import { LogLinks } from './LogTailViewer';

/**
 * One-line state of an upgrade attempt: spinner while running, check or cross
 * once terminal. With `agent`, a failed or rolled-back attempt offers the
 * agent log, where the reason is.
 */
export function UpgradeStatusLine({ upgrade, agent }: { upgrade: AgentUpgrade; agent?: Agent }) {
  const { t } = useTranslation();
  const tone = upgradeTone(upgrade.state);
  // The state line already says "rolled back"; the error adds only the cause.
  const plainError = (raw: string) => {
    const info = upgradeErrorInfo(raw);
    return info.kind === 'other' ? info.text : t('agents.upgrade.rollout.unhealthy', { count: info.minutes });
  };
  const color = tone === 'success' ? 'text-success-fg' : tone === 'danger' ? 'text-danger-fg' : 'text-fg';
  return (
    <div className={`text-sm ${color}`}>
      <p className="flex items-center gap-2">
        {tone === 'progress' && <Spinner className="h-4 w-4 flex-shrink-0" />}
        {tone === 'success' && <CircleCheck className="h-4 w-4 flex-shrink-0" aria-hidden="true" />}
        {tone === 'danger' && <CircleX className="h-4 w-4 flex-shrink-0" aria-hidden="true" />}
        <span>
          {t(`agents.upgrade.state.${upgrade.state}`, { from: upgrade.from_version, to: upgrade.target_version })}
        </span>
      </p>
      {upgrade.error && <p className="mt-1 break-words pl-6 text-xs">{plainError(upgrade.error)}</p>}
      <p className="mt-0.5 pl-6 text-xs text-fg-muted">
        {t(`agents.upgrade.trigger.${upgrade.trigger}`)} · {formatRelativeTime(upgrade.updated_at)}
      </p>
      {agent && tone === 'danger' && <LogLinks agent={agent} kinds={['agent']} className="mt-2 flex pl-6" />}
    </div>
  );
}

interface AgentUpgradePanelProps {
  agent: Agent;
  /** The orchestrator's version, used as the default target. */
  orchestratorVersion?: string;
  onAgentChanged: () => void | Promise<void>;
}

/** Upgrade section of the agent detail: latest attempt, manual upgrade, auto-upgrade opt-in, history. */
export function AgentUpgradePanel({ agent, orchestratorVersion, onAgentChanged }: AgentUpgradePanelProps) {
  const { t } = useTranslation();
  const toast = useToast();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [version, setVersion] = useState('');
  const [allowPrerelease, setAllowPrerelease] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [autoSaving, setAutoSaving] = useState<boolean | null>(null);
  const [history, setHistory] = useState<AgentUpgrade[] | null>(null);

  // An offline agent cannot receive the upgrade command; the request would only
  // queue up and fail later.
  const offline = agent.status === 'offline';
  const availability = upgradeAvailability(agent);
  const canUpgrade = availability.allowed && !offline;
  const outdated = agent.version_status === 'outdated';
  const selfUpdateUnsupported = updateOnHost(agent);
  const hostCommand = hostUpdateCommand(agent);
  const disabledHint = offline
    ? t('agents.upgrade.disabled.offline')
    : availability.allowed
      ? undefined
      : availability.reason === 'unsupported'
        ? availability.detail || t('agents.upgrade.unsupported')
        : t(`agents.upgrade.disabled.${availability.reason}`);

  function openDialog() {
    setVersion('');
    setAllowPrerelease(false);
    setDialogOpen(true);
  }

  async function submit() {
    setSubmitting(true);
    try {
      const target = version.trim();
      await api.upgradeAgent(agent.id, target || undefined, allowPrerelease);
      toast.success(t('agents.upgrade.requested', { name: agent.name }));
      setDialogOpen(false);
      setHistory(null);
      void refreshAttention();
      await onAgentChanged();
    } catch (err) {
      toast.error(errMessage(err, t('agents.upgrade.requestFailed')));
    } finally {
      setSubmitting(false);
    }
  }

  async function toggleAuto(enabled: boolean) {
    setAutoSaving(enabled);
    try {
      const res = await api.setAgentAutoUpgrade(agent.id, enabled);
      toast.success(t(res.auto_upgrade ? 'agents.upgrade.autoEnabled' : 'agents.upgrade.autoDisabled'));
      await onAgentChanged();
    } catch (err) {
      toast.error(errMessage(err, t('agents.upgrade.autoFailed')));
    } finally {
      setAutoSaving(null);
    }
  }

  async function loadHistory() {
    try {
      setHistory(await api.listAgentUpgrades(agent.id));
    } catch (err) {
      toast.error(errMessage(err, t('agents.upgrade.historyFailed')));
    }
  }

  const autoChecked = autoSaving ?? !!agent.auto_upgrade;

  return (
    <section className="mt-6 border-t border-border pt-6" aria-live={upgradeActive(agent.upgrade) ? 'polite' : undefined}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-base font-semibold text-fg">{t('agents.upgrade.title')}</h3>
          <VersionLine agent={agent} orchestratorVersion={orchestratorVersion} />
        </div>
        {/* A package install is updated on its host: no button that can never work. */}
        {!selfUpdateUnsupported && (
          <Button
            size="sm"
            variant={outdated && canUpgrade ? 'primary' : 'secondary'}
            disabled={!canUpgrade}
            title={disabledHint}
            onClick={openDialog}
          >
            {t('agents.upgrade.button')}
          </Button>
        )}
      </div>

      {selfUpdateUnsupported && !offline && (outdated || !hostCommand) && (
        hostCommand
          ? <div className="mt-3"><CommandBlock text={hostCommand} label={t('agents.upgrade.onHost')} /></div>
          : <p className="mt-2 text-xs text-fg-muted">{disabledHint}</p>
      )}
      {/* While an upgrade runs the status line below says why the button is off. */}
      {!selfUpdateUnsupported && !canUpgrade && (offline || (!availability.allowed && availability.reason !== 'in_progress')) && (
        <p className="mt-2 text-xs text-fg-muted">{disabledHint}</p>
      )}

      {agent.upgrade && (
        <div className="mt-4 rounded-lg bg-surface-2 px-3 py-2.5">
          <UpgradeStatusLine upgrade={agent.upgrade} agent={agent} />
        </div>
      )}

      {(!selfUpdateUnsupported || autoChecked) && <div className="mt-4">
        <Checkbox
          label={t('agents.upgrade.auto')}
          checked={autoChecked}
          disabled={autoSaving !== null || (selfUpdateUnsupported && !autoChecked)}
          onChange={(e) => toggleAuto(e.target.checked)}
        />
        <p className="mt-0.5 pl-[26px] text-xs text-fg-muted">{t('agents.upgrade.autoHint')}</p>
      </div>}

      <details
        className="group mt-3 text-sm"
        onToggle={(e) => { if ((e.currentTarget as HTMLDetailsElement).open) loadHistory(); }}
      >
        <summary className="flex min-h-8 cursor-pointer list-none items-center gap-1 text-xs font-medium text-fg-muted hover:text-fg [&::-webkit-details-marker]:hidden">
          <ChevronRight className="h-3.5 w-3.5 transition-transform group-open:rotate-90" aria-hidden="true" />
          {t('agents.upgrade.history')}
        </summary>
        {history === null ? (
          <p className="mt-2 text-xs text-fg-muted">{t('common.loading')}</p>
        ) : history.length === 0 ? (
          <p className="mt-2 text-xs text-fg-muted">{t('agents.upgrade.historyEmpty')}</p>
        ) : (
          <div className="mt-2 space-y-2">
            {history.map((u) => (
              <div key={u.id} className="rounded-lg bg-surface-2 px-3 py-2">
                <UpgradeStatusLine upgrade={u} />
              </div>
            ))}
          </div>
        )}
      </details>

      <Modal
        open={dialogOpen}
        onClose={() => setDialogOpen(false)}
        title={t('agents.upgrade.dialogTitle', { name: agent.name })}
        description={agent.fqdn}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDialogOpen(false)}>{t('common.cancel')}</Button>
            <Button onClick={submit} loading={submitting}>{t('agents.upgrade.confirm')}</Button>
          </>
        }
      >
        <div className="space-y-4">
          <p className="text-sm leading-relaxed text-fg-muted">
            {t('agents.upgrade.dialogBody', { version: agent.version || '?' })}
          </p>
          <Field
            label={t('agents.upgrade.versionLabel')}
            htmlFor="upgrade-version"
            hint={t('agents.upgrade.versionHint', { version: orchestratorVersion || '?' })}
          >
            <Input
              id="upgrade-version"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              placeholder={orchestratorVersion || ''}
              className="font-mono"
              autoComplete="off"
            />
          </Field>
          <div>
            <Checkbox
              label={t('agents.upgrade.allowPrerelease')}
              checked={allowPrerelease}
              onChange={(e) => setAllowPrerelease(e.target.checked)}
            />
            <p className="mt-0.5 pl-[26px] text-xs text-fg-muted">{t('agents.upgrade.allowPrereleaseHint')}</p>
          </div>
        </div>
      </Modal>
    </section>
  );
}

/** Which version the agent runs and how it compares to the orchestrator's. */
function VersionLine({ agent, orchestratorVersion }: { agent: Agent; orchestratorVersion?: string }) {
  const { t } = useTranslation();
  if (!agent.version) return <p className="mt-0.5 text-sm text-fg-muted">{t('agents.upgrade.subtitle')}</p>;
  // Offline: the version is what the agent said last, not a live fact.
  if (agent.status === 'offline') {
    return <p className="mt-0.5 break-all text-sm text-fg-muted">{t('agents.upgrade.statusLastReported', { version: agent.version })}</p>;
  }
  if (agent.version_status === 'outdated') {
    return (
      <p className="mt-0.5 text-sm text-warning-fg">
        {t('agents.upgrade.subtitleOutdated', { version: agent.version, target: orchestratorVersion || '?' })}
      </p>
    );
  }
  // The version itself is in the details above; here only whether it is current.
  if (agent.version_status === 'current') {
    return (
      <p className="mt-0.5 flex items-center gap-1.5 text-sm text-fg-muted">
        <CircleCheck className="h-4 w-4 flex-shrink-0 text-success-fg" aria-hidden="true" />
        <span className="min-w-0">{t('agents.upgrade.current')}</span>
      </p>
    );
  }
  return (
    <p className="mt-0.5 break-all text-sm text-fg-muted">
      {agent.version_status === 'ahead'
        ? t('agents.upgrade.statusAhead', { version: agent.version, target: orchestratorVersion || '?' })
        : t('agents.upgrade.statusVersion', { version: agent.version })}
    </p>
  );
}

type RolloutRowState = UpgradeRolloutAgent['state'] | 'requested';

/**
 * The state of a failed rollout row after a retry: the agent's own latest
 * upgrade, when it started after the rollout row failed. null keeps "failed".
 */
function retryState(agent: Agent | undefined, rollout: UpgradeRollout, requested: boolean): RolloutRowState | null {
  const up = agent?.upgrade;
  const since = rollout.finished_at || rollout.started_at;
  const bare = (v: string) => v.replace(/^v/, '');
  if (up && bare(up.target_version) === bare(rollout.target_version) && new Date(up.created_at) > new Date(since)) {
    if (up.state === 'done') return 'done';
    if (up.state === 'failed' || up.state === 'rolled_back') return 'failed';
    return up.state === 'requested' ? 'requested' : 'upgrading';
  }
  return requested ? 'requested' : null;
}

function RolloutAgentIcon({ state }: { state: UpgradeRolloutAgent['state'] }) {
  switch (state) {
    case 'upgrading': return <Spinner className="h-4 w-4 flex-shrink-0 text-fg" />;
    case 'done': return <Check className="h-4 w-4 flex-shrink-0 text-success-fg" aria-hidden="true" />;
    case 'failed': return <X className="h-4 w-4 flex-shrink-0 text-danger-fg" aria-hidden="true" />;
    case 'skipped': return <Minus className="h-4 w-4 flex-shrink-0 text-fg-faint" aria-hidden="true" />;
    default: return <Circle className="h-4 w-4 flex-shrink-0 text-fg-faint" aria-hidden="true" />;
  }
}

/**
 * Compact progress of the latest bulk upgrade rollout, one line per agent.
 * Skipped agents are counted apart and shown neutral: they were never meant to
 * be upgraded by this rollout. A failed agent can be retried on its own.
 */
export function UpgradeRolloutPanel({ rollout, agents = [], onDismiss, onChanged }: {
  rollout: UpgradeRollout;
  /** Current agents, to link rows by name. */
  agents?: Agent[];
  onDismiss?: () => void;
  /** Called after a retry was requested. */
  onChanged?: () => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const [retrying, setRetrying] = useState<string | null>(null);
  // Agents a retry was requested for: their row shows the new attempt right away,
  // before the agent list catches up, and cannot be retried twice.
  const [retried, setRetried] = useState<Set<string>>(new Set());
  const finished = rollout.agents.filter((a) => a.state === 'done').length;
  const skipped = rollout.agents.filter((a) => a.state === 'skipped').length;
  const total = rollout.agents.length - skipped;
  const stoppedAt = rollout.state === 'failed' ? rollout.agents.find((a) => a.state === 'failed' && a.error) : undefined;
  const errorText = (raw: string) => {
    const info = upgradeErrorInfo(raw);
    if (info.kind === 'other') return info.text;
    return t(info.rolledBack ? 'agents.upgrade.rollout.unhealthyRolledBack' : 'agents.upgrade.rollout.unhealthy', { count: info.minutes });
  };
  const border = rollout.state === 'failed' ? 'border-danger/40' : rollout.state === 'done' ? 'border-success/35' : 'border-border';

  async function retry(a: UpgradeRolloutAgent) {
    setRetrying(a.agent_id);
    try {
      await api.upgradeAgent(a.agent_id, rollout.target_version, isPrerelease(rollout.target_version));
      setRetried((prev) => new Set(prev).add(a.agent_id));
      toast.success(t('agents.upgrade.requested', { name: a.name }));
      void refreshAttention();
      onChanged?.();
    } catch (err) {
      toast.error(errMessage(err, t('agents.upgrade.requestFailed')));
    } finally {
      setRetrying(null);
    }
  }

  const agentLink = (a: UpgradeRolloutAgent) => {
    const current = agents.find((x) => x.id === a.agent_id);
    const ref = current && agents.filter((x) => x.name === current.name).length === 1 ? current.name : a.agent_id;
    return `/agents?agent=${encodeURIComponent(ref)}`;
  };

  return (
    <div className={`rounded-xl border ${border} bg-surface p-4 shadow-card`} aria-live={rollout.state === 'running' ? 'polite' : undefined}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex items-center gap-2 text-sm font-semibold text-fg">
            {rollout.state === 'running' && <Spinner className="h-4 w-4" />}
            {rollout.state === 'done' && <CircleCheck className="h-4 w-4 text-success-fg" aria-hidden="true" />}
            {rollout.state === 'failed' && <CircleX className="h-4 w-4 text-danger-fg" aria-hidden="true" />}
            {stoppedAt
              ? t('agents.upgrade.rollout.stoppedAt', { name: stoppedAt.name, version: rollout.target_version })
              : t(`agents.upgrade.rollout.${rollout.state}`, { version: rollout.target_version })}
          </p>
          <p className="mt-0.5 text-xs text-fg-faint">
            {t('agents.upgrade.rollout.progress', { done: finished, total })}
            {skipped > 0 && <>{' · '}{t('agents.upgrade.rollout.skippedCount', { count: skipped })}</>}
            {' · '}
            {formatRelativeTime(rollout.finished_at || rollout.started_at)}
          </p>
        </div>
        {rollout.state !== 'running' && onDismiss && (
          <button
            type="button"
            onClick={onDismiss}
            aria-label={t('agents.upgrade.rollout.dismiss')}
            title={t('agents.upgrade.rollout.dismiss')}
            className="rounded p-1 text-fg-faint transition-colors hover:text-fg"
          >
            <X className="h-4 w-4" />
          </button>
        )}
      </div>
      {/* The failed row says why; the rollout's own error would say it again. */}
      {rollout.error && !stoppedAt && <p className="mt-2 break-words text-sm text-danger-fg">{rollout.error}</p>}
      {rollout.agents.length > 0 && (
        <ul className="mt-3 space-y-1.5">
          {rollout.agents.map((a) => {
            const current = agents.find((x) => x.id === a.agent_id);
            // After a retry the agent's own upgrade record is newer than the rollout row.
            const retryRow = a.state === 'failed' ? retryState(current, rollout, retried.has(a.agent_id)) : null;
            const state = retryRow ?? a.state;
            const failed = state === 'failed';
            return (
              <li key={a.agent_id} className="text-sm">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <RolloutAgentIcon state={state === 'requested' ? 'upgrading' : state} />
                  <Link to={agentLink(a)} className={`min-w-0 truncate hover:text-accent hover:underline ${a.state === 'skipped' ? 'text-fg-muted' : 'text-fg'}`}>{a.name}</Link>
                  <span className="font-mono text-xs text-fg-faint">{a.from_version}</span>
                  <span className={`ml-auto text-xs ${failed ? 'text-danger-fg' : 'text-fg-muted'}`}>
                    {t(`agents.upgrade.rollout.agentState.${state}`)}
                  </span>
                  {failed && rollout.state !== 'running' && (
                    <Button size="sm" variant="secondary" loading={retrying === a.agent_id} onClick={() => retry(a)}>
                      <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> {t('agents.upgrade.rollout.retry', { name: a.name })}
                    </Button>
                  )}
                </div>
                {a.error && !retryRow && <p className={`mt-0.5 break-words pl-6 text-xs ${failed ? 'text-danger-fg' : 'text-fg-muted'}`}>{errorText(a.error)}</p>}
                {failed && current && <LogLinks agent={current} kinds={['agent']} className="mt-1.5 flex pl-6" />}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
