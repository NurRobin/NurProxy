import { useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import i18n from '../lib/i18n';
import { Check, ChevronDown, ChevronRight, Loader2 } from 'lucide-react';
import Modal from '../components/Modal';
import Button from '../components/Button';
import Callout from '../components/Callout';
import { Field, Input, Select, Textarea } from '../components/Field';
import { CommandBlock } from '../components/CommandBlock';
import { HelpContext } from '../components/help-context';
import { api } from '../lib/api';
import { errMessage } from '../components/toast-context';
import { agentOrchestratorUrl, agentReportedInstance, existingPermBlock, existingPermFix, existingPermRefusal, existingPermTarget, instanceConfigDir, instanceGrantRoute, permConfigDirAllowed, proxyBinary } from '../lib/install';
import type { ExistingPermFix, InstanceGrantRoute } from '../lib/install';
import { applyCommands, helperBootstrapCommand } from '../lib/recovery-ui';
import { useAgentUrl } from '../lib/useAgentUrl';
import { usePolling } from '../lib/usePolling';
import type { Agent, ProxyDetection, PreparedAdminOp } from '../lib/types';

type ProxyKind = 'nginx' | 'apache' | 'caddy';

interface Defaults {
  configDir: string;
  logPaths: string[];
  reloadArgs: string;
  testArgs: string;
  service: string;
}

// OS defaults per backend, mirroring §9 of the design (Debian/Ubuntu first
// target). These are only the *fallback* when detection (§2.1) didn't surface a
// value, so the guided flow is always pre-filled — confirm-not-type. The test
// and reload commands get an absolute binary path in front (proxyBinary): the
// sudoers entry that lets the agent run them only matches absolute paths.
const DEFAULTS: Record<ProxyKind, Defaults> = {
  nginx: {
    configDir: '/etc/nginx/sites-available',
    logPaths: ['/var/log/nginx/error.log', '/var/log/nginx/access.log'],
    reloadArgs: '-s reload',
    testArgs: '-t',
    service: 'nginx',
  },
  apache: {
    configDir: '/etc/apache2/sites-available',
    logPaths: ['/var/log/apache2/error.log', '/var/log/apache2/access.log'],
    reloadArgs: 'graceful',
    testArgs: 'configtest',
    service: 'apache2',
  },
  caddy: {
    configDir: '/etc/caddy',
    logPaths: ['/var/log/caddy/access.log'],
    reloadArgs: 'reload --config /etc/caddy/Caddyfile',
    testArgs: 'validate --config /etc/caddy/Caddyfile',
    service: 'caddy',
  },
};

// commandNeedsPath reports a test/reload command whose binary is not an
// absolute path (a leading sudo is ignored; the agent adds sudo itself).
function commandNeedsPath(cmd: string): boolean {
  const fields = cmd.trim().split(/\s+/).filter(Boolean);
  if (fields[0] === 'sudo') fields.shift();
  return fields.length > 0 && !fields[0].startsWith('/');
}

const KINDS: ProxyKind[] = ['nginx', 'apache', 'caddy'];

// Placeholder container name for the docker apply command. The host operator
// adjusts it to their actual container; a hint says so next to the command.
const DOCKER_CONTAINER = 'nurproxy-agent';

function asKind(k?: string): ProxyKind {
  return k === 'nginx' || k === 'apache' || k === 'caddy' ? k : 'nginx';
}

// Build the agent-side config the operator pastes on the host. proxy_mode is an
// agent config key (§9) — it lives on the agent, not in the orchestrator DB —
// so the *advanced* fallback hands the operator the exact, ready-to-apply config
// for editing agent.yaml by hand.
function buildYaml(kind: ProxyKind, v: { configDir: string; logPaths: string[]; reloadCmd: string; testCmd: string; service: string }): string {
  const logs = v.logPaths.length
    ? `proxy_log_paths:\n${v.logPaths.map((p) => `  - ${p}`).join('\n')}`
    : 'proxy_log_paths: []';
  return [
    'proxy_mode: existing',
    `proxy_type: ${kind}`,
    `proxy_config_dir: ${v.configDir}`,
    `proxy_reload_cmd: ${v.reloadCmd}`,
    `proxy_test_cmd: ${v.testCmd}`,
    `proxy_service: ${v.service}`,
    logs,
  ].join('\n');
}

// Local HH:MM in the user's timezone, for the expiry hint.
function localTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString(i18n.resolvedLanguage, { hour: '2-digit', minute: '2-digit' });
}

interface Props {
  agent: Agent;
  open: boolean;
  onClose: () => void;
}

/**
 * ExistingSetup is the guided "switch this agent to Existing" flow (§2, §2.1,
 * §19): pick the proxy, confirm the paths that matter (config dir, logs, reload
 * + test commands, service), then **Prepare** a pending admin op. The operator
 * receives a one-time confirmation code plus two ready-to-run apply commands;
 * the privileged apply stays gated on local shell presence on the host. The
 * raw-YAML snippet remains as an advanced, edit-by-hand fallback.
 */
export default function ExistingSetup({ agent, open, onClose }: Props) {
  const { t } = useTranslation();
  const det: ProxyDetection | undefined = agent.proxy_detection;

  const [kind, setKind] = useState<ProxyKind>(asKind(det?.kind));
  const [configDir, setConfigDir] = useState('');
  const [reloadCmd, setReloadCmd] = useState('');
  const [testCmd, setTestCmd] = useState('');
  const [service, setService] = useState('');
  const [logPaths, setLogPaths] = useState('');

  const [prepared, setPrepared] = useState<PreparedAdminOp | null>(null);
  const [preparing, setPreparing] = useState(false);
  const [prepareError, setPrepareError] = useState('');
  // Becomes true once the prepared op is no longer pending (claimed/applied) or
  // the op vanished from the pending list (the agent applied it).
  const [applied, setApplied] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  // The code and commands appear below the form; bring them into view.
  const resultRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (prepared) resultRef.current?.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }, [prepared]);

  // Re-seed every field from detection (falling back to OS defaults) whenever the
  // dialog opens or the chosen proxy kind changes. Detection wins so the operator
  // confirms reality, not a guess. Re-opening also clears any prior prepared op.
  // Detection is read through a ref: the agent list is polled, and a fresh copy
  // of the same detection must not overwrite what was typed or prepared.
  const agentInstance = agent.instance;
  const detRef = useRef(det);
  useEffect(() => { detRef.current = det; }, [det]);
  useEffect(() => {
    if (!open) return;
    const det = detRef.current;
    const def = DEFAULTS[kind];
    const detKindMatches = asKind(det?.kind) === kind;
    // A reported config dir outside /etc is never taken over: the permission
    // block below would hand the agent group write on it.
    const detDir = detKindMatches && det?.config_dir && permConfigDirAllowed(kind, det.config_dir) ? det.config_dir : '';
    // A named instance manages its own include dir, never the host's default
    // layout; seed that dir unless detection already reported it.
    const ownDir = instanceConfigDir(kind, agentInstance, detDir || def.configDir);
    setConfigDir(ownDir || detDir || def.configDir);
    setLogPaths(((detKindMatches && det?.log_paths) || def.logPaths).join('\n'));
    const bin = proxyBinary(kind, detKindMatches ? det?.binary_path : undefined);
    setReloadCmd(`${bin} ${def.reloadArgs}`);
    setTestCmd(`${bin} ${def.testArgs}`);
    setService(def.service);
  }, [open, kind, agentInstance]);

  // Clearing a prepared op when the dialog closes keeps the next open clean
  // (the code is single-use and short-lived anyway).
  useEffect(() => {
    if (!open) {
      setPrepared(null);
      setPrepareError('');
      setApplied(false);
      setAdvancedOpen(false);
    }
  }, [open]);

  const logList = useMemo(
    () => logPaths.split('\n').map((l) => l.trim()).filter(Boolean),
    [logPaths],
  );

  const yaml = useMemo(
    () => buildYaml(kind, { configDir, logPaths: logList, reloadCmd, testCmd, service }),
    [kind, configDir, logList, reloadCmd, testCmd, service],
  );

  // The host user the grants are for: what the agent reported, else the
  // installer's default. A root agent needs no group or sudoers grant.
  const runtimeEnv = agent.proxy_permissions?.runtime_env;
  const agentIsRoot = runtimeEnv?.is_root === true;
  // A named instance gets its own group; when the agent's user, its instance
  // and the config dir name different instances, no commands are shown. An
  // agent that did not report its instance is not taken for the default one.
  const instanceReported = agent.instance_reported;
  const permOpts = { kind, configDir, user: runtimeEnv?.user, instance: agentReportedInstance(agent) };
  const permTarget = existingPermTarget(permOpts);
  const permBlock = useMemo(
    () => existingPermBlock({
      kind, configDir, testCmd, reloadCmd, user: runtimeEnv?.user,
      instance: agentReportedInstance({ instance: agentInstance, instance_reported: instanceReported }),
    }),
    [kind, configDir, testCmd, reloadCmd, runtimeEnv?.user, agentInstance, instanceReported],
  );
  const permInstance = agentInstance || permTarget?.instance || existingPermFix(permOpts).instance || '';
  const permRoute = agentIsRoot ? 'grants' : instanceGrantRoute(agent, permInstance);
  const permFix = agentIsRoot || permBlock ? null : existingPermRefusal(permOpts, permRoute);
  const agentUrl = useAgentUrl(open && permRoute !== 'grants');
  const helperCmd = helperBootstrapCommand(agentOrchestratorUrl(agentUrl, window.location.origin), kind, permTarget?.instance);
  const testNeedsPath = commandNeedsPath(testCmd);
  const reloadNeedsPath = commandNeedsPath(reloadCmd);

  const applyCmds = prepared ? applyCommands(prepared.code, DOCKER_CONTAINER, agent.instance) : null;

  // Whether each field came pre-filled from real detection (vs. an OS default) —
  // drives the "confirmed from detection" affordance so the flow reads as
  // confirm-not-type.
  const detKindMatches = asKind(det?.kind) === kind;
  const fromDetection = (val: string | undefined) => detKindMatches && !!val;

  async function prepare() {
    if (testNeedsPath || reloadNeedsPath) return;
    setPreparing(true);
    setPrepareError('');
    setApplied(false);
    try {
      const res = await api.prepareAdminOp(agent.id, 'set_proxy_mode', {
        proxy_mode: 'existing',
        proxy_type: kind,
        proxy_config_dir: configDir,
        proxy_reload_cmd: reloadCmd,
        proxy_test_cmd: testCmd,
        proxy_service: service,
        proxy_log_paths: logList,
      });
      setPrepared(res);
    } catch (e) {
      setPrepareError(errMessage(e, t('existing.prepareFailed')));
    } finally {
      setPreparing(false);
    }
  }

  // Poll the agent's pending ops while we have a prepared op that isn't applied
  // yet. The op disappears from the pending list (or flips out of "pending")
  // once the host runs `apply`; either signal flips us to applied. The agent
  // model doesn't surface proxy_mode, so the pending-list is the source of truth.
  const poll = useCallback(async () => {
    if (!prepared || applied) return;
    try {
      const { ops } = await api.listAdminOps(agent.id);
      const mine = ops.find((o) => o.id === prepared.id);
      if (!mine || mine.status !== 'pending') setApplied(true);
    } catch {
      // Transient errors are fine — we just retry on the next tick.
    }
  }, [prepared, applied, agent.id]);

  const shouldPoll = !!prepared && !applied;
  usePolling(shouldPoll ? poll : NOOP, 4000);

  // The agent caches its proxy detection for minutes; while the assistant is
  // open, ask for a fresh one so changes on the host show up within seconds.
  const refreshDetection = useCallback(() => {
    api.detectAgent(agent.id).catch(() => {
      // An older or disconnected agent refreshes on its own schedule.
    });
  }, [agent.id]);
  usePolling(open ? refreshDetection : NOOP, 10000);

  async function cancel() {
    if (!prepared) return;
    try {
      await api.cancelAdminOp(agent.id, prepared.id);
    } catch {
      // If it already vanished (expired/claimed) the panel reset is enough.
    }
    setPrepared(null);
    setApplied(false);
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('existing.title')}
      description={agent.fqdn}
      wide
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            {t('common.close')}
          </Button>
          {!prepared && (
            <Button onClick={prepare} loading={preparing} disabled={testNeedsPath || reloadNeedsPath}>
              {t('existing.prepare')}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-5">
        {det?.installed && detKindMatches ? (
          <Callout tone="success" title={t('existing.detectedTitle')}>
            {t('existing.detectedBody', {
              name: det.version ? `${det.kind} ${det.version}` : det.kind,
            })}
          </Callout>
        ) : (
          <Callout tone="warning">{t('existing.noDetection')}</Callout>
        )}

        <Field label={t('existing.proxyKind')} hint={t('existing.proxyKindHint')}>
          <Select
            value={kind}
            onChange={(e) => setKind(e.target.value as ProxyKind)}
            disabled={!!prepared}
          >
            {KINDS.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </Select>
        </Field>

        <div className="grid gap-4 sm:grid-cols-2">
          <ConfirmField
            label={t('existing.configDir')}
            value={configDir}
            onChange={setConfigDir}
            confirmed={fromDetection(det?.config_dir) && permConfigDirAllowed(kind, det?.config_dir ?? '')}
            disabled={!!prepared}
            mono
          />
          <ConfirmField
            label={t('existing.service')}
            value={service}
            onChange={setService}
            confirmed={false}
            disabled={!!prepared}
            mono
          />
          <ConfirmField
            label={t('existing.testCmd')}
            value={testCmd}
            onChange={setTestCmd}
            confirmed={false}
            disabled={!!prepared}
            error={testNeedsPath ? t('existing.needsAbsolutePath') : undefined}
            mono
          />
          <ConfirmField
            label={t('existing.reloadCmd')}
            value={reloadCmd}
            onChange={setReloadCmd}
            confirmed={false}
            disabled={!!prepared}
            error={reloadNeedsPath ? t('existing.needsAbsolutePath') : undefined}
            mono
          />
        </div>

        <Field label={t('existing.logPaths')} hint={t('existing.logPathsHint')}>
          <Textarea
            value={logPaths}
            onChange={(e) => setLogPaths(e.target.value)}
            rows={Math.max(2, logList.length)}
            disabled={!!prepared}
            className="font-mono sm:text-xs"
          />
          {det && detKindMatches && (det.log_paths?.length ?? 0) > 0 && (
            <p className="mt-1.5 flex items-center gap-1 text-xs text-success-fg">
              <Check className="h-3 w-3" /> {t('existing.confirmedFromDetection')}
            </p>
          )}
        </Field>

        {prepareError && <Callout tone="danger">{prepareError}</Callout>}

        {prepared && (
          <div ref={resultRef} className="scroll-mt-4">
            <ResultPanel
              code={prepared.code}
              expiresAt={prepared.expires_at}
              binaryCmd={applyCmds?.binary ?? ''}
              dockerCmd={applyCmds?.docker ?? ''}
              permBlock={agentIsRoot ? '' : permBlock}
              permUnsafe={!agentIsRoot && !permBlock}
              permGroup={permTarget?.group ?? ''}
              permInstance={permTarget?.instance ?? ''}
              permRoute={permRoute}
              helperCmd={helperCmd}
              permFix={permFix}
              applied={applied}
              onCancel={cancel}
            />
          </div>
        )}

        {/* Advanced fallback: the raw agent.yaml snippet, for operators who
            prefer editing the file by hand instead of running `apply`. */}
        <div className="rounded-lg border border-border">
          <button
            type="button"
            onClick={() => setAdvancedOpen((v) => !v)}
            aria-expanded={advancedOpen}
            className="flex w-full items-center gap-2 px-3.5 py-2.5 text-left text-sm font-medium text-fg-muted transition-colors hover:text-fg"
          >
            {advancedOpen ? (
              <ChevronDown className="h-4 w-4" />
            ) : (
              <ChevronRight className="h-4 w-4" />
            )}
            {t('existing.advancedTitle')}
          </button>
          {advancedOpen && (
            <div className="border-t border-border px-3.5 py-3">
              <p className="mb-2 text-xs text-fg-faint">{t('existing.advancedHint')}</p>
              <CommandBlock text={yaml} label={t('existing.applyTitle')} wrap={false} />
            </div>
          )}
        </div>
      </div>
    </Modal>
  );
}

const NOOP = () => {};

// The wiki page on setting existing-mode permissions by hand: in the help
// panel when there is one, otherwise the help page.
const PERMS_HELP_PAGE = 'existing-proxy-permissions';

// The section of that page on a named agent built by hand, and the step that
// sets up the root helper of an instance from `setup --instance`.
const INSTANCE_BY_HAND_HELP = `${PERMS_HELP_PAGE}#named-agent-instances`;
const INSTANCE_HELPER_HELP = 'agent-instances#3-set-up-its-root-helper';

function PermsGuideLink({ page = PERMS_HELP_PAGE, children }: { page?: string; children: React.ReactNode }) {
  const help = useContext(HelpContext);
  const cls = 'font-medium text-accent hover:underline';
  return help
    ? <button type="button" onClick={() => help.openHelp(page)} className={cls}>{children}</button>
    : <Link to={`/help/${page}`} className={cls}>{children}</Link>;
}

// ResultPanel renders the §19 prepare result: the one-time code, the two apply
// commands, the least-privilege permission grants, and a live pending/applied
// status with a Cancel affordance while pending.
function ResultPanel({
  code,
  expiresAt,
  binaryCmd,
  dockerCmd,
  permBlock,
  permUnsafe,
  permGroup,
  permInstance,
  permRoute,
  helperCmd,
  permFix,
  applied,
  onCancel,
}: {
  code: string;
  expiresAt: string;
  binaryCmd: string;
  dockerCmd: string;
  permBlock: string;
  permUnsafe: boolean;
  permGroup: string;
  permInstance: string;
  permRoute: InstanceGrantRoute;
  helperCmd: string;
  // Why there is no block; null when only the directory is outside the roots.
  permFix: ExistingPermFix | null;
  applied: boolean;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const at = localTime(expiresAt);

  return (
    <div className="space-y-4 rounded-lg border border-accent/40 bg-accent-soft/40 p-4">
      <div>
        <p className="text-sm font-medium text-fg">{t('existing.codeTitle')}</p>
        <p className="mt-2 select-all font-mono text-2xl font-semibold tracking-widest text-accent">
          {code}
        </p>
        <p className="mt-1 text-xs text-fg-faint">
          {at ? t('existing.expiresAt', { time: at }) : t('existing.expiresSoon')}
        </p>
      </div>

      <div>
        <p className="mb-1 text-sm font-medium text-fg">{t('existing.runTitle')}</p>
        <p className="mb-2 text-xs text-fg-faint">{t('existing.runHint')}</p>
        <CommandBlock text={binaryCmd} label={t('existing.cmdBinary')} />
        <p className="mt-1 text-xs text-fg-faint">{t('existing.binaryHint')}</p>
        <div className="mt-3">
          <CommandBlock text={dockerCmd} label={t('existing.cmdDocker')} />
          <p className="mt-1 text-xs text-fg-faint">{t('existing.dockerHint')}</p>
        </div>
      </div>

      {permBlock ? (
        <div className="space-y-3">
          {permRoute !== 'grants' && (
            <>
              <Callout tone="info">
                {t(permRoute === 'helper' ? 'existing.permsHelperOnly' : 'existing.permsHelperOrGrants', { instance: permInstance })}{' '}
                <PermsGuideLink page={INSTANCE_HELPER_HELP}>{t('existing.permsInstanceGuide')}</PermsGuideLink>
              </Callout>
              <CommandBlock
                text={helperCmd}
                label={t(permRoute === 'helper' ? 'existing.permsHelperCmd' : 'existing.permsHelperCmdSetup')}
                explanation={t('existing.permsHelperExplain')}
              />
            </>
          )}
          {permRoute !== 'helper' && (
            <CommandBlock
              text={permBlock}
              label={t(permRoute === 'either' ? 'existing.permsTitleByHand' : 'existing.permsTitle')}
              explanation={t('existing.permsExplain', { group: permGroup })}
            />
          )}
          {permRoute === 'either' && (
            <p className="text-xs">
              <PermsGuideLink page={INSTANCE_BY_HAND_HELP}>{t('existing.permsManualGuide')}</PermsGuideLink>
            </p>
          )}
        </div>
      ) : permFix?.unreported ? (
        <Callout tone="warning">
          {t('existing.permsInstanceUnreported')}{' '}
          <PermsGuideLink>{t('existing.permsManualGuide')}</PermsGuideLink>
        </Callout>
      ) : permFix && permFix.configDirs.length > 0 ? (
        <Callout tone="warning">
          {t('existing.permsInstanceDir', { instance: permFix.instance })}{' '}
          {permFix.configDirs.map((d, i) => (
            <span key={d}>
              {i > 0 ? ` ${t('existing.permsInstanceDirOr')} ` : ''}
              <code className="font-mono">{d}</code>
            </span>
          ))}
        </Callout>
      ) : permFix ? (
        <Callout tone="warning">
          {t('existing.permsInstanceMismatch')}{' '}
          <code className="font-mono">{`sudo nurproxy-agent setup --instance ${permFix.instance ?? '<name>'}`}</code>
        </Callout>
      ) : permUnsafe ? (
        <Callout tone="warning">{t('existing.permsUnsafeDir')}</Callout>
      ) : (
        <p className="text-xs text-fg-muted">{t('existing.permsRoot')}</p>
      )}

      <div className="border-t border-border pt-3">
        {applied ? (
          <p className="flex items-center gap-1.5 text-sm font-medium text-success-fg">
            <Check className="h-4 w-4" /> {t('existing.statusApplied')}
          </p>
        ) : (
          <div className="flex items-center justify-between gap-3">
            <p className="flex items-center gap-1.5 text-sm text-fg-muted">
              <Loader2 className="h-4 w-4 animate-spin" /> {t('existing.statusWaiting')}
            </p>
            <Button variant="danger-ghost" size="sm" onClick={onCancel}>
              {t('common.cancel')}
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}


// ConfirmField is a labelled input that signals when its value was pre-filled
// from live detection (a green check) — reinforcing the confirm-not-type flow —
// while still allowing an override.
function ConfirmField({
  label,
  value,
  onChange,
  confirmed,
  disabled,
  error,
  mono,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  confirmed: boolean;
  disabled?: boolean;
  error?: string;
  mono?: boolean;
}) {
  const { t } = useTranslation();
  return (
    <Field label={label}>
      <Input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled}
        aria-invalid={error ? true : undefined}
        className={mono ? 'font-mono sm:text-xs' : ''}
      />
      {error && <p className="mt-1.5 text-xs text-danger-fg">{error}</p>}
      {confirmed && !error && (
        <p className="mt-1.5 flex items-center gap-1 text-xs text-success-fg">
          <Check className="h-3 w-3" /> {t('existing.confirmedFromDetection')}
        </p>
      )}
    </Field>
  );
}
