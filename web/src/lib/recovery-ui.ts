import { createElement } from 'react';
import type { Agent, HardRecoveryAction, HardRecoveryPlan, RecoveryDiagnostic, RecoveryOperation } from './types';
import type { RecoveryBreaker } from './types';
import { agentReportedInstance, instanceGrantRoute } from './install.ts';
import { isDegraded, tunnelDown } from './status.ts';

export interface RepairAvailability {
  enabled: boolean;
  reason?: string;
}

export interface HardPlanAvailability extends RepairAvailability {
  phase?: 1 | 2;
}

export function newestHardPlan(plans: HardRecoveryPlan[], diagnosticID: string): HardRecoveryPlan | undefined {
  return plans
    .filter((plan) => plan.diagnostic_id === diagnosticID)
    .sort((left, right) => Date.parse(right.received_at) - Date.parse(left.received_at))[0];
}

export function hardPlanAvailability(diagnostic: RecoveryDiagnostic, plan: HardRecoveryPlan | undefined, now = new Date()): HardPlanAvailability {
  if (!diagnostic.hard_change || !diagnostic.repair_eligible) {
    return { enabled: false, reason: diagnostic.repair_refusal_code || 'hard_change' };
  }
  if (!plan) return { enabled: false, reason: 'hard_plan_pending' };
  if (plan.signed_helper_receipt) return { enabled: false, reason: 'hard_execution_complete' };
  if (Date.parse(plan.expires_at) <= now.getTime()) return { enabled: false, reason: 'hard_plan_expired' };
  if (plan.signed_execution_grant || plan.confirmation_event_ids.length >= 2) return { enabled: false, reason: 'hard_execution_active' };
  return { enabled: true, phase: plan.confirmation_event_ids.length === 0 ? 1 : 2 };
}

export function diagnosticActionVisible(diagnostic: RecoveryDiagnostic): boolean {
  return diagnostic.proposed_action !== '' || diagnostic.hard_change || diagnostic.ownership !== 'nurproxy';
}

export function diagnosticStateLabelKey(active: boolean): string {
  return active ? 'recovery.needsAttention' : 'recovery.resolved';
}

export function diagnosticResolutionLabelKey(diagnostic: RecoveryDiagnostic): string | null {
  return diagnostic.resolution_reason ? `recovery.resolutionReasons.${diagnostic.resolution_reason}` : null;
}

export function diagnosticBreaker(diagnostic: RecoveryDiagnostic): RecoveryBreaker {
  return diagnostic.breaker ?? { open: false };
}

export function RecoveryHistoryCardSummary({
  operation,
  translate,
  formatTime,
}: {
  operation: RecoveryOperation;
  translate: (key: string) => string;
  formatTime: (value: string) => string;
}) {
  return createElement('span', null,
    `${translate(`recovery.states.${operation.state}`)} · `,
    `${translate(`recovery.actions.${operation.action}`)} · `,
    `${translate(`recovery.sources.${operation.source}`)} · `,
    formatTime(operation.started_at),
  );
}

export function recoveryHistory(operations: RecoveryOperation[], diagnosticID: string): RecoveryOperation[] {
  return operations.filter((operation) => operation.diagnostic_id === diagnosticID);
}

export function diagnosticLocation(diagnostic: RecoveryDiagnostic): string | null {
  for (const path of diagnostic.affected_paths) {
    const marker = `${path}:`;
    const offset = diagnostic.evidence.indexOf(marker);
    if (offset < 0) continue;
    const suffix = diagnostic.evidence.slice(offset + marker.length);
    const line = /^(\d+)(?::\d+)?/.exec(suffix)?.[0];
    if (line) return `${path}:${line}`;

    const apacheMarker = ` of ${path}:`;
    const apacheOffset = diagnostic.evidence.indexOf(apacheMarker);
    if (apacheOffset < 0) continue;
    const apachePrefix = diagnostic.evidence.slice(0, apacheOffset);
    const apacheLine = /Syntax error on line (\d+)\s*$/i.exec(apachePrefix)?.[1];
    if (apacheLine) return `${path}:${apacheLine}`;
  }
  return null;
}

/** Recovery panel poll while a repair or privileged plan runs. */
export const RECOVERY_POLL_ACTIVE_MS = 3_000;
/** Recovery panel poll while nothing runs: new findings arrive with the agent's diagnosis cycle, not by the second. */
export const RECOVERY_POLL_IDLE_MS = 30_000;

export function recoveryPollMs(running: boolean): number {
  return running ? RECOVERY_POLL_ACTIVE_MS : RECOVERY_POLL_IDLE_MS;
}

/**
 * The open diagnostics out of the list that also holds resolved ones (the
 * server sends all open ones first, then the newest resolved), so the panel
 * needs one request for both.
 */
export function openDiagnostics<T extends { resolved_at?: string }>(all: T[]): T[] {
  return all.filter((diagnostic) => !diagnostic.resolved_at);
}

export function recoveryOperationTerminal(_operation: RecoveryOperation): boolean {
  return ['diagnosis_only', 'succeeded', 'rolled_back', 'rollback_failed', 'suppressed'].includes(_operation.state);
}

export function repairAvailability(
  _agent: Agent,
  _diagnostic: RecoveryDiagnostic,
  _operations: RecoveryOperation[],
): RepairAvailability {
  if (_diagnostic.hard_change) return { enabled: false, reason: 'hard_change' };
  if (_diagnostic.ownership !== 'nurproxy') return { enabled: false, reason: 'ownership_not_nurproxy' };
  if (!_diagnostic.auto_repair_eligible || !_diagnostic.proposed_action) {
    return { enabled: false, reason: 'not_safe_repair_eligible' };
  }
  if (_operations.some((operation) => operation.diagnostic_id === _diagnostic.id && !recoveryOperationTerminal(operation))) {
    return { enabled: false, reason: 'operation_active' };
  }
  const breaker = diagnosticBreaker(_diagnostic);
  if (breaker.open && breaker.reason !== 'rollback_failed_latched') {
    return { enabled: false, reason: 'circuit_breaker_open' };
  }
  if (_agent.status === 'offline' || _agent.status === 'pending') {
    return { enabled: false, reason: 'agent_disconnected' };
  }
  if (!_agent.recovery_capability || _agent.recovery_capability.stage < 1) {
    return { enabled: false, reason: 'recovery_capability_unavailable' };
  }
  if (!_agent.recovery_capability.actions.includes(_diagnostic.proposed_action)) {
    return { enabled: false, reason: 'action_unsupported' };
  }
  return { enabled: true };
}

export function recoveryErrorCode(error: unknown): string {
  if (typeof error === 'object' && error !== null && 'data' in error) {
    const data = error.data;
    if (typeof data === 'object' && data !== null && 'code' in data && typeof data.code === 'string') {
      return data.code;
    }
  }
  return 'unknown';
}

/** The recovery action whose failure is shown in the panel's error callout. */
export type RecoveryErrorKind = 'repair' | 'hard';

export type HelperHelloParse =
  | { ok: true; value: unknown }
  | { ok: false; reason: 'empty' | 'invalid_json' | 'not_object'; detail: string };

/**
 * Checks the pasted helper Hello before it is sent: it must be one JSON object.
 * The error detail is the parser's message, so the field can say what is wrong.
 */
export function parseHelperHello(text: string): HelperHelloParse {
  const trimmed = text.trim();
  if (trimmed === '') return { ok: false, reason: 'empty', detail: '' };
  let value: unknown;
  try {
    value = JSON.parse(trimmed);
  } catch (error) {
    return { ok: false, reason: 'invalid_json', detail: error instanceof Error ? error.message : String(error) };
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return { ok: false, reason: 'not_object', detail: 'expected a JSON object' };
  }
  return { ok: true, value };
}

// Mirrors internal/agent/instance: 1 to 32 lowercase letters, digits and
// inner dashes; "helper" and "locks" are reserved and "default" is the
// unnamed instance.
const INSTANCE_NAME = /^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$/;
const RESERVED_INSTANCE_NAMES = new Set(['default', 'helper', 'locks']);

/**
 * namedInstance returns the agent's instance name when it is a valid named
 * instance, else undefined (the default instance, or a name that does not
 * pass the agent's own validation).
 */
export function namedInstance(name: string | undefined): string | undefined {
  if (!name || RESERVED_INSTANCE_NAMES.has(name) || !INSTANCE_NAME.test(name)) return undefined;
  return name;
}

// One shell word: plain values as they are, anything else single-quoted.
function shellWord(value: string): string {
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * The root-only command that creates the helper on the agent host and prints
 * the signed Hello to paste back. The helper pins one existing proxy, nginx or
 * apache; anything else leaves a placeholder the operator has to fill in. A
 * named instance gets --instance; the name comes from the agent, so only a
 * valid one is added, and quoted as one shell word.
 */
export function helperBootstrapCommand(orchestratorUrl: string, proxyKind?: string, instance?: string): string {
  const kind = proxyKind === 'nginx' || proxyKind === 'apache' ? proxyKind : '<nginx|apache>';
  const name = namedInstance(instance);
  const instanceFlag = name ? ` --instance ${shellWord(name)}` : '';
  return `sudo nurproxy-agent helper-bootstrap --orchestrator ${orchestratorUrl.trim()} --proxy-kind ${kind}${instanceFlag}`;
}

/**
 * The commands that apply a prepared change on the agent's host. A package or
 * install script agent is found by the command itself, a named instance by its
 * name. The container's data directory is spelled out for images whose apply
 * does not look in /data yet.
 */
export function applyCommands(code: string, container: string, instance?: string): { binary: string; docker: string } {
  const name = namedInstance(instance);
  return {
    binary: `sudo nurproxy-agent apply ${code}${name ? ` --instance ${shellWord(name)}` : ''}`,
    docker: `docker exec ${container} nurproxy-agent apply ${code} --data-dir /data`,
  };
}

/**
 * The breaker file and units of an agent's root helper, mirroring instance.For
 * in internal/agent/instance: the default agent's, or a named instance's own.
 */
export function helperHostNames(instance?: string): { breakerFile: string; helperUnit: string; agentUnit: string } {
  const name = namedInstance(instance);
  const suffix = name ? `@${name}` : '';
  return {
    breakerFile: `/var/lib/nurproxy-agent/${name ? `instances/${name}/` : ''}helper/breaker.json`,
    helperUnit: `nurproxy-agent-helper${suffix}`,
    agentUnit: `nurproxy-agent${suffix}`,
  };
}

/**
 * The instance host commands may name: the agent's valid instance name, '' when
 * it reported to be the host's default agent, or undefined when it reported
 * neither (an older agent, an invalid name, no heartbeat since the orchestrator
 * started).
 */
export function agentHostInstance(agent: Pick<Agent, 'instance' | 'instance_reported'>): string | undefined {
  const reported = agentReportedInstance(agent);
  return reported ? namedInstance(reported) : reported;
}

/**
 * The commands that show how the agent's service is doing. An agent that did
 * not report its instance gets all agent services of the host.
 */
export function agentCheckCommands(agent: Pick<Agent, 'instance' | 'instance_reported'>): string {
  const instance = agentHostInstance(agent);
  const unit = instance === undefined ? "'nurproxy-agent*'" : helperHostNames(instance).agentUnit;
  return `sudo systemctl status ${unit}\nsudo journalctl -u ${unit} -n 50 --no-pager`;
}

/**
 * The command that restarts the agent's service. Without a reported instance
 * it only lists the agent services of the host: the default agent may be
 * another one, and restarting it takes down its sites for nothing.
 */
export function agentRestartCommand(agent: Pick<Agent, 'instance' | 'instance_reported'>): string {
  const instance = agentHostInstance(agent);
  return instance === undefined ? LIST_AGENT_UNITS : `sudo systemctl restart ${helperHostNames(instance).agentUnit}`;
}

const LIST_AGENT_UNITS = "systemctl list-units --all 'nurproxy-agent*'";

/**
 * The host command after an agent was deleted in the dashboard: uninstall for
 * the default agent, stopping its units for a named instance (the rest is in
 * the guide), and only listing the services when the instance is not known.
 */
export function agentRemovalCommand(agent: Pick<Agent, 'instance' | 'instance_reported'>): string {
  const instance = agentHostInstance(agent);
  if (instance === '') return 'sudo nurproxy-agent uninstall --purge';
  if (instance === undefined) return LIST_AGENT_UNITS;
  const { agentUnit, helperUnit } = helperHostNames(instance);
  return `sudo systemctl disable --now ${agentUnit}.service ${helperUnit}.socket\nsudo systemctl stop ${helperUnit}.service`;
}

/**
 * The note shown while no root helper is enrolled. A named instance needs the
 * helper for every change, unless it is known to work with grants set by hand.
 */
export function helperMissingNoteKey(agent: Pick<Agent, 'instance' | 'cert_dir' | 'proxy_permissions'>): string {
  const name = namedInstance(agent.instance);
  return name && instanceGrantRoute(agent, name) !== 'grants' ? 'recovery.helperNeededInstance' : 'recovery.helperOptional';
}

/**
 * The privileged action the helper would plan for a diagnostic, mirroring
 * recoverypolicy.HardActionForDiagnostic; undefined when there is none.
 */
export function hardActionForDiagnostic(diagnostic: Pick<RecoveryDiagnostic, 'code' | 'repair_scope'>): HardRecoveryAction | undefined {
  const scope = diagnostic.repair_scope;
  switch (diagnostic.code) {
    case 'systemd_sandbox_denied': return scope === 'agent_sandbox' ? 'repair_agent_sandbox_paths' : undefined;
    case 'permission_denied': return scope === 'exclusive_managed_directory' ? 'repair_managed_path_access' : undefined;
    case 'proxy_reload_failed': return scope === 'detected_proxy_service' ? 'validate_reload_proxy' : undefined;
    case 'proxy_not_running': return scope === 'detected_proxy_service' ? 'start_proxy' : undefined;
    case 'proxy_binary_missing': return scope === 'supported_package' ? 'install_supported_proxy_package' : undefined;
    case 'unknown_proxy_error': return scope === 'local_firewall' ? 'open_proxy_firewall_ports' : undefined;
    default: return undefined;
  }
}

/**
 * The privileged actions a named instance's helper offers (internal/agent/helper
 * namedInstanceProxyActions plus addInstanceRootActions): reloading the shared
 * proxy and repairing its own agent unit's sandbox and staging directory.
 */
const NAMED_INSTANCE_HARD_ACTIONS: readonly HardRecoveryAction[] = [
  'validate_reload_proxy',
  'repair_agent_sandbox_paths',
  'repair_managed_path_access',
];

/**
 * hardRepairHostWide reports whether a privileged fix is out of reach for a
 * named instance: installing packages, the firewall and starting or restarting
 * the proxy act on the whole host and stay with the default instance's helper.
 */
export function hardRepairHostWide(agent: Pick<Agent, 'instance'>, diagnostic: Pick<RecoveryDiagnostic, 'code' | 'repair_scope' | 'hard_change'>): boolean {
  if (!diagnostic.hard_change || !namedInstance(agent.instance)) return false;
  const action = hardActionForDiagnostic(diagnostic);
  return !action || !NAMED_INSTANCE_HARD_ACTIONS.includes(action);
}

// File names of the logs a built-in agent writes under its data dir (see
// internal/agent/logtail). They arrive among the agent's reported log paths.
const AGENT_LOG_NAME = 'nurproxy-agent.log';
const OWN_PROXY_LOG_SUFFIX = '/logs/caddy.log';

export interface AgentLogPaths {
  /** The agent's own log, when the agent writes one. */
  agent?: string;
  /** The proxy's log: the bundled Caddy's, else the host proxy's error log. */
  proxy?: string;
}

/** isOwnAgentLog reports whether a path is one of the agent's own log files. */
export function isOwnAgentLog(path: string): boolean {
  return path.endsWith('/' + AGENT_LOG_NAME) || path.endsWith(OWN_PROXY_LOG_SUFFIX);
}

/**
 * agentLogPaths picks the files behind the "Agent log" and "Proxy log" buttons
 * from what the agent reported. Only reported paths can be tailed. A built-in
 * agent's own Caddy log wins; in existing mode the host proxy's error log is
 * preferred over its access log.
 */
export function agentLogPaths(agent: Pick<Agent, 'proxy_detection' | 'proxy_mode'>): AgentLogPaths {
  const paths = agent.proxy_detection?.log_paths ?? [];
  const own = paths.find((p) => p.endsWith('/' + AGENT_LOG_NAME));
  const ownProxy = agent.proxy_mode === 'existing' ? undefined : paths.find((p) => p.endsWith(OWN_PROXY_LOG_SUFFIX));
  const host = paths.filter((p) => !isOwnAgentLog(p));
  const proxy = ownProxy ?? host.find((p) => /error/i.test(p)) ?? host[0];
  return { agent: own, proxy };
}

/** proxyDown: a built-in agent that is connected but whose bundled Caddy is not running. */
export function proxyDown(agent: Pick<Agent, 'status' | 'proxy_mode' | 'caddy_running'>): boolean {
  return agent.status === 'adopted' && agent.proxy_mode !== 'existing' && agent.caddy_running === false;
}

export type AgentErrorInfo =
  | { kind: 'port_in_use'; ports: number[] }
  | { kind: 'port_denied'; ports: number[] }
  | { kind: 'caddy_missing' }
  | { kind: 'caddy_start' }
  | { kind: 'unknown' };

function portsIn(raw: string): number[] {
  const found = new Set<number>();
  for (const m of raw.matchAll(/:(\d{2,5})\b/g)) {
    const port = Number(m[1]);
    if (port > 0 && port < 65536) found.add(port);
  }
  return [...found];
}

/**
 * agentErrorInfo recognises the agent's local-proxy failures so the page can
 * say them in plain words and offer the right host command. Unknown text is
 * shown as reported.
 */
export function agentErrorInfo(raw: string | undefined): AgentErrorInfo {
  const text = (raw ?? '').trim();
  if (!text) return { kind: 'unknown' };
  const lower = text.toLowerCase();
  if (lower.includes('address already in use') || lower.includes('ports already in use') || lower.includes('could not bind')) {
    const ports = portsIn(text);
    return { kind: 'port_in_use', ports: ports.length > 0 ? ports : [80, 443] };
  }
  if (lower.includes('bind: permission denied')) {
    const ports = portsIn(text);
    return { kind: 'port_denied', ports: ports.length > 0 ? ports : [80, 443] };
  }
  if (lower.includes('caddy binary not found')) return { kind: 'caddy_missing' };
  if (lower.includes('failed to start caddy')) return { kind: 'caddy_start' };
  return { kind: 'unknown' };
}

/** portCheckCommand lists which process listens on the given TCP ports. */
export function portCheckCommand(ports: number[]): string {
  const list = ports.length > 0 ? ports : [80, 443];
  const filter = list.map((p) => `sport = :${p}`).join(' or ');
  return list.length === 1 ? `sudo ss -ltnp '${filter}'` : `sudo ss -ltnp '( ${filter} )'`;
}

/** What needs a look on an approved agent, worst first; null when it is fine. */
export type AgentProblem = 'offline' | 'error' | 'degraded' | 'outdated';

/**
 * agentProblem ranks an agent's state for the list, the filter chips and the
 * preselection: unreachable, then serving nothing or reporting open error
 * diagnostics, then limited, then outdated.
 */
export function agentProblem(agent: Pick<Agent, 'status' | 'proxy_mode' | 'caddy_running' | 'open_issues' | 'last_error' | 'proxy_permissions' | 'version_status' | 'tunnel' | 'config_too_large'>): AgentProblem | null {
  if (agent.status === 'offline') return 'offline';
  if (agent.status === 'error' || proxyDown(agent) || tunnelDown(agent) || (agent.open_issues ?? 0) > 0) return 'error';
  if (agent.status === 'pending') return null;
  if (isDegraded(agent)) return 'degraded';
  if (agent.version_status === 'outdated') return 'outdated';
  return null;
}

const PROBLEM_RANK: Record<AgentProblem, number> = { offline: 0, error: 1, degraded: 3, outdated: 4 };

/**
 * problemRank sorts worst first; healthy agents come last. Among errors, an
 * agent that serves nothing (proxy or tunnel down) comes before one with open findings.
 */
export function problemRank(agent: Parameters<typeof agentProblem>[0]): number {
  const p = agentProblem(agent);
  if (!p) return 5;
  if (p === 'error' && agent.status !== 'error' && !proxyDown(agent) && !tunnelDown(agent)) return 2;
  return PROBLEM_RANK[p];
}

/** diagnosticHostPath is the file to look at on the host: the line from the evidence, else the first affected path. */
export function diagnosticHostPath(diagnostic: RecoveryDiagnostic): string | null {
  return diagnosticLocation(diagnostic) ?? diagnostic.affected_paths[0] ?? null;
}

/**
 * helperEnrollmentNeeded: the root helper only matters for privileged changes,
 * so the enrollment card is offered when an open finding needs one.
 */
export function helperEnrollmentNeeded(activeDiagnostics: RecoveryDiagnostic[], agent: Pick<Agent, 'instance'> = {}): boolean {
  return activeDiagnostics.some((d) => d.hard_change && d.repair_eligible && !hardRepairHostWide(agent, d));
}

/** resolveAgentRef finds an agent by id, name or hostname (case-insensitive). */
export function resolveAgentRef<T extends Pick<Agent, 'id' | 'name' | 'fqdn'>>(agents: T[], ref: string | null): T | undefined {
  if (!ref) return undefined;
  const r = ref.trim().toLowerCase().replace(/\.$/, '');
  return agents.find((a) => a.id === ref)
    ?? agents.find((a) => a.name.toLowerCase() === r)
    ?? agents.find((a) => a.fqdn.toLowerCase().replace(/\.$/, '') === r);
}

/** agentRef is how an agent appears in the URL: its name when unique, else its id. */
export function agentRef(agent: Pick<Agent, 'id' | 'name'>, agents: Pick<Agent, 'id' | 'name'>[]): string {
  const name = agent.name.trim();
  if (!name) return agent.id;
  const same = agents.filter((a) => a.name.trim().toLowerCase() === name.toLowerCase());
  return same.length === 1 ? name : agent.id;
}

/** How a pending agent is named before it has a name: the first label of its hostname ("edge9"). */
export function pendingName(agent: Pick<Agent, 'name' | 'fqdn'>): string {
  return agent.name.trim() || agent.fqdn.split('.')[0] || agent.fqdn;
}

/** The agent page with its approve dialog open. */
export function approveLink(id: string): string {
  return `/agents?agent=${encodeURIComponent(id)}&approve=1`;
}

/** Whole seconds until iso, never negative; null without a time. */
export function secondsUntil(iso: string | undefined, now = Date.now()): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso) - now;
  return Number.isNaN(ms) ? null : Math.max(0, Math.round(ms / 1000));
}
