import { createElement } from 'react';
import type { Agent, HardRecoveryPlan, RecoveryDiagnostic, RecoveryOperation } from './types';
import type { RecoveryBreaker } from './types';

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

/**
 * The root-only command that creates the helper on the agent host and prints
 * the signed Hello to paste back. The helper pins one existing proxy, nginx or
 * apache; anything else leaves a placeholder the operator has to fill in.
 */
export function helperBootstrapCommand(orchestratorUrl: string, proxyKind?: string): string {
  const kind = proxyKind === 'nginx' || proxyKind === 'apache' ? proxyKind : '<nginx|apache>';
  return `sudo nurproxy-agent helper-bootstrap --orchestrator ${orchestratorUrl.trim()} --proxy-kind ${kind}`;
}
