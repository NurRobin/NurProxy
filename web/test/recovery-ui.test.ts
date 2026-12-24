import assert from 'node:assert/strict';
import test from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  diagnosticLocation,
  diagnosticResolutionLabelKey,
  diagnosticStateLabelKey,
  diagnosticActionVisible,
  diagnosticBreaker,
  recoveryErrorCode,
  recoveryHistory,
  RecoveryHistoryCardSummary,
  recoveryOperationTerminal,
  repairAvailability,
  hardPlanAvailability,
  newestHardPlan,
  parseHelperHello,
  helperBootstrapCommand,
  agentCheckCommands,
  agentRemovalCommand,
  agentLogPaths,
  agentErrorInfo,
  portCheckCommand,
  agentProblem,
  problemRank,
  proxyDown,
  diagnosticHostPath,
  helperEnrollmentNeeded,
  helperHostNames,
  helperMissingNoteKey,
  hardActionForDiagnostic,
  hardRepairHostWide,
  namedInstance,
  resolveAgentRef,
  agentRef,
  openDiagnostics,
  recoveryPollMs,
} from '../src/lib/recovery-ui.ts';
import { pollingActive } from '../src/lib/usePolling.ts';
import type { Agent, HardRecoveryPlan, RecoveryDiagnostic, RecoveryOperation } from '../src/lib/types.ts';

const agent = {
  id: 'agent-1',
  status: 'adopted',
  recovery_capability: { stage: 1, actions: ['remove_managed_temp'] },
} as Agent;

const diagnostic = {
  id: 'diag-1',
  ownership: 'nurproxy',
  auto_repair_eligible: true,
  hard_change: false,
  proposed_action: 'remove_managed_temp',
} as RecoveryDiagnostic;

test('only final recovery states stop progress polling', () => {
  for (const state of ['diagnosis_only', 'succeeded', 'rolled_back', 'rollback_failed', 'suppressed']) {
    assert.equal(recoveryOperationTerminal({ state } as RecoveryOperation), true, state);
  }
  for (const state of ['detected', 'planned', 'snapshotted', 'applying', 'validating', 'rolling_back']) {
    assert.equal(recoveryOperationTerminal({ state } as RecoveryOperation), false, state);
  }
});

test('safe typed repairs are executable when the capable agent is available', () => {
  assert.deepEqual(repairAvailability(agent, diagnostic, []), { enabled: true });
});

test('authoritative open breaker disables a safe manual repair', () => {
  assert.deepEqual(repairAvailability(agent, { ...diagnostic, breaker: { open: true, reason: 'failure_threshold' } }, []), {
    enabled: false,
    reason: 'circuit_breaker_open',
  });
});

test('missing breaker projection is transitionally treated as closed', () => {
  assert.deepEqual(diagnosticBreaker({ ...diagnostic, breaker: undefined }), { open: false });
});

test('rollback-failed latch keeps the explicit manual validation escape available', () => {
  assert.deepEqual(repairAvailability(agent, { ...diagnostic, breaker: { open: true, reason: 'rollback_failed_latched' } }, []), {
    enabled: true,
  });
});

test('hard changes stay visible but disabled in stage one', () => {
  assert.deepEqual(repairAvailability(agent, { ...diagnostic, hard_change: true }, []), {
    enabled: false,
    reason: 'hard_change',
  });
});

test('hard repair plans require two distinct visible confirmation turns', () => {
  const hard = { ...diagnostic, hard_change: true, repair_eligible: true } as RecoveryDiagnostic;
  const base = {
    diagnostic_id: hard.id, helper_plan_id: 'plan-new', expires_at: '2026-08-29T22:00:00Z',
    confirmation_event_ids: [],
  } as unknown as HardRecoveryPlan;
  assert.deepEqual(hardPlanAvailability(hard, base, new Date('2026-08-29T21:00:00Z')), { enabled: true, phase: 1 });
  assert.deepEqual(hardPlanAvailability(hard, { ...base, confirmation_event_ids: ['confirm-1'] }, new Date('2026-08-29T21:00:00Z')), { enabled: true, phase: 2 });
  assert.deepEqual(hardPlanAvailability(hard, { ...base, confirmation_event_ids: ['confirm-1', 'confirm-2'], signed_execution_grant: {} }, new Date('2026-08-29T21:00:00Z')), { enabled: false, reason: 'hard_execution_active' });
  assert.deepEqual(hardPlanAvailability(hard, base, new Date('2026-08-29T23:00:00Z')), { enabled: false, reason: 'hard_plan_expired' });
});

test('newest hard plan is selected only for its exact diagnostic', () => {
  const plans = [
    { helper_plan_id: 'old', diagnostic_id: 'diag-1', received_at: '2026-08-29T20:00:00Z' },
    { helper_plan_id: 'other', diagnostic_id: 'diag-2', received_at: '2026-08-29T22:00:00Z' },
    { helper_plan_id: 'new', diagnostic_id: 'diag-1', received_at: '2026-08-29T21:00:00Z' },
  ] as HardRecoveryPlan[];
  assert.equal(newestHardPlan(plans, 'diag-1')?.helper_plan_id, 'new');
});

test('active repairs and missing capabilities disable duplicate execution', () => {
  const active = [{ diagnostic_id: diagnostic.id, state: 'applying' }] as RecoveryOperation[];
  assert.deepEqual(repairAvailability(agent, diagnostic, active), {
    enabled: false,
    reason: 'operation_active',
  });
  assert.deepEqual(repairAvailability({ ...agent, recovery_capability: undefined }, diagnostic, []), {
    enabled: false,
    reason: 'recovery_capability_unavailable',
  });
});

test('structured API error codes survive for actionable UI feedback', () => {
  assert.equal(recoveryErrorCode({ data: { code: 'circuit_breaker_open' } }), 'circuit_breaker_open');
  assert.equal(recoveryErrorCode(new Error('network')), 'unknown');
});

test('file and line are extracted only for an affected path', () => {
  assert.equal(diagnosticLocation({
    ...diagnostic,
    affected_paths: ['/etc/nginx/sites-enabled/app.conf'],
    evidence: 'nginx: [emerg] unexpected } in /etc/nginx/sites-enabled/app.conf:42:9',
  }), '/etc/nginx/sites-enabled/app.conf:42:9');
  assert.equal(diagnosticLocation({
    ...diagnostic,
    affected_paths: ['/etc/apache2/sites-enabled/app.conf'],
    evidence: 'Syntax error on line 17 of /etc/apache2/sites-enabled/app.conf:\nInvalid command',
  }), '/etc/apache2/sites-enabled/app.conf:17');
  assert.equal(diagnosticLocation({ ...diagnostic, affected_paths: [], evidence: 'somewhere:7' }), null);
});

test('production-shaped hard, operator, and system diagnoses stay visible without a typed action', () => {
  for (const candidate of [
    { ownership: 'nurproxy', hard_change: true, reason: 'hard_change' },
    { ownership: 'operator', hard_change: false, reason: 'ownership_not_nurproxy' },
    { ownership: 'system', hard_change: false, reason: 'ownership_not_nurproxy' },
  ] as const) {
    const shaped = {
      ...diagnostic,
      ownership: candidate.ownership,
      hard_change: candidate.hard_change,
      auto_repair_eligible: false,
      proposed_action: '',
    } as RecoveryDiagnostic;
    assert.equal(diagnosticActionVisible(shaped), true, candidate.ownership);
    assert.deepEqual(repairAvailability(agent, shaped, []), { enabled: false, reason: candidate.reason });
  }
});

test('repair history is scoped to the selected diagnostic', () => {
  const history = [
    { operation_id: 'new', diagnostic_id: 'diag-1' },
    { operation_id: 'other', diagnostic_id: 'diag-2' },
    { operation_id: 'old', diagnostic_id: 'diag-1' },
  ] as RecoveryOperation[];
  assert.deepEqual(recoveryHistory(history, 'diag-1').map((item) => item.operation_id), ['new', 'old']);
});

test('collapsed historical operation summary renders its source', () => {
  const operation = {
    operation_id: 'op-old', diagnostic_id: 'diag-1', action: 'remove_managed_temp', source: 'automatic', state: 'rolled_back',
    started_at: '2026-08-29T05:00:00Z',
  } as RecoveryOperation;
  const markup = renderToStaticMarkup(createElement(RecoveryHistoryCardSummary, {
    operation,
    translate: (key: string) => key,
    formatTime: () => 'relative-time',
  }));
  assert.match(markup, /recovery\.states\.rolled_back/);
  assert.match(markup, /recovery\.actions\.remove_managed_temp/);
  assert.match(markup, /recovery\.sources\.automatic/);
  assert.match(markup, /relative-time/);
});

test('incident state is independent from original fault severity and repair outcome', () => {
  assert.equal(diagnosticStateLabelKey(true), 'recovery.needsAttention');
  assert.equal(diagnosticStateLabelKey(false), 'recovery.resolved');
  assert.equal(diagnosticResolutionLabelKey({ resolution_reason: 'resource_disappeared' } as RecoveryDiagnostic), 'recovery.resolutionReasons.resource_disappeared');
  assert.equal(diagnosticResolutionLabelKey({} as RecoveryDiagnostic), null);
});

test('hidden polling continues only while a recovery operation is active', () => {
  assert.equal(pollingActive('hidden', true), true);
  assert.equal(pollingActive('hidden', false), false);
  assert.equal(pollingActive('visible', false), true);
});

test('parseHelperHello accepts one JSON object and says what is wrong otherwise', () => {
  assert.deepEqual(parseHelperHello('  {"envelope":{}} '), { ok: true, value: { envelope: {} } });
  assert.equal((parseHelperHello('   ') as { reason: string }).reason, 'empty');
  const broken = parseHelperHello('{"envelope":');
  assert.equal(broken.ok, false);
  assert.equal((broken as { reason: string }).reason, 'invalid_json');
  assert.notEqual((broken as { detail: string }).detail, '');
  assert.equal((parseHelperHello('[1,2]') as { reason: string }).reason, 'not_object');
  assert.equal((parseHelperHello('"text"') as { reason: string }).reason, 'not_object');
});

test('helperBootstrapCommand pins the detected proxy or leaves a placeholder', () => {
  assert.equal(
    helperBootstrapCommand('https://np.example.com ', 'nginx'),
    'sudo nurproxy-agent helper-bootstrap --orchestrator https://np.example.com --proxy-kind nginx',
  );
  assert.match(helperBootstrapCommand('https://np.example.com', 'caddy'), /--proxy-kind <nginx\|apache>$/);
});

test('helperBootstrapCommand adds --instance only for a valid named instance', () => {
  const base = 'sudo nurproxy-agent helper-bootstrap --orchestrator https://np.example.com --proxy-kind nginx';
  assert.equal(helperBootstrapCommand('https://np.example.com', 'nginx', 'edge2'), `${base} --instance edge2`);
  // Empty and the default instance: the command stays exactly as before.
  for (const name of [undefined, '', 'default']) {
    assert.equal(helperBootstrapCommand('https://np.example.com', 'nginx', name), base);
  }
  // The name comes from the agent: anything that is not a valid instance name
  // never reaches the root command, quoted or not.
  for (const evil of ['x; rm -rf /', '$(id)', "a'b", 'Edge2', '-x', 'helper', 'locks', '../etc', 'a'.repeat(33), 'edge2\n--proxy-kind apache']) {
    assert.equal(namedInstance(evil), undefined, evil);
    assert.equal(helperBootstrapCommand('https://np.example.com', 'nginx', evil), base, evil);
  }
});

test('hardRepairHostWide hides privileged fixes a named instance helper does not offer', () => {
  const diag = (code: RecoveryDiagnostic['code'], repair_scope: string) => ({ code, repair_scope, hard_change: true });
  const named = { instance: 'edge2' };
  assert.equal(hardActionForDiagnostic(diag('proxy_reload_failed', 'detected_proxy_service')), 'validate_reload_proxy');
  // A named helper reloads the shared proxy and repairs its own unit and staging directory.
  for (const [code, scope] of [
    ['proxy_reload_failed', 'detected_proxy_service'],
    ['systemd_sandbox_denied', 'agent_sandbox'],
    ['permission_denied', 'exclusive_managed_directory'],
  ] as const) {
    assert.equal(hardRepairHostWide(named, diag(code, scope)), false, code);
  }
  for (const [code, scope] of [
    ['proxy_binary_missing', 'supported_package'],
    ['unknown_proxy_error', 'local_firewall'],
    ['proxy_not_running', 'detected_proxy_service'],
  ] as const) {
    assert.equal(hardRepairHostWide(named, diag(code, scope)), true, code);
    // The default instance keeps every privileged fix.
    assert.equal(hardRepairHostWide({}, diag(code, scope)), false, code);
    assert.equal(hardRepairHostWide({ instance: 'default' }, diag(code, scope)), false, code);
  }
  assert.equal(hardRepairHostWide(named, { ...diag('proxy_not_running', 'detected_proxy_service'), hard_change: false }), false);
});

test('agentLogPaths separates the agent log, the bundled Caddy log and host logs', () => {
  const builtIn = agentLogPaths({ proxy_mode: 'built-in', proxy_detection: { installed: false, log_paths: ['/var/log/caddy/access.log', '/var/lib/a/logs/nurproxy-agent.log', '/var/lib/a/logs/caddy.log'] } });
  assert.deepEqual(builtIn, { agent: '/var/lib/a/logs/nurproxy-agent.log', proxy: '/var/lib/a/logs/caddy.log' });
  const existing = agentLogPaths({ proxy_mode: 'existing', proxy_detection: { installed: true, log_paths: ['/var/log/nginx/access.log', '/var/log/nginx/error.log', '/d/logs/nurproxy-agent.log', '/d/logs/caddy.log'] } });
  assert.deepEqual(existing, { agent: '/d/logs/nurproxy-agent.log', proxy: '/var/log/nginx/error.log' });
  assert.deepEqual(agentLogPaths({ proxy_mode: 'built-in' }), { agent: undefined, proxy: undefined });
});

test('agentErrorInfo recognises port conflicts and missing Caddy', () => {
  const cases: [string | undefined, ReturnType<typeof agentErrorInfo>][] = [
    ['caddy: listen tcp :443: bind: address already in use', { kind: 'port_in_use', ports: [443] }],
    ['Caddy could not bind :80/:443 — are the ports already in use (nginx/apache)? loading config: x', { kind: 'port_in_use', ports: [80, 443] }],
    ['listen tcp 0.0.0.0:80: bind: permission denied', { kind: 'port_denied', ports: [80] }],
    ['Caddy binary not found — no local reverse proxy (install caddy on this host)', { kind: 'caddy_missing' }],
    ['failed to start Caddy: exec: permission denied', { kind: 'caddy_start' }],
    ['something else', { kind: 'unknown' }],
    [undefined, { kind: 'unknown' }],
  ];
  for (const [raw, want] of cases) assert.deepEqual(agentErrorInfo(raw), want, String(raw));
});

test('portCheckCommand builds a valid ss filter', () => {
  assert.equal(portCheckCommand([443]), "sudo ss -ltnp 'sport = :443'");
  assert.equal(portCheckCommand([80, 443]), "sudo ss -ltnp '( sport = :80 or sport = :443 )'");
  assert.equal(portCheckCommand([]), "sudo ss -ltnp '( sport = :80 or sport = :443 )'");
});

test('agentProblem ranks offline, proxy down and open issues above limited and outdated', () => {
  const base = { status: 'adopted', proxy_mode: 'built-in', caddy_running: true } as Agent;
  const cases: [Partial<Agent>, string | null][] = [
    [{}, null],
    [{ status: 'offline' }, 'offline'],
    [{ caddy_running: false }, 'error'],
    [{ caddy_running: false, proxy_mode: 'existing' }, null],
    [{ open_issues: 2 }, 'error'],
    [{ last_error: 'x' }, 'degraded'],
    [{ proxy_mode: 'existing', caddy_running: false, proxy_permissions: { checked: true, ok: false } as Agent['proxy_permissions'] }, 'degraded'],
    [{ version_status: 'outdated' }, 'outdated'],
    [{ status: 'pending' }, null],
  ];
  for (const [patch, want] of cases) assert.equal(agentProblem({ ...base, ...patch } as Agent), want, JSON.stringify(patch));
  assert.ok(problemRank({ ...base, status: 'offline' } as Agent) < problemRank({ ...base, open_issues: 1 } as Agent));
  assert.ok(problemRank({ ...base, open_issues: 1 } as Agent) < problemRank(base));
  assert.ok(problemRank({ ...base, caddy_running: false } as Agent) < problemRank({ ...base, open_issues: 1 } as Agent));
  assert.equal(proxyDown({ status: 'offline', caddy_running: false, proxy_mode: 'built-in' }), false);
});

test('diagnosticHostPath prefers the evidence line, then the first path', () => {
  const d = { ...diagnostic, affected_paths: ['/etc/nginx/sites-enabled/shop.conf'], evidence: 'nginx: [emerg] x in /etc/nginx/sites-enabled/shop.conf:12' } as RecoveryDiagnostic;
  assert.equal(diagnosticHostPath(d), '/etc/nginx/sites-enabled/shop.conf:12');
  assert.equal(diagnosticHostPath({ ...d, evidence: '' }), '/etc/nginx/sites-enabled/shop.conf');
  assert.equal(diagnosticHostPath({ ...d, evidence: '', affected_paths: [] }), null);
  assert.equal(helperEnrollmentNeeded([d]), false);
  assert.equal(helperEnrollmentNeeded([{ ...d, hard_change: true, repair_eligible: false }]), false);
  assert.equal(helperEnrollmentNeeded([{ ...d, hard_change: true, repair_eligible: true }]), true);
  // A named instance needs no helper for a fix only the default instance can make.
  const firewall = { ...d, hard_change: true, repair_eligible: true, code: 'unknown_proxy_error' as const, repair_scope: 'local_firewall' };
  assert.equal(helperEnrollmentNeeded([firewall], { instance: 'edge2' }), false);
  assert.equal(helperEnrollmentNeeded([firewall]), true);
  const reload = { ...firewall, code: 'proxy_reload_failed' as const, repair_scope: 'detected_proxy_service' };
  assert.equal(helperEnrollmentNeeded([reload], { instance: 'edge2' }), true);
});

test('resolveAgentRef finds agents by id, name or hostname; agentRef prefers a unique name', () => {
  const agents = [
    { id: 'id-1', name: 'edge1', fqdn: 'edge1.sandbox.test' },
    { id: 'id-2', name: 'edge2', fqdn: 'edge2.sandbox.test' },
    { id: 'id-3', name: 'edge2', fqdn: 'other.sandbox.test' },
  ];
  assert.equal(resolveAgentRef(agents, 'id-2')?.id, 'id-2');
  assert.equal(resolveAgentRef(agents, 'EDGE1')?.id, 'id-1');
  assert.equal(resolveAgentRef(agents, 'other.sandbox.test.')?.id, 'id-3');
  assert.equal(resolveAgentRef(agents, 'nope'), undefined);
  assert.equal(resolveAgentRef(agents, null), undefined);
  assert.equal(agentRef(agents[0], agents), 'edge1');
  assert.equal(agentRef(agents[1], agents), 'id-2');
});

test('pending agents are named by the first label of their hostname, and approve links open the dialog', async () => {
  const { pendingName, approveLink, secondsUntil } = await import('../src/lib/recovery-ui.ts');
  assert.equal(pendingName({ name: '', fqdn: 'zz-onb-edge9.sandbox.test' }), 'zz-onb-edge9');
  assert.equal(pendingName({ name: 'edge9', fqdn: 'x.test' }), 'edge9');
  assert.equal(approveLink('a b'), '/agents?agent=a%20b&approve=1');
  assert.equal(secondsUntil('2026-01-01T00:00:20Z', Date.parse('2026-01-01T00:00:00Z')), 20);
  assert.equal(secondsUntil('2026-01-01T00:00:00Z', Date.parse('2026-01-01T00:00:20Z')), 0);
  assert.equal(secondsUntil(undefined), null);
});

test('recovery panel polls fast only while something runs', () => {
  assert.equal(recoveryPollMs(true), 3_000);
  assert.equal(recoveryPollMs(false), 30_000);
  // Requests per minute with an agent open: 5 endpoints every 3 s before;
  // now 4 endpoints, every 30 s while idle.
  assert.equal((4 * 60_000) / recoveryPollMs(false), 8);
});

test('open diagnostics come out of the combined list', () => {
  const all = [
    { id: 'a' },
    { id: 'b', resolved_at: '' },
    { id: 'c', resolved_at: '2026-12-01T10:00:00Z' },
  ];
  assert.deepEqual(openDiagnostics(all).map((d) => d.id), ['a', 'b']);
  assert.deepEqual(openDiagnostics([]), []);
});

test('helperHostNames names the files and units of the agent\'s own instance', () => {
  const standard = { breakerFile: '/var/lib/nurproxy-agent/helper/breaker.json', helperUnit: 'nurproxy-agent-helper', agentUnit: 'nurproxy-agent' };
  for (const name of [undefined, '', 'default', '../etc']) assert.deepEqual(helperHostNames(name), standard, String(name));
  assert.deepEqual(helperHostNames('work'), {
    breakerFile: '/var/lib/nurproxy-agent/instances/work/helper/breaker.json',
    helperUnit: 'nurproxy-agent-helper@work',
    agentUnit: 'nurproxy-agent@work',
  });
});

test('the breaker instructions for an instance name nothing of the default agent', async () => {
  for (const lang of ['en', 'de']) {
    const { default: texts } = await import(`../src/locales/${lang}.json`, { with: { type: 'json' } });
    const text: string = texts.recovery.helperBreakerClearInstance;
    for (const name of ['breakerFile', 'helperUnit', 'agentUnit']) assert.ok(text.includes(`{{${name}}}`), `${lang} ${name}`);
    assert.doesNotMatch(text, /nurproxy-agent/, lang);
  }
});

test('helperMissingNoteKey calls the helper optional only where it is', () => {
  assert.equal(helperMissingNoteKey({}), 'recovery.helperOptional');
  assert.equal(helperMissingNoteKey({ instance: 'work' }), 'recovery.helperNeededInstance');
  assert.equal(helperMissingNoteKey({ instance: 'work', cert_dir: '/var/lib/nurproxy-agent/instances/work/state/certs' }), 'recovery.helperNeededInstance');
  assert.equal(helperMissingNoteKey({ instance: 'work', cert_dir: '/srv/nurproxy-work/certs' }), 'recovery.helperOptional');
});

test('host commands after a delete never touch the default agent of another instance', () => {
  assert.equal(agentRemovalCommand({ instance_reported: true }), 'sudo nurproxy-agent uninstall --purge');
  assert.equal(agentRemovalCommand({ instance: 'work', instance_reported: true }),
    'sudo systemctl disable --now nurproxy-agent@work.service nurproxy-agent-helper@work.socket\nsudo systemctl stop nurproxy-agent-helper@work.service');
  // Not reported, or a name the agent itself would refuse: nothing is removed.
  for (const agent of [{}, { instance_reported: false }, { instance: 'x; rm -rf /', instance_reported: true }]) {
    assert.equal(agentRemovalCommand(agent), "systemctl list-units --all 'nurproxy-agent*'");
  }
});

test('the offline check looks at the service of the agent instance', () => {
  assert.equal(agentCheckCommands({ instance_reported: true }),
    'sudo systemctl status nurproxy-agent\nsudo journalctl -u nurproxy-agent -n 50 --no-pager');
  assert.equal(agentCheckCommands({ instance: 'work', instance_reported: true }),
    'sudo systemctl status nurproxy-agent@work\nsudo journalctl -u nurproxy-agent@work -n 50 --no-pager');
  assert.equal(agentCheckCommands({}),
    "sudo systemctl status 'nurproxy-agent*'\nsudo journalctl -u 'nurproxy-agent*' -n 50 --no-pager");
});
