import assert from 'node:assert/strict';
import test from 'node:test';
import { computeAttention, attentionTitle, caCause, dnsCleanupFailures, openProblemRefs } from '../src/lib/attention.ts';
import type { Agent, ConfigArtifact, Domain } from '../src/lib/types.ts';

const agent = (id: string, status: Agent['status'], extra: Partial<Agent> = {}) =>
  ({ id, name: id, fqdn: `${id}.test`, status, ...extra }) as Agent;
const domain = (id: number, status: Domain['status'], server_id = 's1', extra: Partial<Domain> = {}) =>
  ({ id, subdomain: `d${id}`, zone_id: 'z', server_id, port: 80, status, ...extra }) as Domain;
const artifact = (id: string, extra: Partial<ConfigArtifact>) =>
  ({ id, agent_id: 'a1', enabled: true, drifted: false, apply_state: 'live', ...extra }) as ConfigArtifact;

const healthy = { agents: [agent('a1', 'adopted')], domains: [domain(1, 'active')], artifacts: [artifact('x', {})] };

test('a healthy fleet needs no attention', () => {
  const a = computeAttention(healthy);
  assert.equal(a.total, 0);
  assert.equal(a.unknown, false);
  assert.equal(attentionTitle(a), 'NurProxy');
});

test('each problem class alone makes the total non-zero', () => {
  const cases: [string, Parameters<typeof computeAttention>[0], keyof ReturnType<typeof computeAttention>][] = [
    ['degraded domain', { ...healthy, domains: [domain(1, 'degraded')] }, 'domainDegraded'],
    ['domain error', { ...healthy, domains: [domain(1, 'error')] }, 'domainErrors'],
    ['offline agent', { ...healthy, agents: [agent('a1', 'offline')] }, 'agentsOffline'],
    ['agent error', { ...healthy, agents: [agent('a1', 'error')] }, 'agentErrors'],
    ['limited agent', { ...healthy, agents: [agent('a1', 'adopted', { last_error: 'reload denied' })] }, 'agentsDegraded'],
    ['drift flag', { ...healthy, artifacts: [artifact('x', { drifted: true })] }, 'drifted'],
    ['drift state', { ...healthy, artifacts: [artifact('x', { apply_state: 'drifted' })] }, 'drifted'],
    ['apply failed', { ...healthy, artifacts: [artifact('x', { apply_state: 'apply_failed' })] }, 'applyFailed'],
  ];
  for (const [name, input, key] of cases) {
    const a = computeAttention(input);
    assert.equal(a[key], 1, name);
    assert.equal(a.total, 1, name);
    assert.equal(attentionTitle(a), '(1) NurProxy', name);
  }
});

test('pending agents, deleting domains and disabled artifacts are not problems', () => {
  const a = computeAttention({
    agents: [agent('a1', 'adopted'), agent('a2', 'pending')],
    domains: [domain(1, 'deleting'), domain(2, 'pending')],
    artifacts: [artifact('x', { enabled: false, drifted: true })],
  });
  assert.equal(a.total, 0);
  assert.equal(a.pendingAgents, 1);
});

test('domains served by an offline agent are counted as affected, following failover', () => {
  const a = computeAttention({
    agents: [agent('a1', 'offline'), agent('a2', 'adopted')],
    domains: [
      domain(1, 'active', 's1'),
      domain(2, 'active', 's1', { active_server_id: 's2' }), // failed over away
      domain(3, 'active', 's2'),
    ],
    artifacts: [],
    serverAgent: { s1: 'a1' },
  });
  assert.equal(a.agentsOffline, 1);
  assert.equal(a.affectedDomains, 1);
  assert.equal(a.total, 1);
});

test('a single failed artifact is linkable, several are not', () => {
  assert.equal(computeAttention({ ...healthy, artifacts: [artifact('x', { apply_state: 'apply_failed' })] }).applyFailedId, 'x');
  assert.equal(computeAttention({ ...healthy, artifacts: [
    artifact('x', { apply_state: 'apply_failed' }), artifact('y', { apply_state: 'apply_failed' }),
  ] }).applyFailedId, undefined);
});

test('a failed poll marks the state unknown, never green', () => {
  const a = computeAttention({ ...healthy, failing: true });
  assert.equal(a.unknown, true);
  assert.equal(attentionTitle(a), '(?) NurProxy');
});

test('certificate, CA and ACME email problems count, and only where they block issuance', () => {
  const cert = (state: string) => ({ host: 'h', state }) as unknown as import('../src/lib/types.ts').CertificateInfo;
  const live = { status: 'ok', version: 'v', acme_dry_run: false };
  const cases: [string, Parameters<typeof computeAttention>[0], keyof ReturnType<typeof computeAttention>, boolean][] = [
    ['CA unreachable', { ...healthy, health: { ...live, checks: { acme_ca: 'dial tcp: i/o timeout' } } }, 'caUnreachable', true],
    ['no ACME email with an auto-TLS domain', { ...healthy, health: live, acmeEmailSet: false }, 'noAcmeEmail', false],
    ['failed cert', { ...healthy, certificates: [cert('failed')] }, 'certsFailing', true],
    ['backoff cert', { ...healthy, certificates: [cert('backoff')] }, 'certsFailing', true],
    ['expired cert', { ...healthy, certificates: [cert('expired')] }, 'certsFailing', true],
    ['expiring cert', { ...healthy, certificates: [cert('expiring')] }, 'certsExpiring', false],
  ];
  for (const [name, input, key, severe] of cases) {
    const a = computeAttention(input);
    assert.ok(a[key], name);
    assert.equal(a.total, 1, name);
    assert.equal(a.severe, severe, name);
    assert.equal(attentionTitle(a), '(1) NurProxy', name);
  }
  const quiet: [string, Parameters<typeof computeAttention>[0]][] = [
    ['simulated ACME needs no email', { ...healthy, health: { ...live, acme_dry_run: true }, acmeEmailSet: false }],
    ['email unknown', { ...healthy, health: live }],
    ['no domain needs a certificate', { ...healthy, domains: [domain(1, 'active', 's1', { ssl_mode: 'off' })], health: live, acmeEmailSet: false }],
    ['CA fine, certs valid', { ...healthy, health: { ...live, checks: { acme_ca: 'ok' } }, certificates: [cert('valid'), cert('pending')] }],
  ];
  for (const [name, input] of quiet) assert.equal(computeAttention(input).total, 0, name);
});

test('a stopped built-in proxy is an agent error and its domains are not served', () => {
  const a = computeAttention({
    agents: [agent('a1', 'adopted', { caddy_running: false }), agent('a2', 'adopted', { caddy_running: false, proxy_mode: 'existing' })],
    domains: [domain(1, 'active', 's1'), domain(2, 'degraded', 's1'), domain(3, 'active', 's2')],
    artifacts: [],
    serverAgent: { s1: 'a1' },
  });
  assert.equal(a.agentsProxyDown, 1, 'existing-mode agents report no Caddy');
  assert.equal(a.proxyDownAgentId, 'a1');
  assert.equal(a.proxyDownDomains, 2);
  assert.equal(a.domainDegraded, 0, 'a not-served domain is not counted again as limited');
  assert.equal(a.total, 1);
  assert.equal(a.severe, true);
});

test('open error diagnostics count for reachable agents only', () => {
  const a = computeAttention({ ...healthy, agents: [agent('a1', 'adopted'), agent('a2', 'offline')], diagnostics: { a1: 2, a2: 1 } });
  assert.equal(a.agentsWithIssues, 1);
  assert.equal(a.issues, 2);
  assert.equal(a.issueAgentId, 'a1');
});

test('no agents: not set up, nothing to count', () => {
  const a = computeAttention({ agents: [], domains: [], artifacts: [] });
  assert.equal(a.notSetUp, true);
  assert.equal(attentionTitle(a), 'NurProxy');
});

test('only pending agents is not set up, never "all normal"', () => {
  const a = computeAttention({ agents: [agent('p1', 'pending')], domains: [], artifacts: [] });
  assert.equal(a.notSetUp, true);
  assert.equal(a.pendingAgents, 1);
  assert.equal(a.pendingAgentId, 'p1');
  const b = computeAttention({ agents: [agent('p1', 'pending'), agent('a1', 'adopted')], domains: [], artifacts: [] });
  assert.equal(b.notSetUp, false);
});

test('failing DNS cleanups count as problems, queued ones do not', () => {
  const health = (checks: Record<string, string>) => ({ status: 'ok', version: 'v', checks });
  assert.equal(dnsCleanupFailures(health({ agent_dns_cleanup: 'ok (3 old agent DNS record(s) queued for deletion)' })), 0);
  assert.equal(dnsCleanupFailures(health({
    agent_dns_cleanup: '3 old agent DNS record(s) queued for deletion, 2 failing (see orchestrator log)',
    domain_dns_cleanup: '1 old domain DNS record(s) queued for deletion, 1 failing (see orchestrator log)',
  })), 3);
  const a = computeAttention({ ...healthy, health: health({ agent_dns_cleanup: '3 old agent DNS record(s) queued for deletion, 2 failing (see orchestrator log)' }) });
  assert.equal(a.dnsCleanupFailing, 2);
  assert.equal(a.total, 2);
  assert.equal(a.severe, false);
});

test('CA failures name their cause', () => {
  const cases: [string, ReturnType<typeof caCause>][] = [
    ['cannot reach ACME CA: Get "https://x": dial tcp 1.2.3.4:443: i/o timeout (orchestrator egress problem — agents are unaffected)', 'timeout'],
    ['cannot reach ACME CA: Get "https://x": dial tcp: lookup acme-v02.api.letsencrypt.org: no such host', 'dns'],
    ['cannot reach ACME CA: dial tcp 1.2.3.4:443: connect: connection refused', 'refused'],
    ['cannot reach ACME CA: tls: failed to verify certificate: x509: certificate signed by unknown authority', 'tls'],
    ['invalid ACME directory URL: parse "::": missing protocol scheme', 'config'],
    ['cannot reach ACME CA: unexpected status 503', 'other'],
  ];
  for (const [raw, want] of cases) assert.equal(caCause(raw), want, raw);
});

test('open problem refs name the objects the way the audit log does', () => {
  const refs = openProblemRefs({
    agents: [agent('a1', 'offline'), agent('a2', 'adopted')],
    domains: [domain(1, 'active', 's1'), domain(2, 'error', 's2'), domain(3, 'active', 's2')],
    artifacts: [artifact('dom-3', { apply_state: 'apply_failed' })],
    serverAgent: { s1: 'a1' },
    certificates: [{ host: 'app1.test', state: 'expiring' } as never, { host: 'ok.test', state: 'valid' } as never],
  });
  assert.deepEqual([...refs].sort(), ['agent:a1', 'certificate:app1.test', 'config_artifact:dom-3', 'domain:1', 'domain:2']);
});
