import assert from 'node:assert/strict';
import test from 'node:test';
import { attentionParts, clockTime, computeAttention, attentionTitle, caCause, dnsCleanupFailures, missingSources, openProblemRefs } from '../src/lib/attention.ts';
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
    ['failed cert', { ...healthy, certificates: [cert('failed')] }, 'certProblems', true],
    ['backoff cert', { ...healthy, certificates: [cert('backoff')] }, 'certProblems', true],
    ['expired cert', { ...healthy, certificates: [cert('expired')] }, 'certProblems', true],
    ['missing cert', { ...healthy, certificates: [cert('missing')] }, 'certProblems', false],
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

test('a tunnel edge without its tunnel is an outage and its domains are not served', () => {
  const input = {
    agents: [agent('a1', 'adopted', { dns_mode: 'tunnel', tunnel: { status: 'down', down: true } }), agent('a2', 'adopted')],
    domains: [domain(1, 'active', 's1'), domain(2, 'active', 's1', { cert_only: true }), domain(3, 'active', 's2')],
    artifacts: [],
    serverAgent: { s1: 'a1', s2: 'a2' },
  };
  const a = computeAttention(input);
  assert.equal(a.agentsTunnelDown, 1);
  assert.equal(a.tunnelDownAgentId, 'a1');
  assert.equal(a.tunnelDownDomains, 1, 'a cert-only domain has no visitors');
  assert.equal(a.agentErrors, 0, 'counted once');
  assert.equal(a.total, 1);
  assert.equal(a.severe, true);
  assert.deepEqual(a.refs['tunnel-down'], ['a1', 'domain:1']);
  const refs = openProblemRefs(input);
  assert.ok(refs.has('agent:a1') && refs.has('domain:1') && !refs.has('domain:2') && !refs.has('domain:3'));
});

test('a tunnel that is connected but refused a change is limited, an offline agent stays offline', () => {
  const refused = computeAttention({ ...healthy, agents: [agent('a1', 'adopted', { tunnel: { status: 'error', down: false } })] });
  assert.equal(refused.agentsTunnelDown, 0);
  assert.equal(refused.agentsDegraded, 1);
  assert.equal(refused.severe, false);
  const off = computeAttention({ ...healthy, agents: [agent('a1', 'offline', { tunnel: { status: 'down', down: true } })] });
  assert.equal(off.agentsOffline, 1);
  assert.equal(off.agentsTunnelDown, 0);
});

test('an agent whose configuration is too large to send counts once', () => {
  const a = computeAttention({ ...healthy, agents: [agent('a1', 'adopted', { config_too_large: { bytes: 5 << 20, limit: 4 << 20, since: '' } })], serverAgent: { s1: 'a1' } });
  assert.equal(a.agentsCantApply, 1);
  assert.equal(a.agentsDegraded, 0);
  assert.equal(a.notAppliedDomains, 1);
  assert.equal(a.total, 1);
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
  // Two records the orchestrator cannot delete are one problem to fix.
  assert.equal(a.total, 1);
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

test('certificate problems use the Certificates page rule: missing and self-signed count', () => {
  const cert = (state: string, extra: Record<string, unknown> = {}) => ({ host: `h-${state}`, state, ...extra }) as unknown as import('../src/lib/types.ts').CertificateInfo;
  const a = computeAttention({ ...healthy, certificates: [cert('valid', { self_signed: true }), cert('missing'), cert('valid'), cert('expiring')] });
  assert.equal(a.certProblems, 2);
  assert.equal(a.certsBroken, 0);
  assert.equal(a.certsExpiring, 1);
  assert.equal(a.total, 3);
  assert.equal(a.severe, false, 'untrusted or missing alone is amber');
  const refs = openProblemRefs({ ...healthy, certificates: [cert('valid', { self_signed: true })] });
  assert.ok(refs.has('certificate:h-valid'));
});

test('an existing agent without reload right: its domains are counted, the agent once', () => {
  const noReload = agent('a1', 'adopted', { proxy_mode: 'existing', proxy_permissions: { checked: true, ok: false, can_write: true, can_reload: false } });
  const a = computeAttention({ agents: [noReload], domains: [domain(1, 'active', 's1'), domain(2, 'active', 's1')], artifacts: [], serverAgent: { s1: 'a1' } });
  assert.equal(a.agentsCantApply, 1);
  assert.equal(a.cantApplyAgentId, 'a1');
  assert.equal(a.agentsDegraded, 0, 'not counted again as limited');
  assert.equal(a.notAppliedDomains, 2);
  assert.equal(a.total, 1);
  assert.equal(a.severe, false);
});

test('unreachable backends count per server port', () => {
  const now = new Date().toISOString();
  const servers = [
    { id: 's1', agent_id: 'a1', name: 'x', address: '10.0.0.5', created_at: now, probes: [{ port: 9000, ok: false, checked_at: now }, { port: 80, ok: true, checked_at: now }] },
  ];
  const a = computeAttention({ ...healthy, servers });
  assert.equal(a.backendsDown, 1);
  assert.equal(a.backendDownServerId, 's1');
  assert.equal(a.total, 1);
  assert.equal(a.severe, true);
});

test('domains behind an unreachable backend explain it without counting twice', () => {
  const now = new Date().toISOString();
  const servers = [
    { id: 's1', agent_id: 'a1', name: 'x', address: '10.0.0.5', created_at: now, probes: [{ port: 9000, ok: false, checked_at: now }] },
  ];
  const input = {
    agents: [agent('a1', 'adopted')], artifacts: [], serverAgent: { s1: 'a1' }, servers,
    domains: [
      domain(1, 'active', 's1', { port: 9000 }),
      domain(2, 'active', 's1', { port: 80 }),
      domain(3, 'active', 's1', { port: 9000, cert_only: true }),
      domain(4, 'error', 's1', { port: 9000 }),
    ],
  };
  const a = computeAttention(input);
  assert.equal(a.backendsDown, 1);
  assert.equal(a.backendDownDomains, 1);
  assert.equal(a.total, 2, 'the backend and the domain error, not the affected domain');
  assert.deepEqual(a.refs['backends-down'], ['s1:9000', 'domain:1']);
  const refs = openProblemRefs(input);
  assert.ok(refs.has('domain:1') && refs.has('server:s1'));
  assert.ok(!refs.has('domain:2') && !refs.has('domain:3'));
  // On an offline agent the agent is the reason, not the backend.
  const off = computeAttention({ ...input, agents: [agent('a1', 'offline')] });
  assert.equal(off.backendDownDomains, 0);
  assert.equal(off.affectedDomains, 4);
});

test('an acknowledged problem leaves total and severe, and comes back when another object joins', () => {
  const offline = { ...healthy, agents: [agent('a1', 'offline'), agent('a2', 'adopted')] };
  const parts = attentionParts(computeAttention(offline));
  assert.deepEqual(parts.map((p) => p.key), ['agents-offline']);
  assert.deepEqual(parts[0].ids, ['a1']);
  const acked = { 'agents-offline': parts[0].ids };
  const a = computeAttention({ ...offline, acked });
  assert.equal(a.total, 0);
  assert.equal(a.acknowledged, 1);
  assert.deepEqual(a.ackedKeys, ['agents-offline']);
  assert.equal(a.severe, false);
  const worse = computeAttention({ ...offline, agents: [agent('a1', 'offline'), agent('a2', 'offline')], acked });
  assert.equal(worse.total, 2);
  assert.equal(worse.severe, true);
});

test('acknowledging one outage never hides another one of the same size', () => {
  // edge3 was offline and acknowledged; later edge3 is back and edge1 is down.
  const acked = { 'agents-offline': ['a3'] };
  const other = computeAttention({ ...healthy, agents: [agent('a1', 'offline'), agent('a3', 'adopted')], acked });
  assert.equal(other.total, 1);
  assert.equal(other.acknowledged, 0);
  assert.equal(other.severe, true);
  assert.deepEqual(other.ackedKeys, []);
});

test('an acknowledged outage shows again when it takes down a further domain', () => {
  const now = new Date().toISOString();
  const dom = (id: number) => ({ id, subdomain: `d${id}`, zone_id: 'z', server_id: 's1', port: 80, status: 'active', created_at: now }) as never;
  const base = { ...healthy, agents: [agent('a1', 'offline')], serverAgent: { s1: 'a1' }, domains: [dom(1)] };
  const first = attentionParts(computeAttention(base))[0];
  assert.deepEqual(first.ids, ['a1', 'domain:1']);
  const acked = { 'agents-offline': first.ids };
  assert.equal(computeAttention({ ...base, acked }).total, 0);
  // A second domain on the dead agent is news.
  assert.equal(computeAttention({ ...base, domains: [dom(1), dom(2)], acked }).total, 1);
  // The outage shrinking is not: nothing new to look at.
  assert.equal(computeAttention({ ...base, domains: [], acked }).total, 0);
});

test('discovery sources that fail or are overdue count as one warning each', () => {
  const now = Date.now();
  const src = (id: string, extra: object) => ({ id, type: 'proxmox', type_name: 'Proxmox VE', name: id, summary: '', settings: {}, sync_interval: 0, created_at: new Date(now - 864e5).toISOString(), candidates: 0, imported: 0, missing: 0, ...extra });
  const a = computeAttention({ ...healthy, discoverySources: [
    src('ok', { sync_interval: 900, last_run_at: new Date(now - 600e3).toISOString() }),
    src('failed', { last_error: 'connection refused', last_run_at: new Date(now - 60e3).toISOString() }),
    src('overdue', { sync_interval: 900, last_run_at: new Date(now - 3 * 3600e3).toISOString() }),
    src('manual', { last_run_at: new Date(now - 30 * 864e5).toISOString() }),
  ] });
  assert.equal(a.discoveryFailing, 2);
  assert.equal(a.total, 2);
  assert.equal(a.severe, false);
  assert.deepEqual(a.refs.discovery, ['failed', 'overdue']);
});

test('clock time follows the given locale, not the browser', () => {
  const iso = '2026-11-30T22:42:00';
  const now = new Date('2026-11-30T23:00:00');
  assert.equal(clockTime(iso, now, 'de'), '22:42');
  assert.match(clockTime(iso, now, 'en'), /10:42\s?PM/);
});

test('a source that did not load is named, in a fixed order, and never reads as all normal', () => {
  const a = computeAttention({ ...healthy, missing: ['servers', 'certificates', 'health'] });
  assert.equal(a.total, 0);
  assert.deepEqual(a.missing, ['health', 'certificates', 'servers']);
  assert.equal(attentionTitle({ ...a, incomplete: a.missing.length > 0 }), '(?) NurProxy');
  assert.equal(missingSources(a, ((key: string) => key) as never), 'attention.source.health, attention.source.certificates, attention.source.servers');
});

test('known problems keep their count while a source is missing', () => {
  const a = computeAttention({ ...healthy, agents: [agent('a1', 'offline')], missing: ['certificates'] });
  assert.equal(a.total, 1);
  assert.equal(attentionTitle({ ...a, incomplete: true }), '(1) NurProxy');
  assert.deepEqual(a.missing, ['certificates']);
});

test('everything loaded is complete', () => {
  const a = computeAttention(healthy);
  assert.deepEqual(a.missing, []);
});

test('a failing webhook delivery is one warning, per outage', () => {
  const failing = { status: 'ok', version: 'v', checks: { database: 'ok', notifications: 'last delivery failed' }, since: { notifications: '2026-11-30T09:02:11Z' } };
  const a = computeAttention({ ...healthy, health: failing });
  assert.equal(a.notifyFailing, true);
  assert.equal(a.total, 1);
  assert.equal(a.severe, false);
  const part = attentionParts(a).find((p) => p.key === 'notifications');
  assert.deepEqual(part?.ids, ['since#2026-11-30T09:02:11Z']);
  // Acknowledged for this outage only.
  const acked = { notifications: part!.ids };
  assert.equal(computeAttention({ ...healthy, health: failing, acked }).total, 0);
  assert.equal(computeAttention({ ...healthy, health: { ...failing, since: { notifications: '2026-12-01T00:00:00Z' } }, acked }).total, 1);
  assert.equal(computeAttention({ ...healthy, health: { status: 'ok', version: 'v', checks: { database: 'ok' } } }).notifyFailing, false);
});

test('heartbeat without stream is a warning after a minute, on the orchestrator clock', () => {
  const since = '2026-12-01T10:00:00Z';
  const conn = (extra: Partial<NonNullable<Agent['connection']>> = {}) =>
    ({ stream_connected: false, since, reconnects_24h: 0, via_proxy: false, ...extra });
  const cases: [string, Partial<Agent>, Agent['status'], boolean][] = [
    ['heartbeat 60 s after the stream went down', { last_seen: '2026-12-01T10:01:00Z', connection: conn() }, 'adopted', true],
    ['heartbeat 30 s after: a reconnect may still be on its way', { last_seen: '2026-12-01T10:00:30Z', connection: conn() }, 'adopted', false],
    ['last sign of life before the stream ended', { last_seen: '2026-12-01T09:59:50Z', connection: conn() }, 'adopted', false],
    ['stream connected', { last_seen: '2026-12-01T10:05:00Z', connection: conn({ stream_connected: true }) }, 'adopted', false],
    ['offline agent is its own problem', { last_seen: '2026-12-01T10:05:00Z', connection: conn() }, 'offline', false],
    ['older orchestrator reports no connection', { last_seen: '2026-12-01T10:05:00Z' }, 'adopted', false],
    ['agent with an error still counts', { last_seen: '2026-12-01T10:05:00Z', connection: conn() }, 'error', true],
  ];
  for (const [name, extra, status, want] of cases) {
    const a = computeAttention({ ...healthy, agents: [agent('a1', status, extra)] });
    assert.equal(a.agentsStreamDown, want ? 1 : 0, name);
    assert.equal(a.streamDownAgentId, want ? 'a1' : undefined, name);
    const part = attentionParts(a).find((p) => p.key === 'stream-down');
    assert.equal(!!part, want, name);
    if (part) {
      assert.equal(part.severe, false, `${name}: amber, the agent still serves`);
      assert.deepEqual(part.ids, ['a1'], name);
    }
  }
});

test('an anchor with only AAAA is a warning naming the agent and its domains', () => {
  const cases: [string, Partial<Agent>, Agent['status'], boolean][] = [
    ['families v6', { anchor_families: 'v6', public_ip: '192.0.2.44', public_ip6: '2001:db8::1' }, 'adopted', true],
    ['both, no IPv4 reported', { anchor_families: 'both', public_ip6: '2001:db8::1' }, 'adopted', true],
    ['older orchestrator, no IPv4 reported', { public_ip6: '2001:db8::1' }, 'adopted', true],
    ['dual stack', { anchor_families: 'both', public_ip: '203.0.113.1', public_ip6: '2001:db8::1' }, 'adopted', false],
    ['IPv4 only', { anchor_families: 'v4', public_ip6: '2001:db8::1' }, 'adopted', false],
    ['no address yet', { anchor_families: 'both' }, 'adopted', false],
    ['pending agent has no anchor yet', { anchor_families: 'v6' }, 'pending', false],
  ];
  for (const [name, extra, status, want] of cases) {
    const a = computeAttention({ ...healthy, agents: [agent('a1', status, extra)], serverAgent: { s1: 'a1' } });
    assert.equal(a.agentsIPv6Only, want ? 1 : 0, name);
    assert.equal(a.ipv6OnlyAgentId, want ? 'a1' : undefined, name);
    assert.equal(a.ipv6OnlyDomains, want ? 1 : 0, name);
    const part = attentionParts(a).find((p) => p.key === 'ipv6-only');
    assert.equal(!!part, want, name);
    if (part) {
      assert.equal(part.severe, false, `${name}: amber, IPv6 visitors are served`);
      assert.deepEqual(part.ids, ['a1', 'domain:1'], name);
    }
  }
  // A certificate-only domain serves no visitors, so it is not named.
  const certOnly = computeAttention({
    ...healthy, agents: [agent('a1', 'adopted', { anchor_families: 'v6' })], domains: [domain(1, 'active', 's1', { cert_only: true })], serverAgent: { s1: 'a1' },
  });
  assert.equal(certOnly.ipv6OnlyDomains, 0);
});
