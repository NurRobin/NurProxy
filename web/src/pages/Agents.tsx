import { Fragment, useState, useCallback, useEffect, useRef } from 'react';
import i18n from '../lib/i18n';
import { usePolling } from '../lib/usePolling';
import { Link, useSearchParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { ChevronLeft, ChevronRight, Check, CircleCheck, Plus, RefreshCw, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { Agent, Zone, Server, Domain, ProxyPermissions, RuntimeEnv, RemediationStep, UpgradeRollout } from '../lib/types';
import { CommandBlock } from '../components/CommandBlock';
import { domainFqdn, formatRelativeTime } from '../lib/utils';
import { cn } from '../lib/cn';
import { isDegraded, statusMeta } from '../lib/status';
import StatusBadge, { AgentHealthBadge } from '../components/StatusBadge';
import Modal from '../components/Modal';
import ConfirmDialog from '../components/ConfirmDialog';
import EmptyState from '../components/EmptyState';
import Button from '../components/Button';
import Callout from '../components/Callout';
import HelpTip from '../components/HelpTip';
import { useHelp } from '../components/help-context';
import MultiSelect from '../components/MultiSelect';
import { Checkbox, Field, Input } from '../components/Field';
import { useToast, errMessage } from '../components/toast-context';
import ExistingSetup from './ExistingSetup';
import LogTailViewer from '../components/LogTailViewer';
import RecoveryPanel from '../components/RecoveryPanel';
import { AgentUpgradePanel, UpgradeRolloutPanel } from '../components/AgentUpgrade';
import AddAgentPanel from '../components/AddAgentPanel';
import { isPrerelease, outdatedAgents, rolloutRunning } from '../lib/upgrade';

const seen = (d?: string) => (d ? formatRelativeTime(d) : i18n.t('time.never'));

// Label of a field group inside a detail section (Details, Servers, Domains).
// The sections below them (Detected proxy, Upgrade, Recovery) share one title style.
const EYEBROW = 'font-sans text-xs font-semibold uppercase tracking-wide text-fg-muted';

// The list gets a filter field once it no longer fits on a screen or two.
const SEARCH_THRESHOLD = 8;

// Problem filters of the list, also reachable as /agents?status=<filter>.
type ProblemFilter = 'offline' | 'degraded' | 'outdated';
const PROBLEM_FILTERS: ProblemFilter[] = ['offline', 'degraded', 'outdated'];

function asProblemFilter(v: string | null): ProblemFilter | null {
  return PROBLEM_FILTERS.includes(v as ProblemFilter) ? (v as ProblemFilter) : null;
}

function matchesProblem(a: Agent, f: ProblemFilter): boolean {
  switch (f) {
    case 'offline': return a.status === 'offline' || a.status === 'error';
    case 'degraded': return isDegraded(a);
    case 'outdated': return a.version_status === 'outdated';
  }
}

// problemRank orders the approved list so whatever needs a look comes first.
function problemRank(a: Agent): number {
  if (a.status === 'offline' || a.status === 'error') return 0;
  if (isDegraded(a)) return 1;
  if (a.version_status === 'outdated') return 2;
  return 3;
}

// The agent's own self-update report decides whether a rollout can upgrade it;
// the server skips offline agents and package installs (apt, rpm, Docker ...).
function rolloutSkipReason(a: Agent, t: (key: string) => string): string | null {
  if (a.status !== 'adopted') return t('agents.upgrade.rollout.skipOffline');
  if (a.self_update && !a.self_update.supported) return a.self_update.reason || t('agents.upgrade.unsupported');
  return null;
}

// adoptZonePreselection picks the zones that contain the agent's hostname, or
// the only zone when there is just one, so approving with one click gives the
// agent working DNS.
function adoptZonePreselection(fqdn: string, zones: Zone[]): Set<string> {
  const host = fqdn.toLowerCase();
  const inside = zones.filter((z) => host === z.name || host.endsWith('.' + z.name));
  if (inside.length > 0) return new Set(inside.map((z) => z.id));
  return zones.length === 1 ? new Set([zones[0].id]) : new Set();
}

const AGENT_CHECK_COMMANDS = 'sudo systemctl status nurproxy-agent\nsudo journalctl -u nurproxy-agent -n 50 --no-pager';

export default function Agents() {
  const { t } = useTranslation();
  const toast = useToast();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [loading, setLoading] = useState(true);
  // loadError: the first load failed, so there is nothing to show. lastLoadedAt
  // plus refreshFailed: a later poll failed and the list is the last good copy.
  const [loadError, setLoadError] = useState('');
  const [lastLoadedAt, setLastLoadedAt] = useState<string | null>(null);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [servers, setServers] = useState<Record<string, Server[]>>({});

  const [adoptAgent, setAdoptAgent] = useState<Agent | null>(null);
  const [adoptName, setAdoptName] = useState('');
  const [adoptFqdn, setAdoptFqdn] = useState('');
  const [adoptZoneIds, setAdoptZoneIds] = useState<Set<string>>(new Set());
  const [adoptDnsMode, setAdoptDnsMode] = useState<'static' | 'ddns'>('static');
  const [adoptDdnsInterval, setAdoptDdnsInterval] = useState(60);
  const [adoptLoading, setAdoptLoading] = useState(false);
  const [adoptError, setAdoptError] = useState('');

  const [editAgent, setEditAgent] = useState<Agent | null>(null);
  const [editName, setEditName] = useState('');
  const [editFqdn, setEditFqdn] = useState('');
  const [editZoneIds, setEditZoneIds] = useState<Set<string>>(new Set());
  const [editDnsMode, setEditDnsMode] = useState<'static' | 'ddns'>('static');
  const [editDdnsInterval, setEditDdnsInterval] = useState(60);
  const [editLoading, setEditLoading] = useState(false);
  const [editError, setEditError] = useState('');

  // Client-side check: does the hostname fall inside any of the selected zones?
  const fqdnInZones = useCallback((fqdn: string, ids: Set<string>) => {
    const names = zones.filter((z) => ids.has(z.id)).map((z) => z.name);
    return names.some((n) => fqdn === n || fqdn.endsWith('.' + n));
  }, [zones]);

  const [deleteAgent, setDeleteAgent] = useState<Agent | null>(null);
  const [deleteLoading, setDeleteLoading] = useState(false);
  const [cascadeDomains, setCascadeDomains] = useState<string[] | null>(null);

  const [rollout, setRollout] = useState<UpgradeRollout | null>(null);
  const [dismissedRolloutId, setDismissedRolloutId] = useState<string | null>(null);
  const [confirmRollout, setConfirmRollout] = useState(false);
  const [rolloutStarting, setRolloutStarting] = useState(false);
  const [orchestratorVersion, setOrchestratorVersion] = useState<string | undefined>();

  useEffect(() => {
    let active = true;
    api.health().then((h) => { if (active) setOrchestratorVersion(h.version); }).catch(() => { /* best-effort */ });
    return () => { active = false; };
  }, []);

  const fetchData = useCallback(async () => {
    try {
      const [a, z, d, r] = await Promise.all([
        api.listAgents(), api.listAllZones(), api.listDomains(),
        // The rollout panel is secondary: a failure here must not hide the agent list.
        api.getUpgradeRollout().then((res) => res.rollout).catch(() => null),
      ]);
      setAgents(a); setZones(z); setDomains(d); setRollout(r);
      setLoadError(''); setRefreshFailed(false); setLastLoadedAt(new Date().toISOString());
    } catch (err) {
      // No toast: this runs every few seconds, and the page itself says so.
      // A network failure has no useful text of its own ("Failed to fetch").
      setLoadError(err instanceof ApiError ? errMessage(err, t('agents.loadFailed')) : t('auth.cantReachBody'));
      setRefreshFailed(true);
    } finally {
      setLoading(false);
    }
  }, [t]);

  // Poll instead of fetching once: an agent's health, live proxy mode, and
  // detection change out-of-band (e.g. a §19 hot-switch flips it to existing,
  // or a permission grant clears an error). Polling makes the detail view
  // reflect those without a full page reload. Pauses while the tab is hidden.
  usePolling(fetchData, 5000);

  const loadServers = useCallback(async (agentId: string) => {
    try {
      const list = await api.listServers(agentId);
      setServers((prev) => ({ ...prev, [agentId]: list }));
    } catch (err) {
      toast.error(errMessage(err, t('agents.loadServersFailed')));
    }
  }, [toast, t]);

  function select(agent: Agent) {
    setSelectedId(agent.id);
    if ((agent.status === 'adopted' || agent.status === 'offline') && !servers[agent.id]) loadServers(agent.id);
  }

  // Deep-link: Overview links agents as /agents?agent=<id>. Open that agent once
  // it has loaded (the appliedRef guard keeps polling from re-selecting it after
  // the operator navigates to another agent).
  const [searchParams, setSearchParams] = useSearchParams();
  const wantAgent = searchParams.get('agent');
  const addOpen = searchParams.get('add') === '1';
  const problemFilter = asProblemFilter(searchParams.get('status'));
  const setParam = useCallback((key: string, value: string | null) => {
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      if (value === null) next.delete(key); else next.set(key, value);
      return next;
    }, { replace: true });
  }, [setSearchParams]);
  const appliedParamRef = useRef(false);
  useEffect(() => {
    if (agents.length === 0) return;
    let a: Agent | undefined;
    if (!appliedParamRef.current && wantAgent) {
      a = agents.find((x) => x.id === wantAgent);
      if (a) appliedParamRef.current = true;
    }
    // On desktop list and detail sit side by side, so an empty detail pane is
    // wasted space: open the first agent (pending ones are listed first). On
    // mobile no selection means "show the list", so nothing is preselected.
    if (!a && !agents.some((x) => x.id === selectedId) && window.matchMedia('(min-width: 768px)').matches) {
      a = agents.find((x) => x.status === 'pending') ?? agents[0];
    }
    if (!a) return;
    setSelectedId(a.id);
    if ((a.status === 'adopted' || a.status === 'offline') && !servers[a.id]) loadServers(a.id);
  }, [agents, wantAgent, selectedId, servers, loadServers]);

  const [rejectAgent, setRejectAgent] = useState<Agent | null>(null);
  const [rejecting, setRejecting] = useState(false);
  const [autoReconcileSaving, setAutoReconcileSaving] = useState<boolean | null>(null);

  function startAdopt(agent: Agent) {
    setAdoptAgent(agent); setAdoptName(agent.fqdn); setAdoptFqdn(agent.fqdn); setAdoptZoneIds(adoptZonePreselection(agent.fqdn, zones));
    setAdoptDnsMode('static'); setAdoptDdnsInterval(60); setAdoptError('');
  }

  async function handleAdopt() {
    if (!adoptAgent) return;
    setAdoptLoading(true); setAdoptError('');
    try {
      await api.adoptAgent(adoptAgent.id, {
        name: adoptName || undefined,
        fqdn: adoptFqdn || undefined,
        zone_ids: adoptZoneIds.size > 0 ? [...adoptZoneIds] : undefined,
        dns_mode: adoptDnsMode,
        ddns_interval: adoptDnsMode === 'ddns' ? adoptDdnsInterval : undefined,
      });
      toast.success(t('agents.adopted', { name: adoptName || adoptAgent.fqdn }));
      setAdoptAgent(null);
      fetchData();
    } catch (err) {
      setAdoptError(errMessage(err, t('setup.adoptFailed')));
    } finally {
      setAdoptLoading(false);
    }
  }

  function startEdit(agent: Agent) {
    setEditAgent(agent); setEditName(agent.name); setEditFqdn(agent.fqdn);
    setEditZoneIds(new Set((agent.zones ?? []).map((z) => z.id)));
    setEditDnsMode(agent.dns_mode || 'static'); setEditDdnsInterval(agent.ddns_interval || 60); setEditError('');
  }

  async function handleEdit() {
    if (!editAgent) return;
    setEditLoading(true); setEditError('');
    try {
      await api.updateAgent(editAgent.id, {
        name: editName || undefined,
        fqdn: editFqdn || undefined,
        zone_ids: [...editZoneIds],
        dns_mode: editDnsMode,
        ddns_interval: editDdnsInterval,
      });
      toast.success(t('agents.updated', { name: editName || editAgent.name }));
      setEditAgent(null);
      fetchData();
    } catch (err) {
      setEditError(errMessage(err, t('agents.updateFailed')));
    } finally {
      setEditLoading(false);
    }
  }

  async function handleReject() {
    if (!rejectAgent) return;
    const id = rejectAgent.id;
    setRejecting(true);
    try {
      await api.rejectAgent(id);
      toast.success(t('agents.rejected'));
      if (selectedId === id) setSelectedId(null);
      setRejectAgent(null);
      fetchData();
    } catch (err) {
      toast.error(errMessage(err, t('agents.rejectFailed')));
    } finally {
      setRejecting(false);
    }
  }

  async function toggleAutoReconcile(agent: Agent, enabled: boolean) {
    setAutoReconcileSaving(enabled);
    try {
      await api.setAgentAutoReconcile(agent.id, enabled);
      toast.success(t(enabled ? 'agents.autoReconcileOn' : 'agents.autoReconcileOff', { name: agent.name }));
      await fetchData();
    } catch (err) {
      toast.error(errMessage(err, t('agents.autoReconcileFailed')));
    } finally {
      setAutoReconcileSaving(null);
    }
  }

  async function handleDelete() {
    if (!deleteAgent) return;
    setDeleteLoading(true);
    try {
      await api.deleteAgent(deleteAgent.id);
      toast.success(t('agents.deleted'));
      if (selectedId === deleteAgent.id) setSelectedId(null);
      setDeleteAgent(null);
      fetchData();
    } catch (err) {
      // 409 = domains still reference this agent's servers: offer the opt-in
      // cascade (#104).
      if (err instanceof ApiError && err.status === 409) {
        const data = err.data as { domains?: string[] } | undefined;
        setCascadeDomains(data?.domains ?? []);
      } else {
        toast.error(errMessage(err, t('agents.deleteFailed')));
      }
    } finally {
      setDeleteLoading(false);
    }
  }

  async function handleCascadeDelete() {
    if (!deleteAgent) return;
    setDeleteLoading(true);
    try {
      await api.deleteAgent(deleteAgent.id, true);
      toast.success(t('common.cascadeScheduled'));
      if (selectedId === deleteAgent.id) setSelectedId(null);
      setCascadeDomains(null); setDeleteAgent(null);
      fetchData();
    } catch (err) { toast.error(errMessage(err, t('agents.deleteFailed'))); }
    finally { setDeleteLoading(false); }
  }

  async function handleRollout() {
    setRolloutStarting(true);
    try {
      // A pre-release orchestrator version is only used as the rollout target
      // because the confirm dialog says so explicitly.
      const r = await api.upgradeOutdatedAgents(undefined, isPrerelease(orchestratorVersion));
      setRollout(r);
      setDismissedRolloutId(null);
      setConfirmRollout(false);
      toast.success(t('agents.upgrade.rollout.started'));
      fetchData();
    } catch (err) {
      toast.error(errMessage(err, t('agents.upgrade.rollout.startFailed')));
    } finally {
      setRolloutStarting(false);
    }
  }

  const q = query.trim().toLowerCase();
  const matches = (a: Agent) => (!q || [a.name, a.fqdn, a.public_ip ?? ''].some((v) => v.toLowerCase().includes(q)))
    && (!problemFilter || matchesProblem(a, problemFilter));
  const pendingAgents = agents.filter((a) => a.status === 'pending' && matches(a));
  const outdated = outdatedAgents(agents);
  const rolloutSkipped = outdated
    .map((a) => ({ agent: a, reason: rolloutSkipReason(a, t) }))
    .filter((x): x is { agent: Agent; reason: string } => x.reason !== null);
  const upgradable = outdated.filter((a) => rolloutSkipReason(a, t) === null);
  const running = rolloutRunning(rollout);
  const showRollout = rollout !== null && (running || rollout.id !== dismissedRolloutId);
  const otherAgents = agents
    .filter((a) => a.status !== 'pending' && matches(a))
    .sort((a, b) => problemRank(a) - problemRank(b) || a.name.localeCompare(b.name));
  const selected = agents.find((a) => a.id === selectedId) ?? null;
  const problemCounts = Object.fromEntries(
    PROBLEM_FILTERS.map((f) => [f, agents.filter((a) => a.status !== 'pending' && matchesProblem(a, f)).length]),
  ) as Record<ProblemFilter, number>;
  const showFilters = problemFilter !== null || PROBLEM_FILTERS.some((f) => problemCounts[f] > 0);

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;

  // First load failed: say so instead of claiming there are no agents.
  if (loadError && !lastLoadedAt) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('agents.title')}</h1>
        <Callout tone="danger" title={t('auth.cantReachTitle')}>
          <p>{loadError}</p>
          <Button className="mt-3" variant="secondary" size="sm" onClick={() => { setLoading(true); fetchData(); }}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> {t('common.retry')}
          </Button>
        </Callout>
      </div>
    );
  }

  const empty = agents.length === 0;
  const openAdd = () => setParam('add', '1');
  const agentDomains = (agent: Agent) => {
    const agentServers = servers[agent.id] ?? [];
    return domains.filter((d) => agentServers.some((srv) => srv.id === d.server_id) && d.status !== 'deleting');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-display text-3xl font-bold tracking-tight text-fg">
            {t('agents.title')} <HelpTip term="agent" />
          </h1>
          {refreshFailed && lastLoadedAt && (
            <p role="status" className="mt-1 text-sm text-warning-fg">{t('agents.stale', { when: formatRelativeTime(lastLoadedAt) })}</p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          {/* The bulk upgrade is only offered when there is something it can do;
              the rest of the time the header states that the fleet is current. */}
          {!empty && (upgradable.length > 0 ? (
            <>
              {running && <span className="text-xs text-fg-muted">{t('agents.upgrade.rollout.busy')}</span>}
              <Button variant="secondary" disabled={running} onClick={() => setConfirmRollout(true)}>
                {t('agents.upgrade.rollout.buttonCount', { count: upgradable.length })}
              </Button>
            </>
          ) : outdated.length === 0 && (
            <p className="flex items-center gap-1.5 text-sm text-fg-muted">
              <CircleCheck className="h-4 w-4 text-success-fg" aria-hidden="true" />
              {t('agents.upgrade.rollout.noneOutdated')}
            </p>
          ))}
          {!empty && (
            <Button onClick={openAdd}>
              <Plus className="h-4 w-4" aria-hidden="true" /> {t('agents.add.button')}
            </Button>
          )}
        </div>
      </div>

      {showRollout && rollout && (
        <UpgradeRolloutPanel rollout={rollout} onDismiss={() => setDismissedRolloutId(rollout.id)} />
      )}

      {empty ? (
        <EmptyState
          title={t('agents.none')}
          description={t('agents.noneBody')}
          action={<Button onClick={openAdd}><Plus className="h-4 w-4" aria-hidden="true" /> {t('agents.add.button')}</Button>}
        />
      ) : (
        <div className="grid gap-6 md:grid-cols-[20rem_1fr] md:items-start">
          {/* Master list */}
          <div className={cn('min-w-0', selected ? 'hidden md:block' : 'block')}>
            <div className="space-y-4">
              {showFilters && (
                <div className="flex flex-wrap gap-1.5" role="group" aria-label={t('agents.filter.label')}>
                  <FilterChip active={problemFilter === null} onClick={() => setParam('status', null)}>
                    {t('agents.filter.all', { count: agents.length })}
                  </FilterChip>
                  {PROBLEM_FILTERS.filter((f) => problemCounts[f] > 0 || problemFilter === f).map((f) => (
                    <FilterChip key={f} active={problemFilter === f} tone={f === 'offline' ? 'danger' : 'warning'} onClick={() => setParam('status', problemFilter === f ? null : f)}>
                      {t(`agents.filter.${f}`, { count: problemCounts[f] })}
                    </FilterChip>
                  ))}
                </div>
              )}
              {agents.length > SEARCH_THRESHOLD && (
                <Input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={t('agents.search')}
                  aria-label={t('agents.search')}
                />
              )}
              {pendingAgents.length > 0 && (
                <div>
                  <h2 className="mb-2 font-sans text-xs font-semibold uppercase tracking-wide text-warning-fg">{t('agents.pendingApproval')}</h2>
                  <div className="space-y-2">
                    {pendingAgents.map((a) => (
                      <ListRow key={a.id} active={selectedId === a.id} tone="warning" onClick={() => select(a)} agent={a} />
                    ))}
                  </div>
                </div>
              )}
              {otherAgents.length > 0 && (
                <div>
                  {/* Only needed to tell the groups apart; alone it would just repeat the page title. */}
                  {pendingAgents.length > 0 && (
                    <h2 className="mb-2 font-sans text-xs font-semibold uppercase tracking-wide text-fg-muted">{t('agents.approvedGroup')}</h2>
                  )}
                  <div className="space-y-2">
                    {otherAgents.map((a) => (
                      <ListRow key={a.id} active={selectedId === a.id} onClick={() => select(a)} agent={a} />
                    ))}
                  </div>
                </div>
              )}
              {q && pendingAgents.length === 0 && otherAgents.length === 0 && (
                <p className="text-sm text-fg-muted">{t('agents.noMatch', { query: query.trim() })}</p>
              )}
              {!q && problemFilter && pendingAgents.length === 0 && otherAgents.length === 0 && (
                <p className="text-sm text-fg-muted">{t('agents.filter.none')}</p>
              )}
            </div>
          </div>

          {/* Detail. On desktop it stays in view while a long list scrolls and
              scrolls on its own when it is taller than the viewport. */}
          <div
            className={cn(
              'min-w-0 md:sticky md:top-[4.5rem] md:max-h-[calc(100dvh-5.5rem)] md:overflow-y-auto md:rounded-xl',
              selected ? 'block' : 'hidden md:block',
            )}
          >
            {!selected ? (
              <p className="rounded-xl border border-border bg-surface px-6 py-10 text-center text-sm text-fg-muted">
                {t('agents.select')}
              </p>
            ) : (
              <div className="rounded-xl border border-border bg-surface p-4 shadow-card sm:p-6">
                <button onClick={() => setSelectedId(null)} className="-ml-1 mb-3 inline-flex min-h-10 items-center gap-1 rounded-lg px-1 text-sm text-fg-muted hover:text-fg md:hidden">
                  <ChevronLeft className="h-4 w-4" />
                  {t('common.back')}
                </button>

                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      {/* Hostnames are set in the sans face: the display face's "1" reads like an "l". */}
                      <h2 className="truncate font-sans text-xl font-semibold text-fg">{selected.name}</h2>
                      <AgentHealthBadge agent={selected} />
                    </div>
                    <p className="truncate text-sm text-fg-muted">{selected.fqdn}</p>
                  </div>
                  {selected.status === 'pending' ? (
                    <div className="flex gap-2">
                      <Button size="sm" onClick={() => startAdopt(selected)}>{t('setup.approve')}</Button>
                      <Button variant="secondary" size="sm" onClick={() => setRejectAgent(selected)}>{t('agents.reject')}</Button>
                    </div>
                  ) : (
                    // Delete lives in the edit dialog's footer, away from the everyday actions.
                    <Button variant="secondary" size="sm" onClick={() => startEdit(selected)}>{t('agents.edit')}</Button>
                  )}
                </div>

                {/* Surface anything wrong the agent (or the orchestrator's DNS
                    management) is reporting, so problems are visible and fixable.
                    In existing mode a permission denial is shown granularly (with a
                    targeted fix) by the detected-proxy block below, so we suppress
                    the redundant raw-error blob here. */}
                {selected.status === 'offline' && (
                  <OfflineCallout agent={selected} domainCount={agentDomains(selected).length} />
                )}
                {selected.status !== 'pending' && selected.last_error && selected.proxy_mode !== 'existing' && (
                  <div className="mt-4"><Callout tone="danger" title={t('agents.agentError')}>{selected.last_error}</Callout></div>
                )}
                {selected.status !== 'pending' && selected.dns_error && (
                  <div className="mt-4"><Callout tone="warning" title={t('agents.dnsProblem')}>{selected.dns_error}</Callout></div>
                )}

                {selected.status === 'pending' ? (
                  <div className="mt-4 space-y-4">
                    <Callout tone="warning" title={t('agents.awaitingApproval')}>
                      {t('agents.awaitingBody')}
                    </Callout>
                    {/* What identifies the host, so an unknown one can be rejected. */}
                    <dl className="space-y-2 text-sm">
                      <Row label={t('agents.ip')} value={selected.public_ip ? <span className="font-mono text-xs">{selected.public_ip}</span> : '—'} />
                      <Row label={t('agents.version')} value={selected.version ? <span className="font-mono text-xs">{selected.version}</span> : '—'} />
                      <Row label={t('agents.registered')} value={<span title={new Date(selected.created_at).toLocaleString()}>{seen(selected.created_at)}</span>} />
                      <Row label={t('agents.lastSeen')} value={seen(selected.last_seen)} />
                    </dl>
                  </div>
                ) : (
                  <div className="mt-6 grid gap-6 sm:grid-cols-2">
                    <div>
                      <h3 className={cn(EYEBROW, 'flex flex-wrap items-center gap-2')}>
                        {t('agents.details')}
                        {selected.status === 'offline' && (
                          <span className="rounded bg-surface-2 px-1.5 py-0.5 font-normal normal-case tracking-normal text-fg-muted">{t('agents.lastReported')}</span>
                        )}
                      </h3>
                      <dl className="mt-3 space-y-2 text-sm">
                        <Row label={<span className="flex items-center gap-1">{t('agents.dnsMode')} <HelpTip term="dns-mode" /></span>} value={selected.dns_mode === 'ddns' ? t('setup.ddns') : t('setup.static')} />
                        {selected.dns_mode === 'ddns' && <Row label={t('agents.ddnsInterval')} value={`${selected.ddns_interval}s`} />}
                        {selected.zones && selected.zones.length > 0 && <Row label={t('agents.zones')} value={selected.zones.map((z) => z.name).join(', ')} />}
                        {selected.public_ip && <Row label={t('agents.ip')} value={<span className="font-mono text-xs">{selected.public_ip}</span>} />}
                        {selected.version && (
                          <Row
                            label={t('agents.version')}
                            value={
                              <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                                <span className="font-mono text-xs">{selected.version}</span>
                                {(selected.version_status === 'outdated' || selected.version_status === 'ahead') && (
                                  <span
                                    className={cn(
                                      'rounded px-1.5 py-0.5 text-xs font-medium',
                                      selected.version_status === 'outdated' ? 'bg-warning-soft text-warning-fg' : 'bg-info-soft text-info-fg',
                                    )}
                                    title={t(`agents.versionStatus.${selected.version_status}Hint`)}
                                  >
                                    {t(`agents.versionStatus.${selected.version_status}`)}
                                  </span>
                                )}
                              </span>
                            }
                          />
                        )}
                        <Row
                          label={t('agents.proxyMode')}
                          value={
                            selected.proxy_mode === 'existing'
                              ? t('agents.proxyModeExisting', { kind: selected.proxy_detection?.kind || t('agents.proxyExternalGeneric') })
                              : t('agents.proxyModeBuiltIn')
                          }
                        />
                        {/* The bundled-Caddy running indicator only makes sense in built-in
                            mode. In existing mode the host proxy owns :80/:443 and the
                            bundled Caddy is intentionally stopped, so "not running" would be
                            a false alarm — show that the agent manages the existing proxy. */}
                        {selected.proxy_mode === 'existing' ? (
                          <Row label={t('agents.proxyStatus')} value={<StateDot ok stale={selected.status === 'offline'} label={t('agents.managingExisting')} />} />
                        ) : (
                          <Row
                            label={t('agents.caddyStatus')}
                            value={
                              <StateDot
                                stale={selected.status === 'offline'}
                                ok={selected.caddy_running !== false}
                                label={selected.caddy_running === false ? t('agents.notRunning') : t('agents.running')}
                              />
                            }
                          />
                        )}
                        <Row label={t('agents.lastSeen')} value={seen(selected.last_seen)} />
                        <Row label={t('agents.id')} value={<span className="font-mono text-xs" title={selected.id}>{selected.id}</span>} />
                      </dl>
                      <div className="mt-3">
                        <Checkbox
                          label={t('agents.autoReconcile')}
                          hint={t('agents.autoReconcileHint')}
                          checked={autoReconcileSaving ?? !!selected.auto_reconcile_config}
                          disabled={autoReconcileSaving !== null}
                          onChange={(e) => toggleAutoReconcile(selected, e.target.checked)}
                        />
                      </div>
                    </div>

                    <div>
                      <div className="flex items-center justify-between gap-3">
                        <h3 className={cn(EYEBROW, 'flex items-center gap-1')}>{t('nav.servers')} <HelpTip term="server" /></h3>
                        <Link to="/servers" className="text-xs font-medium text-accent hover:underline">{t('agents.manageInServers')}</Link>
                      </div>
                      {(servers[selected.id] ?? []).length === 0 ? (
                        <p className="mt-3 text-sm text-fg-muted">{t('agents.noServers')}</p>
                      ) : (
                        <ul className="mt-3 divide-y divide-border rounded-lg border border-border">
                          {(servers[selected.id] ?? []).map((srv) => (
                            <li key={srv.id} className="px-3 py-2">
                              <p className="truncate text-sm font-medium text-fg">{srv.name}</p>
                              <p className="truncate font-mono text-xs text-fg-muted">{srv.address}</p>
                            </li>
                          ))}
                        </ul>
                      )}

                      {(() => {
                        const list = agentDomains(selected);
                        if (list.length === 0) return null;
                        const offline = selected.status === 'offline';
                        return (
                          <div className="mt-5">
                            <div className="flex items-center justify-between gap-3">
                              <h3 className={cn(EYEBROW, offline && 'text-danger-fg')}>{offline ? t('agents.affectedDomains') : t('nav.domains')}</h3>
                              <Link to="/domains" className="text-xs font-medium text-accent hover:underline">{t('agents.manageInDomains')}</Link>
                            </div>
                            <ul className="mt-3 divide-y divide-border rounded-lg border border-border">
                              {list.map((d) => (
                                <li key={d.id} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
                                  <Link to={`/domains?edit=${encodeURIComponent(d.id)}`} className="min-w-0 truncate text-fg hover:text-accent hover:underline">
                                    {domainFqdn(d.subdomain, zones.find((z) => z.id === d.zone_id)?.name ?? '')}
                                  </Link>
                                  {/* With the agent offline the stored status is stale: the
                                      domain is down unless failover moved it to a backup. */}
                                  {!offline ? (
                                    <StatusBadge status={d.status} />
                                  ) : d.active_server_id && d.active_server_id !== d.server_id ? (
                                    <span className="whitespace-nowrap rounded-full bg-info-soft px-2.5 py-0.5 text-xs font-medium text-info-fg">{t('agents.offline.onBackup')}</span>
                                  ) : (
                                    <span className="whitespace-nowrap rounded-full bg-danger-soft px-2.5 py-0.5 text-xs font-medium text-danger-fg">{t('agents.offline.notServed')}</span>
                                  )}
                                </li>
                              ))}
                            </ul>
                          </div>
                        );
                      })()}
                    </div>
                  </div>
                )}

                {/* One keyed fragment: giving the sections the same key as siblings
                    makes React keep stale copies around on every re-render. */}
                {selected.status !== 'pending' && (
                  <Fragment key={selected.id}>
                    <DetectedProxy agent={selected} />
                    <AgentUpgradePanel agent={selected} orchestratorVersion={orchestratorVersion} onAgentChanged={fetchData} />
                    <RecoveryPanel agent={selected} onAgentChanged={fetchData} />
                  </Fragment>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Adopt modal */}
      <Modal
        open={adoptAgent !== null}
        onClose={() => setAdoptAgent(null)}
        title={t('setup.approveAgent')}
        description={adoptAgent?.fqdn}
        footer={adoptAgent && (
          <>
            <Button variant="secondary" onClick={() => setAdoptAgent(null)}>{t('common.cancel')}</Button>
            <Button onClick={handleAdopt} loading={adoptLoading}>{t('setup.approveAgent')}</Button>
          </>
        )}
      >
        {adoptAgent && (
          <div className="space-y-4">
            {adoptError && <Callout tone="danger">{adoptError}</Callout>}
            <Field label={t('setup.displayName')} htmlFor="adopt-name">
              <Input id="adopt-name" value={adoptName} onChange={(e) => setAdoptName(e.target.value)} placeholder={t('setup.displayNamePh')} />
            </Field>
            <Field label={t('setup.dnsZones')} help="zone">
              <ZonePicker zones={zones} selected={adoptZoneIds} onChange={setAdoptZoneIds} />
            </Field>
            <Field label={t('agents.anchorFqdn')} htmlFor="adopt-fqdn" hint={t('agents.anchorFqdnHelp')}>
              <Input id="adopt-fqdn" value={adoptFqdn} onChange={(e) => setAdoptFqdn(e.target.value)} placeholder="edge1.example.com" />
            </Field>
            {zones.length > 0 && adoptZoneIds.size === 0 ? (
              <Callout tone="warning">{t('agents.noZoneWarn')}</Callout>
            ) : adoptFqdn && !fqdnInZones(adoptFqdn, adoptZoneIds) && (
              <Callout tone="warning">{t('agents.anchorFqdnWarn')}</Callout>
            )}
            <Field label={t('setup.dnsMode')} help="dns-mode">
              <DnsModeToggle name="adopt-dns-mode" value={adoptDnsMode} onChange={setAdoptDnsMode} />
            </Field>
            {adoptDnsMode === 'ddns' && (
              <DdnsIntervalField value={adoptDdnsInterval} onChange={setAdoptDdnsInterval} />
            )}
          </div>
        )}
      </Modal>

      {/* Edit modal — per-agent settings, incl. correcting the anchor FQDN. */}
      <Modal
        open={editAgent !== null}
        onClose={() => setEditAgent(null)}
        title={editAgent ? t('agents.editAgentN', { name: editAgent.name }) : t('agents.editAgent')}
        footer={editAgent && (
          <>
            <Button
              variant="danger-ghost"
              className="mr-auto"
              onClick={() => { const a = editAgent; setEditAgent(null); setDeleteAgent(a); }}
            >
              {t('agents.deleteAgent')}
            </Button>
            <Button variant="secondary" onClick={() => setEditAgent(null)}>{t('common.cancel')}</Button>
            <Button onClick={handleEdit} loading={editLoading}>{t('agents.save')}</Button>
          </>
        )}
      >
        {editAgent && (
          <div className="space-y-4">
            {editError && <Callout tone="danger">{editError}</Callout>}
            <Field label={t('setup.displayName')} htmlFor="edit-name">
              <Input id="edit-name" value={editName} onChange={(e) => setEditName(e.target.value)} placeholder={t('setup.displayNamePh')} />
            </Field>
            <Field label={t('setup.dnsZones')} help="zone">
              <ZonePicker zones={zones} selected={editZoneIds} onChange={setEditZoneIds} />
            </Field>
            <Field label={t('agents.anchorFqdn')} htmlFor="edit-fqdn" hint={t('agents.anchorFqdnHelp')}>
              <Input id="edit-fqdn" value={editFqdn} onChange={(e) => setEditFqdn(e.target.value)} placeholder="edge1.example.com" />
            </Field>
            {zones.length > 0 && editZoneIds.size === 0 ? (
              <Callout tone="warning">{t('agents.noZoneWarn')}</Callout>
            ) : editFqdn && !fqdnInZones(editFqdn, editZoneIds) && (
              <Callout tone="warning">{t('agents.anchorFqdnWarn')}</Callout>
            )}
            <Field label={t('setup.dnsMode')} help="dns-mode">
              <DnsModeToggle name="edit-dns-mode" value={editDnsMode} onChange={setEditDnsMode} />
            </Field>
            {editDnsMode === 'ddns' && (
              <DdnsIntervalField value={editDdnsInterval} onChange={setEditDdnsInterval} />
            )}
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={confirmRollout}
        onClose={() => setConfirmRollout(false)}
        onConfirm={handleRollout}
        title={t('agents.upgrade.rollout.confirmTitle')}
        message={t('agents.upgrade.rollout.confirmBody', {
          count: upgradable.length,
          names: upgradable.map((a) => a.name).join(', '),
          version: orchestratorVersion || '?',
        }) + (isPrerelease(orchestratorVersion) ? ' ' + t('agents.upgrade.rollout.confirmPrerelease', { version: orchestratorVersion }) : '')
          + (rolloutSkipped.length > 0
            ? '\n\n' + t('agents.upgrade.rollout.skippedTitle', { count: rolloutSkipped.length }) + '\n'
              + rolloutSkipped.map(({ agent, reason }) => `${agent.name}: ${reason}`).join('\n')
            : '')}
        confirmLabel={t('agents.upgrade.rollout.confirm')}
        loading={rolloutStarting}
      />

      <ConfirmDialog
        open={rejectAgent !== null}
        onClose={() => !rejecting && setRejectAgent(null)}
        onConfirm={handleReject}
        title={t('agents.rejectTitle')}
        message={t('agents.rejectConfirm', { name: rejectAgent?.fqdn })}
        confirmLabel={t('agents.reject')}
        danger
        loading={rejecting}
      />

      <AddAgentPanel
        open={addOpen}
        onClose={() => setParam('add', null)}
        agents={agents}
        zones={zones}
        onRefresh={fetchData}
        onApprove={(agent) => { setParam('add', null); setSelectedId(agent.id); startAdopt(agent); }}
      />

      <ConfirmDialog
        open={deleteAgent !== null && cascadeDomains === null}
        onClose={() => setDeleteAgent(null)}
        onConfirm={handleDelete}
        title={t('agents.deleteAgent')}
        message={t('agents.deleteConfirm', { name: deleteAgent?.name })}
        confirmLabel={t('common.delete')}
        danger
        loading={deleteLoading}
        confirmText={deleteAgent?.name}
      />

      <ConfirmDialog
        open={cascadeDomains !== null}
        onClose={() => { setCascadeDomains(null); setDeleteAgent(null); }}
        onConfirm={handleCascadeDelete}
        title={t('common.cascadeTitle')}
        message={`${t('common.cascadeMessage')} ${(cascadeDomains ?? []).join(', ')}`}
        confirmLabel={t('common.cascadeConfirm')}
        danger
        loading={deleteLoading}
      />
    </div>
  );
}

function ListRow({ agent, active, tone, onClick }: { agent: Agent; active: boolean; tone?: 'warning'; onClick: () => void }) {
  const { t } = useTranslation();
  // A degraded agent (connected but constrained, e.g. can't reload nginx) gets the
  // same dezent warning treatment as a pending one, so problems are visible in the
  // master list without opening the detail view.
  const degraded = isDegraded(agent);
  const warn = tone === 'warning' || degraded;
  const meta = statusMeta(agent.status);
  // "Adopted" is the normal state of almost every row, so it is only a dot; a
  // badge appears for anything that needs a look (pending, offline, error ...).
  const normalStatus = agent.status === 'adopted';
    // The FQDN usually just repeats the name ("edge1" / "edge1.example.com").
  const showFqdn = !!agent.fqdn && agent.fqdn !== agent.name && !agent.fqdn.startsWith(agent.name + '.');
  const details = [
    showFqdn ? agent.fqdn : null,
    agent.last_seen ? t('agents.seenAgo', { when: formatRelativeTime(agent.last_seen) }) : t('agents.neverSeen'),
    agent.version ?? null,
  ].filter(Boolean);
  return (
    <button
      onClick={onClick}
      aria-current={active ? 'true' : undefined}
      className={cn(
        'flex w-full items-center gap-3 rounded-lg border px-3.5 py-2.5 text-left transition-colors',
        active ? 'border-accent bg-accent-soft' : warn ? 'border-warning-border bg-warning-soft/50 hover:border-warning' : 'border-border bg-surface hover:border-border-strong',
      )}
    >
      <span className={cn('h-2 w-2 flex-shrink-0 rounded-full', meta.dot, meta.pulse && 'animate-pulse')} aria-hidden="true" />
      <span className="min-w-0 flex-1">
        <span className="block truncate font-medium text-fg">
          {agent.name}
          {normalStatus && <span className="sr-only"> ({t('status.adopted')})</span>}
        </span>
        <span className="block truncate text-xs text-fg-muted">{details.join(' · ')}</span>
      </span>
      <span className="flex flex-shrink-0 flex-col items-end gap-1">
        {!normalStatus && <StatusBadge status={agent.status} />}
        {degraded && <Chip>{t('status.degraded')}</Chip>}
        {agent.version_status === 'outdated' && <Chip>{t('agents.versionStatus.outdated')}</Chip>}
      </span>
    </button>
  );
}

function Chip({ children }: { children: React.ReactNode }) {
  return <span className="rounded-full bg-warning-soft px-2 py-0.5 text-xs font-medium text-warning-fg">{children}</span>;
}

// StateDot is a running/not-running value: a coloured dot plus the word, so the
// state does not depend on colour alone.
// A stale value (agent offline) is greyed: it is what the agent said last,
// not what the host does now.
function StateDot({ ok, label, stale }: { ok: boolean; label: string; stale?: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={cn('h-1.5 w-1.5 rounded-full', stale ? 'bg-fg-faint' : ok ? 'bg-success' : 'bg-danger')} aria-hidden="true" />
      <span className={stale ? 'text-fg-muted' : ok ? 'text-fg' : 'text-danger-fg'}>{label}</span>
    </span>
  );
}

function FilterChip({ active, tone, onClick, children }: { active: boolean; tone?: 'danger' | 'warning'; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={cn(
        'inline-flex min-h-8 items-center rounded-full border px-3 text-xs font-medium transition-colors',
        active
          ? 'border-accent bg-accent-soft text-fg'
          : tone === 'danger'
            ? 'border-danger/40 bg-danger-soft text-danger-fg hover:border-danger'
            : tone === 'warning'
              ? 'border-warning-border bg-warning-soft text-warning-fg hover:border-warning'
              : 'border-border bg-surface text-fg-muted hover:border-border-strong hover:text-fg',
      )}
    >
      {children}
    </button>
  );
}

// OfflineCallout says since when the agent is silent, how many domains hang on
// it, and what to check on the host: the orchestrator has no channel to it.
function OfflineCallout({ agent, domainCount }: { agent: Agent; domainCount: number }) {
  const { t } = useTranslation();
  const { openHelp } = useHelp();
  return (
    <div className="mt-4">
      <Callout tone="danger" title={agent.last_seen ? t('agents.offline.title', { when: formatRelativeTime(agent.last_seen) }) : t('agents.offline.titleNever')}>
        {domainCount > 0 && <p>{t('agents.offline.domains', { count: domainCount })}</p>}
        <div className="mt-3">
          <CommandBlock text={AGENT_CHECK_COMMANDS} label={t('agents.offline.check')} />
        </div>
        <button
          type="button"
          onClick={() => openHelp('agent-reachability')}
          className="mt-2 text-sm font-medium underline underline-offset-2"
        >
          {t('agents.offline.guide')}
        </button>
      </Callout>
    </div>
  );
}

// ZonePicker lists the zones an agent may manage. A handful of zones is a plain
// checkbox list; only a long list gets the boxed, scrolling multi-select.
function ZonePicker({ zones, selected, onChange }: { zones: Zone[]; selected: Set<string>; onChange: (ids: Set<string>) => void }) {
  const { t } = useTranslation();
  if (zones.length > 4) {
    return (
      <MultiSelect
        items={zones.map((z) => ({ id: z.id, label: z.name }))}
        selected={selected}
        onChange={onChange}
        maxHeightClass="max-h-40"
        emptyHint={t('setup.noZonesYet')}
      />
    );
  }
  if (zones.length === 0) return <p className="text-sm text-fg-muted">{t('setup.noZonesYet')}</p>;
  return (
    <div>
      {zones.map((z) => (
        <Checkbox
          key={z.id}
          label={z.name}
          checked={selected.has(z.id)}
          onChange={(e) => {
            const next = new Set(selected);
            if (e.target.checked) next.add(z.id); else next.delete(z.id);
            onChange(next);
          }}
        />
      ))}
    </div>
  );
}

// DnsModeToggle is a two-way segmented control built on native radios, so the
// arrow keys and screen readers treat it as one radio group.
function DnsModeToggle({ name, value, onChange }: { name: string; value: 'static' | 'ddns'; onChange: (v: 'static' | 'ddns') => void }) {
  const { t } = useTranslation();
  const options: ['static' | 'ddns', string][] = [['static', t('setup.static')], ['ddns', t('setup.ddns')]];
  return (
    <div className="inline-flex rounded-lg border border-border-input bg-bg p-0.5">
      {options.map(([v, label]) => (
        <label
          key={v}
          className={cn(
            'flex h-8 min-w-24 cursor-pointer items-center justify-center rounded-md px-4 text-sm font-medium transition-colors',
            'has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-accent/40',
            value === v ? 'bg-accent text-accent-fg' : 'text-fg-muted hover:text-fg',
          )}
        >
          <input type="radio" name={name} value={v} checked={value === v} onChange={() => onChange(v)} className="sr-only" />
          {label}
        </label>
      ))}
    </div>
  );
}

function DdnsIntervalField({ value, onChange }: { value: number; onChange: (v: number) => void }) {
  const { t } = useTranslation();
  return (
    <Field label={t('agents.ddnsIntervalLabel', { seconds: value })} htmlFor="ddns-interval">
      <input id="ddns-interval" type="range" min={30} max={600} step={10} value={value} onChange={(e) => onChange(Number(e.target.value))} className="w-full" />
      <div className="flex justify-between text-xs text-fg-muted"><span>30s</span><span>600s</span></div>
    </Field>
  );
}

// DetectedProxy renders the agent's read-only Phase-0 detection: which proxy is
// installed on the host, its version, the discovered paths, and any bind
// conflict on :80/:443. Phase 0 manages nothing — this is purely informational.
function DetectedProxy({ agent }: { agent: Agent }) {
  const { t } = useTranslation();
  const d = agent.proxy_detection;
  const [setupOpen, setSetupOpen] = useState(false);
  // Path of the log currently being tailed on-demand (§15); null = no viewer open.
  const [tailPath, setTailPath] = useState<string | null>(null);

  // Compose a one-line summary like "nginx 1.24 at /etc/nginx".
  const summary = () => {
    if (!d || !d.installed || !d.kind) return null;
    const name = d.version ? `${d.kind} ${d.version}` : d.kind;
    return d.config_dir ? t('agents.proxyAt', { name, dir: d.config_dir }) : name;
  };

  const conflicts = d?.port_conflicts ?? [];
  const detected = !!(d && d.installed && d.kind);
  // Once the agent has switched to existing mode (§19), it deliberately manages
  // the host proxy and the bundled Caddy is stopped — so a :80/:443 "bind
  // conflict" is the expected steady state, not an error, and the "switch to
  // existing" CTA is already done. Suppress both and confirm the active mode.
  const isExisting = agent.proxy_mode === 'existing';

  return (
    <section className="mt-6 border-t border-border pt-6">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <h3 className="flex items-center gap-1.5 text-base font-semibold text-fg">
          {t('agents.detectedProxy')} <HelpTip term="proxy-detection" />
        </h3>
        {agent.proxy_detected_at && (
          <span className="text-xs text-fg-muted">{t('agents.detectedAt', { when: seen(agent.proxy_detected_at) })}</span>
        )}
      </div>

      {!d ? (
        <p className="mt-2 text-sm text-fg-muted">{t('agents.detectPending')}</p>
      ) : !d.installed || !d.kind ? (
        <p className="mt-2 text-sm text-fg-muted">{t('agents.noProxyDetected')}</p>
      ) : (
        <div className="mt-3 space-y-3">
          <p className="text-sm font-medium text-fg">{summary()}</p>
          <dl className="space-y-2 text-sm">
            <Row label={t('agents.proxyKind')} value={d.kind} />
            {d.version && <Row label={t('agents.proxyVersion')} value={d.version} />}
            {d.binary_path && <Row label={t('agents.proxyBinary')} value={<span className="font-mono text-xs">{d.binary_path}</span>} />}
            {d.config_dir && <Row label={t('agents.proxyConfigDir')} value={<span className="font-mono text-xs">{d.config_dir}</span>} />}
            {d.log_paths && d.log_paths.length > 0 && (
              <Row
                label={t('agents.proxyLogPaths')}
                value={
                  <span className="font-mono text-xs">
                    {d.log_paths.map((p) => (
                      <span key={p} className="flex items-center gap-2">
                        <span className="truncate">{p}</span>
                        <button
                          type="button"
                          onClick={() => setTailPath(p)}
                          className="shrink-0 font-sans font-medium text-accent underline underline-offset-2 hover:text-accent-hover"
                        >
                          {t('logtail.tailAction')}
                        </button>
                      </span>
                    ))}
                  </span>
                }
              />
            )}
          </dl>
        </div>
      )}

      {/* Already switched to existing mode: show the §12 permission self-test
          (granular: config writable? service reloadable?) with the targeted fix
          for whatever's missing — not a verbose blob. The button reopens setup. */}
      {isExisting && (
        <PermissionSelfTest
          kind={d?.kind || t('agents.proxyExternalGeneric')}
          perm={agent.proxy_permissions}
          onAdjust={() => setSetupOpen(true)}
        />
      )}

      {/* A detected proxy can be managed directly — this is the guided "Existing"
          setup entry point, pre-filled from detection (confirm-not-type, §2/§2.1).
          Hidden once already in existing mode (the confirm block above covers it). */}
      {detected && !isExisting && (
        <div className="mt-3">
          <Button variant="secondary" size="sm" onClick={() => setSetupOpen(true)}>
            {t('existing.manageThis', { kind: d?.kind })}
          </Button>
        </div>
      )}

      {conflicts.length > 0 && !isExisting && (
        <div className="mt-3">
          <Callout tone="warning" title={t('agents.bindConflict')}>
            <p>{t('agents.bindConflictBody')}</p>
            <ul className="mt-2 space-y-1">
              {conflicts.map((c) => (
                <li key={`${c.port}-${c.pid}`} className="font-mono text-xs">
                  {t('agents.bindConflictItem', {
                    port: c.port,
                    process: c.process || t('agents.unknownProcess'),
                    pid: c.pid ? ` (pid ${c.pid})` : '',
                  })}
                </li>
              ))}
            </ul>
            {/* The two real choices (§2.1), offered inline: keep only the agent
                (free the port) or switch this agent to manage the existing proxy. */}
            <div className="mt-3 space-y-2">
              <p className="font-medium">{t('agents.bindConflictChoices')}</p>
              <ol className="ml-4 list-decimal space-y-1">
                <li>{t('agents.bindConflictChoiceFree')}</li>
                <li>
                  {t('agents.bindConflictChoiceSwitch')}{' '}
                  <button
                    type="button"
                    onClick={() => setSetupOpen(true)}
                    className="font-medium text-accent underline underline-offset-2 hover:text-accent-hover"
                  >
                    {t('agents.bindConflictSwitchLink')}
                  </button>
                </li>
              </ol>
            </div>
          </Callout>
        </div>
      )}

      <ExistingSetup agent={agent} open={setupOpen} onClose={() => setSetupOpen(false)} />
      {tailPath && (
        <LogTailViewer agentId={agent.id} path={tailPath} open={!!tailPath} onClose={() => setTailPath(null)} />
      )}
    </section>
  );
}

// PermissionSelfTest renders the agent's §12 permission self-test for an
// existing-mode backend: a two-line checklist (config dir writable? service
// reloadable?) and, when a grant is missing, the exact least-privilege commands
// to fix just that — never the whole blob. It re-reads from the heartbeat-reported
// proxy_permissions, so once the operator runs the grant the warning clears on the
// next poll without a reload. perm is undefined for an older agent / first beat.
function PermissionSelfTest({
  kind,
  perm,
  onAdjust,
}: {
  kind: string;
  perm?: ProxyPermissions;
  onAdjust: () => void;
}) {
  const { t } = useTranslation();
  const { openHelp } = useHelp();
  const ok = perm?.ok ?? true; // no report yet → don't cry wolf
  const steps = perm?.remediation?.steps ?? [];

  return (
    <div className="mt-3 space-y-3">
      <Callout
        tone={ok ? 'success' : 'warning'}
        title={
          ok
            ? t('agents.managingExistingTitle', { kind })
            : t('agents.permFixTitle', { kind })
        }
      >
        {/* The granular checklist replaces the verbose paragraph: each §12 grant
            with a clear ✓/✗ and, when missing, its actionable reason. */}
        {perm?.checked ? (
          <ul className="space-y-1.5">
            <PermCheckLine ok={perm.can_write} label={t('agents.permWriteCheck')} detail={perm.can_write ? '' : perm.write_error} />
            <PermCheckLine ok={perm.can_reload} label={t('agents.permReloadCheck')} detail={perm.can_reload ? '' : perm.reload_error} />
          </ul>
        ) : (
          <p>{t('agents.managingExistingShort', { kind })}</p>
        )}
        {/* How the agent is installed — the context that decides which fix applies
            (a root systemd agent needs a ReadWritePaths drop-in, an unprivileged
            one needs group + sudoers). Shown so the operator can sanity-check it. */}
        {perm?.runtime_env && <EnvLine env={perm.runtime_env} />}
      </Callout>

      {/* Targeted fix: only the steps for what's actually missing. */}
      {!ok && steps.length > 0 && (
        <div className="space-y-3 rounded-lg border border-border bg-surface-2/40 p-3">
          <p className="text-xs font-medium text-fg-muted">{t('agents.permFixHint')}</p>
          {/* Why these commands — least-privilege rationale, so an operator
              understands what they paste as root rather than running it on trust. */}
          <details className="group rounded-md bg-surface-2/60 p-2">
            <summary className="flex cursor-pointer list-none items-center gap-1 text-xs font-medium text-fg-muted hover:text-fg [&::-webkit-details-marker]:hidden">
              <ChevronRight className="h-3.5 w-3.5 transition-transform group-open:rotate-90" aria-hidden="true" />
              {t('agents.permWhyTitle')}
            </summary>
            <p className="mt-2 whitespace-pre-line text-xs leading-relaxed text-fg-muted">{t('agents.permWhyBody')}</p>
            <button
              type="button"
              onClick={() => openHelp('existing-proxy-permissions')}
              className="mt-2 text-xs font-medium text-accent hover:underline"
            >
              {t('common.learnMore')}
            </button>
          </details>
          {steps.map((s, i) => (
            <div key={i} className="space-y-1.5">
              <p className="text-sm font-medium text-fg">{s.title}</p>
              <CommandBlock
                text={s.commands.join('\n')}
                label={t('agents.permStepLabel', { n: i + 1 })}
                explanation={stepExplanation(s, t)}
              />
            </div>
          ))}
        </div>
      )}

      <Button variant="secondary" size="sm" onClick={onAdjust}>
        {t('existing.adjustThis', { kind })}
      </Button>
    </div>
  );
}

// stepExplanation returns a plain-language "what does this command do, and why
// is it scoped this way" note for a remediation step (§54), chosen from the
// step's content. Empty when we have nothing specific to add (CommandBlock then
// shows no disclosure).
function stepExplanation(step: RemediationStep, t: (key: string) => string): string {
  const hay = (step.title + ' ' + step.commands.join(' ')).toLowerCase();
  if (hay.includes('readwritepaths') || hay.includes('cap_dac_override')) return t('agents.permExplainSandbox');
  if (hay.includes('sudoers')) return t('agents.permExplainSudoers');
  if (hay.includes('groupadd') || hay.includes('chgrp')) return t('agents.permExplainGroup');
  return '';
}

// PermCheckLine is one ✓/✗ row of the permission self-test, with an optional
// actionable detail when the grant is missing.
function PermCheckLine({ ok, label, detail }: { ok: boolean; label: string; detail?: string }) {
  return (
    <li className="flex items-start gap-2 text-sm">
      {ok ? (
        <Check className="mt-0.5 h-4 w-4 shrink-0 text-success-fg" />
      ) : (
        <X className="mt-0.5 h-4 w-4 shrink-0 text-danger-fg" />
      )}
      <span>
        <span className={ok ? '' : 'font-medium'}>{label}</span>
        {!ok && detail && <span className="block text-xs text-fg-muted">{detail}</span>}
      </span>
    </li>
  );
}

// EnvLine renders a compact one-line summary of how the agent is installed
// (service manager, OS/distro, user, sandbox). It is the context behind the
// remediation: the same missing-write error means different fixes for a root
// systemd agent vs an unprivileged foreground one.
function EnvLine({ env }: { env: RuntimeEnv }) {
  const { t } = useTranslation();
  const parts: string[] = [];
  parts.push(env.init_system ? t('agents.permEnvService', { init: env.init_system }) : t('agents.permEnvForeground'));
  const osBit = [env.os, env.distro].filter(Boolean).join('/');
  if (osBit) parts.push(osBit);
  parts.push(env.is_root ? t('agents.permEnvRoot') : t('agents.permEnvUser', { user: env.user || '?' }));
  if (env.sandboxed) parts.push(t('agents.permEnvSandboxed'));
  return (
    <p className="mt-2 text-xs opacity-90">
      <span className="font-medium">{t('agents.permEnvLabel')}:</span> {parts.join(' · ')}
      {env.unit ? ` (${env.unit})` : ''}
    </p>
  );
}

function Row({ label, value }: { label: React.ReactNode; value: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[minmax(0,8rem)_minmax(0,1fr)] gap-3">
      <dt className="text-fg-muted">{label}</dt>
      <dd className="min-w-0 truncate text-fg">{value}</dd>
    </div>
  );
}
