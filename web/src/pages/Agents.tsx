import { Fragment, useState, useCallback, useEffect, useRef } from 'react';
import i18n from '../lib/i18n';
import { usePolling, useTick } from '../lib/usePolling';
import { useFollowUp, useLatest } from '../lib/useFollowUp';
import { Link, useLocation, useSearchParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Check, ChevronLeft, ChevronRight, CircleCheck, Copy, History, Plus, RotateCw, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { refreshAttention } from '../lib/attention';
import type { Agent, Zone, Server, Domain, ProxyPermissions, RuntimeEnv, RemediationStep, UpgradeRollout } from '../lib/types';
import { CommandBlock } from '../components/CommandBlock';
import { domainFqdn, formatDateTime, formatRelativeTime } from '../lib/utils';
import { cannotApply, domainBackend, effectiveDomainStatus, tunnelDown } from '../lib/status';
import { copyText } from '../lib/clipboard';
import { cn } from '../lib/cn';
import { activityLink, FLAP_THRESHOLD, offlineCount, sinceFor } from '../lib/activity';
import StatusBadge from '../components/StatusBadge';
import { AgentStateBadge } from '../components/AgentStateBadge';
import LoadError, { LoadErrorText } from '../components/LoadError';
import Modal from '../components/Modal';
import ConfirmDialog from '../components/ConfirmDialog';
import EmptyState from '../components/EmptyState';
import Button from '../components/Button';
import Callout from '../components/Callout';
import HelpTip from '../components/HelpTip';
import { useHelp } from '../components/help-context';
import { Checkbox, Field, Input } from '../components/Field';
import { useToast, errMessage } from '../components/toast-context';
import ExistingSetup from './ExistingSetup';
import LogTailViewer, { LogLinks } from '../components/LogTailViewer';
import RecoveryPanel from '../components/RecoveryPanel';
import { AgentConnectionRow, OfflineStartCallout, StreamMissingCallout } from '../components/AgentConnection';
import { AgentUpgradePanel, UpgradeRolloutPanel } from '../components/AgentUpgrade';
import { AnchorFamiliesField, AnchorFamiliesValue, IPv6OnlyWarning } from '../components/AnchorFamilies';
import { anchorFamilies, anchorIPv6Only, type AnchorFamilies } from '../lib/anchorFamilies';
import { ReachabilityPanel } from '../components/Reachability';
import { AgentTunnelPanel, ClientIPNote, TunnelModeFields, TunnelRefusalCallout } from '../components/AgentTunnel';
import { clientIPHeaderMissing, dnsModeKey, isTunnelEdge, tunnelRefusal, tunnelWarnings, type TunnelRefusal, type TunnelWarning } from '../lib/tunnel';
import AgentRemoval from '../components/AgentRemoval';
import AddAgentPanel, { ApproveAgentDialog, DdnsIntervalField, DnsModeToggle, ZonePicker } from '../components/AddAgentPanel';
import { isPrerelease, outdatedAgents, rolloutRunning, updateOnHost } from '../lib/upgrade';
import { fqdnInZone, fqdnTaken, normalizeFqdn } from '../lib/install';
import {
  agentCheckCommands, agentErrorInfo, agentHostInstance, agentProblem, agentRef, agentRestartCommand, isOwnAgentLog, portCheckCommand, problemRank, proxyDown, resolveAgentRef, secondsUntil,
  type AgentProblem,
} from '../lib/recovery-ui';

const seen = (d?: string) => (d ? formatRelativeTime(d) : i18n.t('time.never'));

// Label of a field group inside a detail section (Details, Servers, Domains).
// The sections below them (Detected proxy, Upgrade, Recovery) share one title style.
const EYEBROW = 'font-sans text-xs font-semibold uppercase tracking-wide text-fg-muted';

// The list gets a filter field once it no longer fits on a screen or two.
const SEARCH_THRESHOLD = 8;

/** Agent list and rollout poll; zones and domains are refreshed every RELATED_POLL_MS. */
const AGENT_POLL_MS = 5_000;
const RELATED_POLL_MS = 30_000;

// Problem filters of the list, also reachable as /agents?status=<filter>.
const PROBLEM_FILTERS: AgentProblem[] = ['offline', 'error', 'degraded', 'outdated'];

function asProblemFilter(v: string | null): AgentProblem | null {
  return PROBLEM_FILTERS.includes(v as AgentProblem) ? (v as AgentProblem) : null;
}

// The agent's own self-update report decides whether a rollout can upgrade it;
// the server skips offline agents and package installs (apt, rpm, Docker ...).
function rolloutSkipReason(a: Agent, t: (key: string) => string): string | null {
  if (a.status !== 'adopted') return t('agents.upgrade.rollout.skipOffline');
  if (a.self_update && !a.self_update.supported) return a.self_update.reason || t('agents.upgrade.unsupported');
  return null;
}

const isDesktop = () => window.matchMedia('(min-width: 768px)').matches;

export default function Agents() {
  const { t } = useTranslation();
  const toast = useToast();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [loading, setLoading] = useState(true);
  // loadError: the first load failed, so there is nothing to show. lastLoadedAt
  // plus refreshFailed: a later poll failed and the list is the last good copy.
  const [loadError, setLoadError] = useState<unknown>(null);
  const [lastLoadedAt, setLastLoadedAt] = useState<string | null>(null);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [servers, setServers] = useState<Record<string, Server[]>>({});

  const [adoptAgent, setAdoptAgent] = useState<Agent | null>(null);

  const [editAgent, setEditAgent] = useState<Agent | null>(null);
  const [editName, setEditName] = useState('');
  const [editFqdn, setEditFqdn] = useState('');
  const [editZoneIds, setEditZoneIds] = useState<Set<string>>(new Set());
  const [editDnsMode, setEditDnsMode] = useState<'static' | 'ddns' | 'tunnel'>('static');
  // Tunnel mode: the access that carries (or will carry) the agent's tunnel,
  // and why the orchestrator refused the switch.
  const [editTunnelAccess, setEditTunnelAccess] = useState('');
  const [editRefusal, setEditRefusal] = useState<TunnelRefusal | null>(null);
  const [editDdnsInterval, setEditDdnsInterval] = useState(60);
  const [editFamilies, setEditFamilies] = useState<AnchorFamilies>('both');
  const [editLoading, setEditLoading] = useState(false);
  const [editError, setEditError] = useState('');

  const [deleteAgent, setDeleteAgent] = useState<Agent | null>(null);
  const [deleteLoading, setDeleteLoading] = useState(false);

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

  // Zones and domains only feed names and counts here and rarely change, so
  // the 5 s poll fetches them every 30 s; actions on the page reload all.
  const relatedLoadedAt = useRef(0);
  const load = useCallback(async (withRelated: boolean) => {
    try {
      const [a, r, related] = await Promise.all([
        api.listAgents(),
        // The rollout panel is secondary: a failure here must not hide the agent list.
        api.getUpgradeRollout().then((res) => res.rollout).catch(() => null),
        withRelated ? Promise.all([api.listAllZones(), api.listDomains()]) : null,
      ]);
      setAgents(a); setRollout(r);
      if (related) {
        setZones(related[0]); setDomains(related[1]);
        relatedLoadedAt.current = Date.now();
      }
      setLoadError(null); setRefreshFailed(false); setLastLoadedAt(new Date().toISOString());
    } catch (err) {
      // No toast: this runs every few seconds, and the page itself says so.
      setLoadError(err);
      setRefreshFailed(true);
    } finally {
      setLoading(false);
    }
  }, []);
  const fetchData = useCallback(() => load(true), [load]);
  const poll = useCallback(() => load(Date.now() - relatedLoadedAt.current >= RELATED_POLL_MS), [load]);

  // Poll instead of fetching once: an agent's health, live proxy mode, and
  // detection change out-of-band (e.g. a §19 hot-switch flips it to existing,
  // or a permission grant clears an error). Polling makes the detail view
  // reflect those without a full page reload. Pauses while the tab is hidden.
  usePolling(poll, AGENT_POLL_MS, { topics: ['agent', 'server'] });

  // After an approval or delete, reload in quick succession until the list
  // shows the result; the 5 s poll takes over after that.
  const startFollowUp = useFollowUp();
  const agentsNow = useLatest(agents);
  const followAgent = (id: string, done: (agent: Agent | undefined) => boolean) =>
    startFollowUp(`agent-${id}`, poll, { settled: () => done(agentsNow.current.find((a) => a.id === id)) });

  const loadServers = useCallback(async (agentId: string) => {
    try {
      const list = await api.listServers(agentId);
      setServers((prev) => ({ ...prev, [agentId]: list }));
    } catch (err) {
      toast.error(errMessage(err, t('agents.loadServersFailed')));
    }
  }, [toast, t]);

  // The selection lives in the URL (?agent=<name, hostname or id>) so a link
  // from an alert opens that agent and a reload keeps it.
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

  // The ?agent value "Back" just left. The URL follows a render later; until
  // then the selection effect must not read it as a request to open that agent again.
  const dismissed = useRef<string | null>(null);

  function select(agent: Agent) {
    dismissed.current = null;
    setSelectedId(agent.id);
    setParam('agent', agentRef(agent, agents));
  }

  function clearSelection() {
    dismissed.current = wantAgent;
    setSelectedId(null);
    setParam('agent', null);
  }

  const q = query.trim().toLowerCase();
  const matches = (a: Agent) => (!q || [a.name, a.fqdn, a.public_ip ?? '', a.public_ip6 ?? ''].some((v) => v.toLowerCase().includes(q)))
    && (!problemFilter || agentProblem(a) === problemFilter);
  const pendingAgents = agents.filter((a) => a.status === 'pending' && matches(a));
  const otherAgents = agents
    .filter((a) => a.status !== 'pending' && matches(a))
    .sort((a, b) => problemRank(a) - problemRank(b) || a.name.localeCompare(b.name, undefined, { numeric: true }));
  // Without a filter pending agents wait on top; with a problem filter the worst
  // matching agent comes first, so an alert link opens the agent it is about.
  const visible = problemFilter ? [...otherAgents, ...pendingAgents] : [...pendingAgents, ...otherAgents];
  const visibleKey = visible.map((a) => a.id).join(',');

  // Keep the selection on an agent the list shows: the one in the URL when it
  // is visible, else the current one, else the first visible agent. On mobile,
  // no selection means "show the list", so only a single match is opened.
  useEffect(() => {
    if (agents.length === 0) return;
    if (dismissed.current !== null) {
      if (wantAgent === dismissed.current) return;
      dismissed.current = null;
    }
    const ids = visibleKey ? visibleKey.split(',') : [];
    const fromUrl = resolveAgentRef(agents, wantAgent);
    let target: Agent | undefined;
    if (fromUrl && (ids.includes(fromUrl.id) || (!problemFilter && !q))) target = fromUrl;
    else if (selectedId && ids.includes(selectedId)) target = agents.find((a) => a.id === selectedId);
    else if (ids.length > 0 && (isDesktop() || (problemFilter && ids.length === 1))) target = agents.find((a) => a.id === ids[0]);
    if (!target) return;
    if (target.id !== selectedId) setSelectedId(target.id);
    if (resolveAgentRef(agents, wantAgent)?.id !== target.id) setParam('agent', agentRef(target, agents));
  }, [agents, wantAgent, visibleKey, problemFilter, q, selectedId, setParam]);

  const selected = agents.find((a) => a.id === selectedId) ?? null;

  // How often the open agent went offline in the last 24 h, asked once per
  // agent opened: from three times on the history link says so.
  const [offlineRuns, setOfflineRuns] = useState<{ id: string; count: number } | null>(null);
  const flapId = selected && selected.status !== 'pending' ? selected.id : '';
  useEffect(() => {
    if (!flapId) return;
    let cancelled = false;
    api.getAuditLog({ entity_type: 'agent', entity_id: flapId, since: sinceFor('24h') ?? '', limit: '200' })
      .then((res) => { if (!cancelled) setOfflineRuns({ id: flapId, count: offlineCount(res.entries ?? []) }); })
      .catch(() => { /* the plain link stays */ });
    return () => { cancelled = true; };
  }, [flapId]);
  const offlines = offlineRuns && offlineRuns.id === flapId ? offlineRuns.count : 0;
  const flapping = offlines >= FLAP_THRESHOLD;

  // "Approve edge9" on the Overview links here with &approve=1: open the dialog
  // right away, then drop the flag so a reload does not open it again.
  const wantApprove = searchParams.get('approve') === '1';
  useEffect(() => {
    if (!wantApprove || agents.length === 0) return;
    const target = resolveAgentRef(agents, wantAgent);
    if (target?.status === 'pending') setAdoptAgent(target);
    setParam('approve', null);
  }, [wantApprove, agents, wantAgent, setParam]);

  // An alert about open issues links here with #agent-recovery: once that
  // agent's detail is on screen, bring its diagnoses into view (once per link).
  const { hash, key: locationKey } = useLocation();
  const scrolledFor = useRef<string | null>(null);
  useEffect(() => {
    if (hash !== '#agent-recovery' || !selected || scrolledFor.current === locationKey) return;
    let tries = 0;
    const id = setInterval(() => {
      const el = document.getElementById('agent-recovery');
      if (el || ++tries > 20) {
        clearInterval(id);
        if (el) { scrolledFor.current = locationKey; el.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
      }
    }, 100);
    return () => clearInterval(id);
  }, [hash, locationKey, selected]);
  useEffect(() => {
    if (selected && (selected.status === 'adopted' || selected.status === 'offline') && !servers[selected.id]) loadServers(selected.id);
  }, [selected, servers, loadServers]);

  const [rejectAgent, setRejectAgent] = useState<Agent | null>(null);
  const [rejecting, setRejecting] = useState(false);
  const [autoReconcileSaving, setAutoReconcileSaving] = useState<boolean | null>(null);

  function startEdit(agent: Agent) {
    setEditAgent(agent); setEditName(agent.name); setEditFqdn(agent.fqdn);
    setEditZoneIds(new Set((agent.zones ?? []).map((z) => z.id)));
    setEditDnsMode(agent.dns_mode || 'static'); setEditDdnsInterval(agent.ddns_interval || 60); setEditError('');
    setEditFamilies(anchorFamilies(agent));
    setEditRefusal(null); setEditTunnelAccess('');
    if (isTunnelEdge(agent)) {
      api.getAgentTunnel(agent.id).then((tun) => setEditTunnelAccess(tun.tunnel_provider_id)).catch(() => { /* the current access stays unknown */ });
    }
  }

  const editFqdnTaken = !!editAgent && fqdnTaken(editFqdn, agents, editAgent.id);
  const editFqdnChanged = !!editAgent && normalizeFqdn(editFqdn) !== '' && normalizeFqdn(editFqdn) !== normalizeFqdn(editAgent.fqdn);

  async function handleEdit() {
    if (!editAgent || editFqdnTaken) return;
    const wasTunnel = isTunnelEdge(editAgent);
    const toTunnel = editDnsMode === 'tunnel';
    if (toTunnel && !wasTunnel && !editTunnelAccess) { setEditError(t('tunnel.pickAccess')); return; }
    setEditLoading(true); setEditError(''); setEditRefusal(null);
    let warnings: TunnelWarning[] = [];
    let connectorMissing = false;
    try {
      // Tunnel mode has its own endpoints: entering checks every domain of
      // the agent first, so it goes before anything else changes; leaving
      // brings the anchor back before the other settings are saved.
      if (toTunnel && !wasTunnel) {
        const res = await api.setAgentTunnel(editAgent.id, editTunnelAccess);
        warnings = tunnelWarnings(res);
        connectorMissing = res.connector_missing;
      } else if (!toTunnel && wasTunnel) {
        await api.removeAgentTunnel(editAgent.id, editDnsMode === 'ddns' ? 'ddns' : 'static');
      }
      await api.updateAgent(editAgent.id, {
        name: editName || undefined,
        fqdn: editFqdn || undefined,
        zone_ids: [...editZoneIds],
        // A tunnel edge has no anchor records: mode, interval and families stay as stored.
        ...(toTunnel ? {} : {
          dns_mode: editDnsMode,
          ddns_interval: editDdnsInterval,
          // Only sent when changed: an orchestrator that predates the field ignores it anyway.
          anchor_families: editFamilies !== anchorFamilies(editAgent) ? editFamilies : undefined,
        }),
      });
      toast.success(toTunnel && !wasTunnel
        ? t('tunnel.assigned', { name: editName || editAgent.name })
        : !toTunnel && wasTunnel
          ? t('tunnel.unassigned', { name: editName || editAgent.name })
          : t('agents.updated', { name: editName || editAgent.name }));
      for (const w of warnings) toast.push(t(`tunnel.warning.${w.code}.toast`, { hostname: w.hostname, defaultValue: w.message }), 'info');
      if (connectorMissing) toast.push(t('tunnel.connectorMissing.toast', { agent: editAgent.name }), 'info');
      setEditAgent(null);
      fetchData();
    } catch (err) {
      const refusal = err instanceof ApiError ? tunnelRefusal(err.data) : null;
      if (refusal) setEditRefusal(refusal);
      else setEditError(errMessage(err, t('agents.updateFailed')));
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
      if (selectedId === id) clearSelection();
      setRejectAgent(null);
      void refreshAttention();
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

  const agentDomains = (agent: Agent) => {
    const agentServers = servers[agent.id] ?? [];
    return domains.filter((d) => agentServers.some((srv) => srv.id === d.server_id) && d.status !== 'deleting');
  };
  // Among the servers loaded so far; an unknown one says nothing about its backend.
  const serverById = (id: string) => Object.values(servers).flat().find((srv) => srv.id === id);
  const domainName = (d: Domain) => domainFqdn(d.subdomain, zones.find((z) => z.id === d.zone_id)?.name ?? '');

  // One step: the dialog already lists what goes with the agent, so the
  // cascade is part of the confirmed delete.
  async function handleDelete() {
    if (!deleteAgent) return;
    const cascade = agentDomains(deleteAgent).length > 0;
    setDeleteLoading(true);
    try {
      await api.deleteAgent(deleteAgent.id, cascade);
      toast.success(cascade
        ? t('agents.deleteScheduled', { name: deleteAgent.name, count: agentDomains(deleteAgent).length })
        : t('agents.deletedNamed', { name: deleteAgent.name }));
      if (selectedId === deleteAgent.id) clearSelection();
      followAgent(deleteAgent.id, (agent) => agent === undefined);
      setDeleteAgent(null);
      void refreshAttention();
      fetchData();
    } catch (err) {
      // A domain added since the dialog opened: the server refuses the plain
      // delete. Reload so the dialog lists it, and let the operator confirm again.
      if (err instanceof ApiError && err.status === 409) {
        toast.error(t('agents.deleteChanged'));
        await loadServers(deleteAgent.id);
        fetchData();
      } else {
        toast.error(errMessage(err, t('agents.deleteFailed')));
      }
    } finally {
      setDeleteLoading(false);
    }
  }

  function openDelete(agent: Agent) {
    setDeleteAgent(agent);
    if (agent.status !== 'pending') loadServers(agent.id);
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
      void refreshAttention();
      fetchData();
    } catch (err) {
      toast.error(errMessage(err, t('agents.upgrade.rollout.startFailed')));
    } finally {
      setRolloutStarting(false);
    }
  }

  const outdated = outdatedAgents(agents);
  const rolloutSkipped = outdated
    .map((a) => ({ agent: a, reason: rolloutSkipReason(a, t) }))
    .filter((x): x is { agent: Agent; reason: string } => x.reason !== null);
  const upgradable = outdated.filter((a) => rolloutSkipReason(a, t) === null);
  // Versions are only known for agents that report right now.
  const reachable = agents.filter((a) => a.status === 'adopted');
  const reachableCurrent = reachable.length > 0 && !reachable.some((a) => a.version_status === 'outdated');
  const unreachableCount = agents.filter((a) => a.status === 'offline' || a.status === 'error').length;
  const running = rolloutRunning(rollout);
  const showRollout = rollout !== null && (running || rollout.id !== dismissedRolloutId);
  const problemCounts = Object.fromEntries(
    PROBLEM_FILTERS.map((f) => [f, agents.filter((a) => a.status !== 'pending' && agentProblem(a) === f).length]),
  ) as Record<AgentProblem, number>;
  const limitedAgents = agents.filter((a) => a.status !== 'pending' && agentProblem(a) === 'degraded');
  const onlyCantApply = limitedAgents.length > 0 && limitedAgents.every(cannotApply);
  // Outdated agents the rollout cannot touch because they are updated on their host (package, container).
  const outdatedOnHost = outdated.filter(updateOnHost).length;
  const showFilters = problemFilter !== null || PROBLEM_FILTERS.some((f) => problemCounts[f] > 0);

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;

  // First load failed: say so instead of claiming there are no agents.
  if (loadError && !lastLoadedAt) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('agents.title')}</h1>
        <LoadError error={loadError} what={t('agents.title')} onRetry={() => { setLoading(true); fetchData(); }} />
      </div>
    );
  }

  const empty = agents.length === 0;
  const openAdd = () => setParam('add', '1');
  const selectedProxyDown = !!selected && proxyDown(selected);
  const proxyCalloutShown = !!selected && selected.status !== 'pending' && selected.status !== 'offline' && selected.proxy_mode !== 'existing' && (selectedProxyDown || !!selected.last_error);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-display text-3xl font-bold tracking-tight text-fg">
            {t('agents.title')} <HelpTip term="agent" />
          </h1>
          {refreshFailed && lastLoadedAt && (
            <p role="status" className="mt-1 text-sm text-warning-fg">
              <LoadErrorText error={loadError} /> · {t('attention.lastUpdate', { time: formatRelativeTime(lastLoadedAt) })}
            </p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          {/* The bulk upgrade is only offered when there is something it can do;
              otherwise a quiet line says whether the reachable agents are current. */}
          {!empty && (upgradable.length > 0 ? (
            <>
              {running && <span className="text-xs text-fg-muted">{t('agents.upgrade.rollout.busy')}</span>}
              {outdatedOnHost > 0 && <OutdatedOnHost count={outdatedOnHost} onShow={() => setParam('status', 'outdated')} />}
              <Button variant="secondary" disabled={running} onClick={() => setConfirmRollout(true)}>
                {t('agents.upgrade.rollout.buttonCount', { count: upgradable.length })}
              </Button>
            </>
          ) : outdatedOnHost > 0 ? (
            <OutdatedOnHost count={outdatedOnHost} onShow={() => setParam('status', 'outdated')} />
          ) : outdated.length === 0 && reachableCurrent && (
            <p className="flex items-center gap-1.5 text-sm text-fg-muted">
              <CircleCheck className="h-4 w-4 text-success-fg" aria-hidden="true" />
              {t('agents.versionsCurrent')}
              {/* Offline agents report no version: said as a footnote, the headline stays the same. */}
              {unreachableCount > 0 && <span className="text-xs text-fg-faint">· {t('agents.versionsOfflineNote', { count: unreachableCount })}</span>}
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
        <UpgradeRolloutPanel rollout={rollout} agents={agents} onDismiss={() => setDismissedRolloutId(rollout.id)} onChanged={fetchData} />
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
                    <FilterChip key={f} active={problemFilter === f} tone={f === 'offline' || f === 'error' ? 'danger' : 'warning'} onClick={() => setParam('status', problemFilter === f ? null : f)}>
                      {/* When every limited agent is limited for the same reason, the chip names it like the rows do. */}
                      {t(f === 'degraded' && onlyCantApply ? 'agents.filter.cantApply' : `agents.filter.${f}`, { count: problemCounts[f] })}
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
                      <ListRow key={a.id} active={selectedId === a.id} onClick={() => select(a)} agent={a} />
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
                <button onClick={clearSelection} className="-ml-1 mb-3 inline-flex min-h-10 items-center gap-1 rounded-lg px-1 text-sm text-fg-muted hover:text-fg md:hidden">
                  <ChevronLeft className="h-4 w-4" />
                  {t('common.back')}
                </button>

                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      {/* Hostnames are set in the sans face: the display face's "1" reads like an "l". */}
                      <h2 className="truncate font-sans text-xl font-semibold text-fg">{selected.name}</h2>
                      {/* With only open findings the clickable "N issues" chip is the state. */}
                      {!(agentProblem(selected) === 'error' && selected.status !== 'error' && !selectedProxyDown && !tunnelDown(selected)) && <AgentStateBadge agent={selected} />}
                      {(selected.open_issues ?? 0) > 0 && (
                        <button
                          type="button"
                          onClick={() => document.getElementById('agent-recovery')?.scrollIntoView({ behavior: 'smooth', block: 'start' })}
                          className="rounded-full border border-danger-border bg-danger-soft px-2.5 py-0.5 text-xs font-medium text-danger-fg hover:border-danger"
                        >
                          {t('agents.issues', { count: selected.open_issues })}
                        </button>
                      )}
                    </div>
                    <p className="break-all text-sm text-fg-muted">{selected.fqdn}</p>
                  </div>
                  {selected.status === 'pending' ? (
                    <div className="flex gap-2">
                      <Button size="sm" onClick={() => setAdoptAgent(selected)}>{t('setup.approve')}</Button>
                      <Button variant="secondary" size="sm" onClick={() => setRejectAgent(selected)}>{t('agents.reject')}</Button>
                    </div>
                  ) : (
                    // Delete lives in the edit dialog's footer, away from the everyday actions.
                    <div className="flex items-center gap-1">
                      <Link
                        to={activityLink('agent', selected.id)}
                        className={cn(
                          'inline-flex min-h-8 items-center gap-1.5 rounded-lg px-2 text-sm font-medium hover:bg-surface-2',
                          flapping ? 'text-warning-fg' : 'text-fg-muted hover:text-fg',
                        )}
                      >
                        <History className="h-4 w-4 flex-shrink-0" aria-hidden="true" />
                        {flapping ? `${t('agents.history')} · ${t('agents.flap.count', { count: offlines })}` : t('agents.history')}
                      </Link>
                      <Button variant="secondary" size="sm" onClick={() => startEdit(selected)}>{t('agents.edit')}</Button>
                    </div>
                  )}
                </div>

                {/* What is wrong right now, with the next step. In existing mode a
                    permission denial is shown granularly (with a targeted fix) by
                    the detected-proxy block below, so the raw error is not repeated. */}
                {selected.status === 'offline' && (
                  <OfflineCallout agent={selected} domainCount={agentDomains(selected).length} />
                )}
                {proxyCalloutShown && (
                  <ProxyProblemCallout agent={selected} down={selectedProxyDown} domainCount={agentDomains(selected).length} onRestarted={fetchData} />
                )}
                <StreamMissingCallout agent={selected} />
                {selected.status === 'adopted' && selected.config_too_large && (
                  <div className="mt-4">
                    <Callout tone="warning" title={t('agents.configTooLarge')}>
                      {t('agents.configTooLargeBody', {
                        size: Math.ceil(selected.config_too_large.bytes / 1024),
                        limit: Math.floor(selected.config_too_large.limit / 1024),
                        time: formatRelativeTime(selected.config_too_large.since),
                      })}
                    </Callout>
                  </div>
                )}
                <OfflineStartCallout agent={selected} />
                {anchorIPv6Only(selected) && (
                  <div className="mt-4"><IPv6OnlyWarning domainCount={agentDomains(selected).length} /></div>
                )}
                {clientIPHeaderMissing(selected) && (isTunnelEdge(selected) || agentDomains(selected).some((d) => d.proxied === true && !d.cert_only)) && (
                  <div className="mt-4"><ClientIPNote agent={selected} where="agent" /></div>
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
                      <Row label={t('agents.ip')} value={<AgentIps agent={selected} />} />
                      <Row label={t('agents.version')} value={selected.version ? <span className="font-mono text-xs">{selected.version}</span> : '—'} />
                      <Row label={t('agents.registered')} value={<span title={formatDateTime(selected.created_at)}>{seen(selected.created_at)}</span>} />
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
                        <Row label={<span className="flex items-center gap-1">{t('agents.dnsMode')} <HelpTip term="dns-mode" /></span>} value={t(dnsModeKey(selected.dns_mode))} />
                        {selected.dns_mode === 'ddns' && <Row label={t('agents.ddnsInterval')} value={`${selected.ddns_interval}s`} />}
                        {selected.zones && selected.zones.length > 0 && <Row label={t('agents.zones')} value={selected.zones.map((z) => z.name).join(', ')} />}
                        {(selected.public_ip || selected.public_ip6) && <Row label={t('agents.ip')} value={<AgentIps agent={selected} />} />}
                        <Row label={<span className="flex items-center gap-1">{t('anchorFamilies.label')} <HelpTip term="anchor-families" /></span>} value={<AnchorFamiliesValue agent={selected} />} />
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
                              : selected.proxy_capabilities?.engine_version
                                ? t('agents.proxyModeBuiltInVersion', { version: selected.proxy_capabilities.engine_version })
                                : t('agents.proxyModeBuiltIn')
                          }
                        />
                        {/* The bundled-Caddy running indicator only makes sense in built-in
                            mode. In existing mode the host proxy owns :80/:443 and the
                            bundled Caddy is intentionally stopped; there the state is the
                            permission self-test: yellow while a grant is missing. */}
                        {selected.proxy_mode === 'existing' ? (
                          <Row
                            label={t('agents.proxyStatus')}
                            value={
                              selected.proxy_permissions?.checked && !selected.proxy_permissions.ok
                                ? <StateDot tone="warning" stale={selected.status === 'offline'} label={t('agents.permMissingShort')} />
                                : <StateDot tone="ok" stale={selected.status === 'offline'} label={t('agents.managingExisting')} />
                            }
                          />
                        ) : (
                          <Row
                            label={t('agents.caddyStatus')}
                            value={
                              <StateDot
                                stale={selected.status === 'offline'}
                                tone={selected.caddy_running === false ? 'danger' : 'ok'}
                                label={selected.caddy_running === false ? t('agents.notRunning') : t('agents.running')}
                              />
                            }
                          />
                        )}
                        <Row label={t('agents.lastSeen')} value={seen(selected.last_seen)} />
                        <AgentConnectionRow agent={selected} />
                        <Row label={t('agents.id')} value={<CopyId id={selected.id} />} />
                      </dl>
                      {/* The proxy callout above already offers the logs. */}
                      {!proxyCalloutShown && <LogLinks agent={selected} className="mt-3 flex flex-wrap gap-2" />}
                      <div className="mt-3 flex items-start gap-1">
                        <Checkbox
                          label={t('agents.autoReconcile')}
                          checked={autoReconcileSaving ?? !!selected.auto_reconcile_config}
                          disabled={autoReconcileSaving !== null}
                          onChange={(e) => toggleAutoReconcile(selected, e.target.checked)}
                        />
                        <InfoTip label={t('agents.autoReconcile')} text={t('agents.autoReconcileHint')} />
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
                        // Offline, the local proxy or the tunnel down: the stored domain status is
                        // stale, nothing is served unless failover moved it to a backup.
                        const notServing = selected.status === 'offline' || selectedProxyDown || tunnelDown(selected);
                        return (
                          <div className="mt-5">
                            <div className="flex items-center justify-between gap-3">
                              <h3 className={cn(EYEBROW, notServing && 'text-danger-fg')}>{notServing ? t('agents.affectedDomains') : t('nav.domains')}</h3>
                              <Link to="/domains" className="text-xs font-medium text-accent hover:underline">{t('agents.manageInDomains')}</Link>
                            </div>
                            <ul className="mt-3 divide-y divide-border rounded-lg border border-border">
                              {list.map((d) => (
                                <li key={d.id} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 px-3 py-2 text-sm">
                                  <Link to={`/domains?edit=${encodeURIComponent(d.id)}`} className="min-w-0 truncate text-fg hover:text-accent hover:underline">
                                    {domainName(d)}
                                  </Link>
                                  {!notServing ? (
                                    <StatusBadge status={effectiveDomainStatus(d, cannotApply(selected) ? 'not_applied' : 'served', domainBackend(d, serverById))} />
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
                    {isTunnelEdge(selected) && <AgentTunnelPanel agent={selected} />}
                    <ReachabilityPanel agent={selected} agents={agents} onEditFamilies={() => startEdit(selected)} onUseTunnel={() => startEdit(selected)} />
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

      <ApproveAgentDialog
        agent={adoptAgent}
        agents={agents}
        zones={zones}
        onClose={() => setAdoptAgent(null)}
        onApproved={(agent) => {
          setAdoptAgent(null); select(agent); fetchData();
          // Done once the adopted agent has checked in since the approval.
          const approvedAt = Date.now();
          followAgent(agent.id, (a) => !!a && a.status !== 'pending' && !!a.last_seen && Date.parse(a.last_seen) >= approvedAt);
        }}
      />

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
              onClick={() => { const a = editAgent; setEditAgent(null); openDelete(a); }}
            >
              {t('agents.deleteAgent')}
            </Button>
            <Button variant="secondary" onClick={() => setEditAgent(null)}>{t('common.cancel')}</Button>
            <Button onClick={handleEdit} loading={editLoading} disabled={editFqdnTaken}>{t('agents.save')}</Button>
          </>
        )}
      >
        {editAgent && (
          <div className="space-y-4">
            {editError && <Callout tone="danger">{editError}</Callout>}
            {editRefusal && <TunnelRefusalCallout refusal={editRefusal} />}
            <Field label={t('setup.displayName')} htmlFor="edit-name">
              <Input id="edit-name" value={editName} onChange={(e) => setEditName(e.target.value)} placeholder={t('setup.displayNamePh')} />
            </Field>
            <Field label={t('setup.dnsZones')} help="zone">
              <ZonePicker zones={zones} selected={editZoneIds} onChange={setEditZoneIds} />
            </Field>
            <div>
              <Field label={t('agents.anchorFqdn')} htmlFor="edit-fqdn" help="fqdn">
                <Input
                  id="edit-fqdn"
                  value={editFqdn}
                  onChange={(e) => setEditFqdn(e.target.value)}
                  className="font-mono"
                  placeholder="edge1.example.com"
                  aria-invalid={editFqdnTaken || undefined}
                  aria-describedby={editFqdnTaken || editFqdnChanged ? 'edit-fqdn-note' : undefined}
                />
              </Field>
              {editFqdnTaken ? (
                <p id="edit-fqdn-note" className="mt-1.5 text-xs text-danger-fg">{t('agents.add.fqdnTaken')}</p>
              ) : editFqdnChanged && (
                <p id="edit-fqdn-note" className="mt-1.5 text-xs text-fg-muted">{t('agents.fqdnMovesCnames')}</p>
              )}
            </div>
            {zones.length > 0 && editZoneIds.size === 0 ? (
              <Callout tone="warning">{t('agents.noZoneWarn')}</Callout>
            ) : editFqdn && !zones.filter((z) => editZoneIds.has(z.id)).some((z) => fqdnInZone(editFqdn, z.name)) && (
              <Callout tone="warning">{t('agents.anchorFqdnWarn')}</Callout>
            )}
            <Field label={t('setup.dnsMode')} help="dns-mode">
              <DnsModeToggle name="edit-dns-mode" value={editDnsMode} onChange={(m) => { setEditDnsMode(m); setEditRefusal(null); }} withTunnel />
            </Field>
            {editDnsMode === 'ddns' && (
              <DdnsIntervalField value={editDdnsInterval} onChange={setEditDdnsInterval} />
            )}
            {editDnsMode === 'tunnel' ? (
              <TunnelModeFields agent={editAgent} accessId={editTunnelAccess} onAccessChange={(id) => { setEditTunnelAccess(id); setEditRefusal(null); }} />
            ) : (
              <>
                {isTunnelEdge(editAgent) && <Callout tone="info">{t('tunnel.leaveNote')}</Callout>}
                <AnchorFamiliesField name="edit-anchor-families" value={editFamilies} onChange={setEditFamilies} agent={editAgent} />
              </>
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
        onApprove={(agent) => { setParam('add', null); setAdoptAgent(agent); }}
      />

      <DeleteAgentDialog
        agent={deleteAgent}
        servers={deleteAgent ? servers[deleteAgent.id] : undefined}
        domains={deleteAgent ? agentDomains(deleteAgent).map(domainName) : []}
        loading={deleteLoading}
        onClose={() => !deleteLoading && setDeleteAgent(null)}
        onConfirm={handleDelete}
      />
    </div>
  );
}

const TONE_DOT = { ok: 'bg-success', warning: 'bg-warning', danger: 'bg-danger' } as const;

function ListRow({ agent, active, onClick }: { agent: Agent; active: boolean; onClick: () => void }) {
  const { t } = useTranslation();
  const p = agentProblem(agent);
  const pending = agent.status === 'pending';
  // The dot has the colour of the state chip, so list and detail agree.
  const tone: 'ok' | 'warning' | 'danger' = p === 'offline' || p === 'error' ? 'danger' : p === 'degraded' || pending ? 'warning' : 'ok';
  const warnRow = tone === 'warning';
  // The FQDN usually just repeats the name ("edge1" / "edge1.example.com").
  const showFqdn = !!agent.fqdn && agent.fqdn !== agent.name && !agent.fqdn.startsWith(agent.name + '.');
  // The dot next to it says online or not; the value alone is enough. The
  // version only shows when it differs from the orchestrator's (ahead); an
  // outdated one gets its chip.
  const details = [
    showFqdn ? agent.fqdn : null,
    agent.last_seen ? formatRelativeTime(agent.last_seen) : t('agents.neverSeen'),
    agent.version_status === 'ahead' && agent.version ? agent.version : null,
  ].filter(Boolean);
  const issues = agent.open_issues ?? 0;
  return (
    <button
      onClick={onClick}
      aria-current={active ? 'true' : undefined}
      className={cn(
        'flex w-full items-center gap-3 rounded-lg border px-3.5 py-2.5 text-left transition-colors',
        active ? 'border-accent bg-accent-soft'
          : tone === 'danger' ? 'border-danger-border bg-danger-soft/40 hover:border-danger'
            : warnRow ? 'border-warning-border bg-warning-soft/50 hover:border-warning'
              : 'border-border bg-surface hover:border-border-strong',
      )}
    >
      <span className={cn('h-2 w-2 flex-shrink-0 rounded-full', TONE_DOT[tone], pending && 'animate-pulse')} aria-hidden="true" />
      <span className="min-w-0 flex-1">
        <span className="block truncate font-medium text-fg">
          {agent.name}
          {tone === 'ok' && <span className="sr-only"> ({t('status.online')})</span>}
        </span>
        <span className="block truncate text-xs text-fg-muted">{details.join(' · ')}</span>
      </span>
      <span className="flex flex-shrink-0 flex-col items-end gap-1">
        {pending && <StatusBadge status="pending" />}
        {p === 'offline' && <StatusBadge status="offline" />}
        {p === 'error' && (
          <Chip tone="danger" dot>
            {proxyDown(agent) ? t('agents.state.proxyDown') : tunnelDown(agent) ? t('attention.tunnelDownShort') : issues > 0 ? t('agents.issues', { count: issues }) : t('status.error')}
          </Chip>
        )}
        {p === 'degraded' && <Chip dot>{cannotApply(agent) ? t('attention.cantApplyShort') : t('status.degraded')}</Chip>}
        {agent.version_status === 'outdated' && <Chip tone="neutral">{t(updateOnHost(agent) ? 'agents.updateOnHost' : 'agents.updateAvailable')}</Chip>}
      </span>
    </button>
  );
}

const CHIP_TONE = {
  danger: 'bg-danger-soft text-danger-fg',
  warning: 'bg-warning-soft text-warning-fg',
  neutral: 'bg-surface-2 text-fg-muted',
} as const;

// A state chip carries a dot like StatusBadge ("Offline"), so every state in the list reads the same.
function Chip({ children, tone = 'warning', dot = false }: { children: React.ReactNode; tone?: keyof typeof CHIP_TONE; dot?: boolean }) {
  return (
    <span className={cn('inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium', CHIP_TONE[tone])}>
      {dot && <span className={cn('h-1.5 w-1.5 rounded-full', tone === 'danger' ? 'bg-danger' : 'bg-warning')} aria-hidden="true" />}
      {children}
    </span>
  );
}

// StateDot is a running/not-running value: a coloured dot plus the word, so the
// state does not depend on colour alone.
// A stale value (agent offline) is greyed: it is what the agent said last,
// not what the host does now.
function StateDot({ tone, label, stale }: { tone: 'ok' | 'warning' | 'danger'; label: string; stale?: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={cn('h-1.5 w-1.5 rounded-full', stale ? 'bg-fg-faint' : TONE_DOT[tone])} aria-hidden="true" />
      <span className={stale ? 'text-fg-muted' : tone === 'danger' ? 'text-danger-fg' : tone === 'warning' ? 'text-warning-fg' : 'text-fg'}>{label}</span>
    </span>
  );
}

// CopyId keeps the long agent id out of sight: a copy button, the id in its tooltip.
function CopyId({ id }: { id: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={async () => { if (await copyText(id)) { setCopied(true); setTimeout(() => setCopied(false), 1500); } }}
      title={id}
      className="inline-flex min-h-8 items-center gap-1.5 rounded-md text-xs font-medium text-fg-muted hover:text-fg"
    >
      {copied ? <Check className="h-3.5 w-3.5 text-success-fg" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
      {copied ? t('common.copied') : t('agents.copyId')}
    </button>
  );
}

// InfoTip is a "?" that shows a sentence on hover, focus or tap: help text that
// would otherwise sit permanently under a control.
function InfoTip({ text, label }: { text: string; label: string }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent ? e.key === 'Escape' : !ref.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', close); };
  }, [open]);
  return (
    <span ref={ref} className="relative inline-flex" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button
        type="button"
        aria-label={t('help.whatIs', { term: label })}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        className="inline-flex h-8 w-6 items-center justify-center rounded text-xs font-semibold text-fg-faint hover:text-fg"
      >
        <span className="flex h-4 w-4 items-center justify-center rounded-full border border-current">?</span>
      </button>
      {open && (
        <span role="tooltip" className="absolute left-1/2 top-full z-20 mt-1 w-64 -translate-x-1/2 rounded-lg border border-border bg-surface px-3 py-2 text-xs leading-relaxed text-fg shadow-card">
          {text}
        </span>
      )}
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
          <CommandBlock text={agentCheckCommands(agent)} label={t('agents.offline.check')} />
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

// ProxyProblemCallout explains a connected agent whose local proxy fails: in
// plain words, with the host command that finds the cause (who holds the port)
// and the logs. The agent's raw message stays one click away.
function ProxyProblemCallout({ agent, down, domainCount, onRestarted }: { agent: Agent; down: boolean; domainCount: number; onRestarted: () => unknown }) {
  const { t } = useTranslation();
  const toast = useToast();
  const [restarting, setRestarting] = useState(false);
  const startFollowUp = useFollowUp();
  const downNow = useLatest(down);
  const info = agentErrorInfo(agent.last_error);
  const retry = agent.proxy_retry ?? null;
  const ports = info.kind === 'port_in_use' || info.kind === 'port_denied' ? info.ports : [];
  const portInUse = info.kind === 'port_in_use';
  const body = portInUse ? t('agents.proxyErr.portInUse', { ports: ports.map((p) => ':' + p).join(', ') })
    : info.kind === 'port_denied' ? t('agents.proxyErr.portDenied', { ports: ports.map((p) => ':' + p).join(', ') })
      : info.kind === 'caddy_missing' ? t('agents.proxyErr.caddyMissing')
        : info.kind === 'caddy_start' ? t('agents.proxyErr.caddyStart')
          : agent.last_error || '';
  // Only an agent that announced it acts on the request gets the button.
  const canRestart = down && agent.status === 'adopted' && !!agent.features?.includes('proxy_restart');

  async function restartProxy() {
    setRestarting(true);
    try {
      await api.restartAgentProxy(agent.id);
      toast.success(t('agents.proxyErr.restartRequested', { name: agent.name }));
      // The agent reports the outcome with its next heartbeat, a moment later.
      startFollowUp(`proxy-restart-${agent.id}`, onRestarted, { settled: () => !downNow.current });
    } catch (err) {
      const reason = err instanceof ApiError && err.status === 409 ? (err.data as { reason?: string } | undefined)?.reason : undefined;
      toast.error(reason === 'unsupported' ? t('agents.proxyErr.restartUnsupported')
        : reason === 'agent_disconnected' ? t('agents.proxyErr.restartDisconnected')
          : errMessage(err, t('agents.proxyErr.restartFailed')));
    } finally {
      setRestarting(false);
    }
  }

  const disclosure = 'flex min-h-8 cursor-pointer list-none items-center gap-1 text-sm font-medium [&::-webkit-details-marker]:hidden';
  const chevron = <ChevronRight className="h-3.5 w-3.5 transition-transform group-open:rotate-90" aria-hidden="true" />;
  return (
    <div className="mt-4">
      <Callout tone="danger" title={down ? t('agents.proxyErr.title') : t('agents.agentError')}>
        {down && domainCount > 0 && <p>{t('agents.proxyErr.domains', { count: domainCount })}</p>}
        {body && <p className={down && domainCount > 0 ? 'mt-1' : undefined}>{body}</p>}
        {down && retry && <RetryLine retry={retry} />}
        {canRestart && (
          <div className="mt-3">
            <Button variant="secondary" size="sm" loading={restarting} onClick={restartProxy}>
              {!restarting && <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />}{t('agents.proxyErr.restartProxy')}
            </Button>
          </div>
        )}
        {/* Without a known cause, the log is the first place to look, before any command. */}
        {down && !portInUse && (
          <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">
            {/* "Caddy could not start" already points at the log. */}
            {info.kind !== 'caddy_start' && <span className="text-sm">{t('agents.proxyErr.seeLog')}</span>}
            <LogLinks agent={agent} className="inline-flex flex-wrap gap-2" />
          </div>
        )}
        {/* While the agent retries on its own (or can be told to), the host commands are the fallback, folded away. */}
        {(portInUse || down) && (retry || canRestart ? (
          <details className="group mt-3">
            <summary className={disclosure}>{chevron}{t('agents.proxyErr.fixByHand')}</summary>
            <HostCommands agent={agent} ports={ports} portInUse={portInUse} down={down} />
          </details>
        ) : (
          <HostCommands agent={agent} ports={ports} portInUse={portInUse} down={down} />
        ))}
        {info.kind !== 'unknown' && agent.last_error && (
          <details className="group mt-1">
            <summary className={disclosure}>{chevron}{t('agents.proxyErr.raw')}</summary>
            <p className="mt-1 break-words font-mono text-xs">{agent.last_error}</p>
          </details>
        )}
        {(!down || portInUse) && <LogLinks agent={agent} className="mt-3 flex flex-wrap gap-2" />}
      </Callout>
    </div>
  );
}

// HostCommands are the SSH way back: who holds the port, then restart the
// agent. "Then" only where a step comes before it. An agent that did not report
// its instance gets the list of services, not the default agent's restart.
function HostCommands({ agent, ports, portInUse, down }: { agent: Agent; ports: number[]; portInUse: boolean; down: boolean }) {
  const { t } = useTranslation();
  const restartLabel = agentHostInstance(agent) === undefined ? 'agents.proxyErr.restartUnknown'
    : portInUse ? 'agents.proxyErr.thenRestart' : 'agents.proxyErr.restart';
  return (
    <>
      {portInUse && (
        <div className="mt-3"><CommandBlock text={portCheckCommand(ports)} label={t('agents.proxyErr.whoHoldsPort')} /></div>
      )}
      {down && (
        <div className="mt-3"><CommandBlock text={agentRestartCommand(agent)} label={t(restartLabel)} /></div>
      )}
    </>
  );
}

/** Outdated agents the rollout leaves alone: they are upgraded on their host. Opens the filtered list. */
function OutdatedOnHost({ count, onShow }: { count: number; onShow: () => void }) {
  const { t } = useTranslation();
  return (
    <button type="button" onClick={onShow} className="text-sm text-fg-muted underline decoration-border-strong underline-offset-2 hover:text-fg">
      {t('agents.outdatedOnHost', { count })}
    </button>
  );
}

// RetryLine: the agent starts its proxy again by itself. "Retrying · attempt 3 · next in 20 s", ticking down.
function RetryLine({ retry }: { retry: NonNullable<Agent['proxy_retry']> }) {
  const { t } = useTranslation();
  useTick(1000);
  const next = secondsUntil(retry.next_at);
  return (
    <p className="mt-2 flex items-center gap-1.5 text-sm font-medium" role="status">
      <RotateCw className="h-3.5 w-3.5 flex-shrink-0 animate-spin [animation-duration:3s]" aria-hidden="true" />
      {[
        t('agents.proxyErr.retrying'),
        t('agents.proxyErr.attempt', { n: retry.attempts }),
        next !== null && (next > 0 ? t('agents.proxyErr.nextIn', { seconds: next }) : t('agents.proxyErr.nextNow')),
      ].filter(Boolean).join(' · ')}
    </p>
  );
}

// DeleteAgentDialog confirms the whole removal in one step: how many servers
// and domains go with the agent (named), and what to do on the host
// afterwards.
function DeleteAgentDialog({ agent, servers, domains, loading, onClose, onConfirm }: {
  agent: Agent | null;
  servers?: Server[];
  domains: string[];
  loading: boolean;
  onClose: () => void;
  onConfirm: () => void;
}) {
  const { t } = useTranslation();
  const [typed, setTyped] = useState('');
  const agentId = agent?.id;
  useEffect(() => { setTyped(''); }, [agentId]);
  const counted = servers !== undefined || agent?.status === 'pending';
  const nServers = servers?.length ?? 0;
  const confirmed = !!agent && typed.trim() === agent.name;
  return (
    <Modal
      open={agent !== null}
      onClose={onClose}
      title={agent ? t('agents.delete.title', { name: agent.name }) : ''}
      footer={agent && (
        <>
          <Button variant="secondary" onClick={onClose} disabled={loading}>{t('common.cancel')}</Button>
          <Button variant="danger" onClick={onConfirm} loading={loading} disabled={!confirmed || !counted}>{t('common.delete')}</Button>
        </>
      )}
    >
      {agent && (
        <div className="space-y-4 text-sm">
          {!counted ? (
            <p className="text-fg-muted">{t('common.loading')}</p>
          ) : nServers === 0 && domains.length === 0 ? (
            <p className="text-fg">{t('agents.delete.nothingElse')}</p>
          ) : (
            <div>
              <p className="text-fg">{t('agents.delete.alsoRemoves', { servers: t('agents.delete.servers', { count: nServers }), domains: t('agents.delete.domains', { count: domains.length }) })}</p>
              {domains.length > 0 && (
                <ul className="mt-2 max-h-40 overflow-y-auto rounded-lg border border-border px-3 py-2 font-mono text-xs text-fg-muted">
                  {domains.map((d) => <li key={d} className="truncate">{d}</li>)}
                </ul>
              )}
            </div>
          )}
          <AgentRemoval agent={agent} />
          <Field label={t('agents.delete.typeName', { name: agent.name })} htmlFor="delete-agent-name">
            <Input id="delete-agent-name" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
          </Field>
        </div>
      )}
    </Modal>
  );
}

// DetectedProxy renders the agent's read-only Phase-0 detection: which proxy is
// installed on the host, its version, the discovered paths, and any bind
// conflict on :80/:443. Phase 0 manages nothing — this is purely informational.
// A built-in agent with nothing detected has nothing to show here.
function DetectedProxy({ agent }: { agent: Agent }) {
  const { t } = useTranslation();
  const d = agent.proxy_detection;
  const [setupOpen, setSetupOpen] = useState(false);
  // Path of the log currently being tailed on-demand (§15); null = no viewer open.
  const [tailPath, setTailPath] = useState<string | null>(null);

  const conflicts = d?.port_conflicts ?? [];
  const detected = !!(d && d.installed && d.kind);
  // Once the agent has switched to existing mode (§19), it deliberately manages
  // the host proxy and the bundled Caddy is stopped — so a :80/:443 "bind
  // conflict" is the expected steady state, not an error, and the "switch to
  // existing" CTA is already done. Suppress both and confirm the active mode.
  const isExisting = agent.proxy_mode === 'existing';
  // Built-in mode finds its own bundled Caddy; that is not a second proxy.
  const ownCaddy = !isExisting && d?.kind === 'caddy';
  if (!isExisting && (!detected || ownCaddy) && conflicts.length === 0) return null;

  // Compose a one-line summary like "nginx 1.24 at /etc/nginx".
  const summary = () => {
    if (!d || !d.installed || !d.kind) return null;
    const name = d.version ? `${d.kind} ${d.version}` : d.kind;
    return d.config_dir ? t('agents.proxyAt', { name, dir: d.config_dir }) : name;
  };
  // The agent's own log files have their own buttons; list only the proxy's.
  const hostLogs = (d?.log_paths ?? []).filter((p) => !isOwnAgentLog(p));
  const offline = agent.status === 'offline';

  return (
    <section className="mt-6 border-t border-border pt-6">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <h3 className="flex items-center gap-1.5 text-base font-semibold text-fg">
          {t('agents.detectedProxy')} <HelpTip term="proxy-detection" />
        </h3>
        {agent.proxy_detected_at && (
          <span className="text-xs text-fg-muted">
            {offline ? t('agents.detectedLastReported', { when: seen(agent.proxy_detected_at) }) : t('agents.detectedAt', { when: seen(agent.proxy_detected_at) })}
          </span>
        )}
      </div>

      {!d ? (
        <p className="mt-2 text-sm text-fg-muted">{t('agents.detectPending')}</p>
      ) : !detected ? (
        <p className="mt-2 text-sm text-fg-muted">{t('agents.noProxyDetected')}</p>
      ) : (
        <div className="mt-3 space-y-3">
          <p className="text-sm font-medium text-fg">{summary()}</p>
          <dl className="space-y-2 text-sm">
            <Row label={t('agents.proxyKind')} value={d.kind} />
            {d.version && <Row label={t('agents.proxyVersion')} value={d.version} />}
            {d.binary_path && <Row label={t('agents.proxyBinary')} value={<span className="font-mono text-xs">{d.binary_path}</span>} />}
            {d.config_dir && <Row label={t('agents.proxyConfigDir')} value={<span className="font-mono text-xs">{d.config_dir}</span>} />}
            {hostLogs.length > 0 && (
              <Row
                label={t('agents.proxyLogPaths')}
                value={
                  <span className="font-mono text-xs">
                    {hostLogs.map((p) => (
                      <span key={p} className="flex items-center gap-2">
                        <span className="truncate">{p}</span>
                        {agent.status === 'adopted' && (
                          <button
                            type="button"
                            onClick={() => setTailPath(p)}
                            className="shrink-0 font-sans font-medium text-accent underline underline-offset-2 hover:text-accent-hover"
                          >
                            {t('logtail.tailAction')}
                          </button>
                        )}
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
        <LogTailViewer agentId={agent.id} path={tailPath} open={!!tailPath} onClose={() => setTailPath(null)} title={`${t('logtail.proxyLog')} · ${agent.name}`} />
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

/**
 * An agent's public addresses on one line (wrapping on narrow screens). An
 * address whose DNS record existed before and is only used by NurProxy says so
 * on hover; that is a detail, not a state.
 */
function AgentIps({ agent }: { agent: Agent }) {
  const { t } = useTranslation();
  const ips = [
    { ip: agent.public_ip, adopted: !!agent.dns_record_id && agent.dns_record_owned === false, type: 'A', published: anchorFamilies(agent) !== 'v6' },
    { ip: agent.public_ip6, adopted: !!agent.dns_record_id6 && agent.dns_record_owned6 === false, type: 'AAAA', published: anchorFamilies(agent) !== 'v4' },
  ].filter((x) => !!x.ip);
  if (ips.length === 0) return <>—</>;
  return (
    <span className="flex flex-wrap gap-x-3 gap-y-0.5 whitespace-normal font-mono text-xs">
      {ips.map((x) => (
        <span key={x.type} title={!x.published ? t('anchorFamilies.notPublished', { type: x.type }) : x.adopted ? t('agents.ip6.adopted', { type: x.type }) : undefined}
          className={cn('break-all', x.adopted && 'underline decoration-dotted underline-offset-2', !x.published && 'text-fg-faint line-through')}>
          {x.ip}
          {x.adopted && <span className="sr-only"> ({t('agents.ip6.adopted', { type: x.type })})</span>}
          {!x.published && <span className="sr-only"> ({t('anchorFamilies.notPublished', { type: x.type })})</span>}
        </span>
      ))}
    </span>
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
