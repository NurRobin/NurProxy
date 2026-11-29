import { useState, useCallback, useEffect, useRef } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import i18n from '../lib/i18n';
import { usePolling } from '../lib/usePolling';
import { useTranslation } from 'react-i18next';
import { ArrowDown, ArrowUp, ArrowUpDown, Pencil, Plus, Search, Trash2, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { proxyConfigChanges, wildcardEligible, pathRouteEdit, type PathRouteEdit } from '../lib/proxy-config';
import type { Domain, Agent, Server, Zone, Provider, ProxyCapabilities, DNSTakeoverPlan } from '../lib/types';
import { formatRelativeTime, domainFqdn } from '../lib/utils';
import { cn } from '../lib/cn';
import StatusBadge from '../components/StatusBadge';
import Modal from '../components/Modal';
import ConfirmDialog from '../components/ConfirmDialog';
import EmptyState from '../components/EmptyState';
import Button from '../components/Button';
import Callout from '../components/Callout';
import DiskCertificates from '../components/DiskCertificates';
import HelpTip from '../components/HelpTip';
import DomainFailoverPanel from '../components/DomainFailoverPanel';
import { Field, Input, Select, Textarea, Checkbox } from '../components/Field';
import { useToast, errMessage } from '../components/toast-context';
import { useUndoableDelete } from '../lib/undo';

function seen(date?: string) {
  return date ? formatRelativeTime(date) : i18n.t('time.never');
}

// A stored server address may already carry a port ("10.0.0.5:8080",
// "[::1]:8080"). The domain's port is only appended to a bare host, so the
// target never shows a doubled port.
function addressHasPort(addr: string): boolean {
  const a = addr.trim();
  if (/^\[.+\]:\d+$/.test(a)) return true;
  const i = a.lastIndexOf(':');
  return i > 0 && /^\d+$/.test(a.slice(i + 1)) && !a.slice(0, i).includes(':');
}

function targetAddress(address: string, port: number): string {
  if (!port || addressHasPort(address)) return address;
  // A bare IPv6 address needs brackets before a port can follow.
  const host = address.includes(':') && !address.startsWith('[') ? `[${address}]` : address;
  return `${host}:${port}`;
}

interface ServerWithAgent extends Server {
  agentName: string;
}

// "app · edge1 (10.0.0.5)": several agents often have a server with the same
// name, so the closed select must name the agent too.
function serverLabel(s: ServerWithAgent): string {
  return `${s.name} · ${s.agentName} (${s.address})`;
}

function validPort(text: string): boolean {
  const n = Number(text);
  return Number.isInteger(n) && n >= 1 && n <= 65535 && String(n) === text.trim();
}

type EditTab = 'general' | 'headers' | 'routes' | 'failover' | 'advanced';
type FormTab = 'general' | 'headers' | 'routes';
type ProxiedChoice = 'keep' | 'on' | 'off';

function proxiedChoice(p: boolean | null | undefined): ProxiedChoice {
  if (p === true) return 'on';
  if (p === false) return 'off';
  return 'keep';
}

function proxiedValue(c: ProxiedChoice): boolean | null {
  if (c === 'on') return true;
  if (c === 'off') return false;
  return null;
}

interface EditForm {
  serverId: string;
  port: string;
  /** "" is plain http (the default), "https" talks TLS to the upstream. */
  scheme: string;
  websocket: boolean;
  forceHttps: boolean;
  maxBody: string;
  proxied: ProxiedChoice;
  accessLog: string;
  errorLogLevel: string;
  wildcard: boolean;
  headers: Array<{ key: string; value: string }>;
  routes: PathRouteEdit[];
}

// One comparable fingerprint per form tab, used to tell which tabs hold
// unsaved edits.
function formFingerprint(f: EditForm): Record<FormTab, string> {
  return {
    general: JSON.stringify([f.serverId, f.port, f.scheme, f.websocket, f.forceHttps, f.maxBody, f.proxied, f.accessLog, f.errorLogLevel, f.wildcard]),
    headers: JSON.stringify(f.headers),
    routes: JSON.stringify(f.routes),
  };
}

const FORM_TABS: FormTab[] = ['general', 'headers', 'routes'];
const STATUS_FILTERS = ['all', 'active', 'degraded', 'pending', 'error', 'deleting'];
type SortKey = 'name' | 'status' | 'agent' | 'synced';
const SORT_KEYS: SortKey[] = ['name', 'status', 'agent', 'synced'];
// Status sort puts what needs attention first.
const STATUS_RANK: Record<string, number> = { error: 0, offline: 1, degraded: 2, pending: 3, deleting: 4, active: 5 };
// How many names the bulk-delete confirmation lists before "and N more".
const BULK_NAMES_SHOWN = 8;
// Mirrors proxymodel.ErrorLogLevels, most to least verbose.
const ERROR_LOG_LEVELS = ['info', 'notice', 'warn', 'error', 'crit', 'alert', 'emerg'];

export default function Domains() {
  const { t } = useTranslation();
  const toast = useToast();
  const [domains, setDomains] = useState<Domain[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [acmeConfigured, setAcmeConfigured] = useState(true);
  const [allServers, setAllServers] = useState<ServerWithAgent[]>([]);
  const [loading, setLoading] = useState(true);
  // R3: a failed first load shows an error card, never the first-run empty
  // state; a failed refresh keeps the last data and marks it stale.
  const [loadError, setLoadError] = useState('');
  const [stale, setStale] = useState(false);
  const [lastOkAt, setLastOkAt] = useState<string | null>(null);
  const hasData = useRef(false);

  // Status, server and search live in the URL so links from other pages
  // (/domains?status=error, ?server=<id>, ?q=app) land on a filtered list.
  const [searchParams, setSearchParams] = useSearchParams();
  const statusParam = searchParams.get('status') ?? 'all';
  const statusFilter = STATUS_FILTERS.includes(statusParam) ? statusParam : 'all';
  const wantNew = searchParams.get('new') === '1';
  const wantEdit = searchParams.get('edit');
  // While ?new=1 is pending, ?server= prefills the create form instead of filtering.
  const serverFilter = wantNew ? '' : searchParams.get('server') ?? '';
  // The search box keeps its own state (the URL lags behind fast typing) and
  // mirrors it into ?q= so the filtered view can be linked and survives reload.
  const [query, setQuery] = useState(() => searchParams.get('q') ?? '');
  const setParam = useCallback((key: string, value: string) => {
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      if (value) next.set(key, value); else next.delete(key);
      return next;
    }, { replace: true });
  }, [setSearchParams]);
  useEffect(() => {
    const id = window.setTimeout(() => setParam('q', query.trim()), 250);
    return () => window.clearTimeout(id);
  }, [query, setParam]);
  const setStatusFilter = (s: string) => setParam('status', s === 'all' ? '' : s);
  const [agentFilter, setAgentFilter] = useState('all');
  const [sort, setSort] = useState<{ key: SortKey; dir: 'asc' | 'desc' }>({ key: 'name', dir: 'asc' });

  // Create
  const [showCreate, setShowCreate] = useState(false);
  const [createSub, setCreateSub] = useState('');
  const [createZone, setCreateZone] = useState('');
  const [createServer, setCreateServer] = useState('');
  const [createPort, setCreatePort] = useState('80');
  const [createWebsocket, setCreateWebsocket] = useState(false);
  const [createForceHttps, setCreateForceHttps] = useState(true);
  const [createCertOnly, setCreateCertOnly] = useState(false);
  const [createProxied, setCreateProxied] = useState<ProxiedChoice>('keep');
  const [createWildcard, setCreateWildcard] = useState(false);
  const [createLoading, setCreateLoading] = useState(false);
  const [createError, setCreateError] = useState('');

  // Post-save ACK refetch timer — cleared on unmount and before rescheduling
  // so a navigation away (or a second save) doesn't fire a stale refetch
  // against an unmounted component.
  const ackRefetchTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(ackRefetchTimer.current), []);

  // Domains inside their undo window. The poll keeps them out of the list so a
  // refetch does not bring a row back that the user just deleted.
  const pendingDeletes = useRef(new Set<number>());

  // Detail / edit
  const [detailDomain, setDetailDomain] = useState<Domain | null>(null);
  const [editTab, setEditTab] = useState<EditTab>('general');
  const [editWebsocket, setEditWebsocket] = useState(false);
  const [editForceHttps, setEditForceHttps] = useState(true);
  const [editMaxBody, setEditMaxBody] = useState('');
  const [editProxied, setEditProxied] = useState<ProxiedChoice>('keep');
  const [editAccessLog, setEditAccessLog] = useState('');
  const [editErrorLogLevel, setEditErrorLogLevel] = useState('');
  const [editWildcard, setEditWildcard] = useState(false);
  const [editHeaders, setEditHeaders] = useState<Array<{ key: string; value: string }>>([]);
  const [editRoutes, setEditRoutes] = useState<PathRouteEdit[]>([]);
  const [editServer, setEditServer] = useState('');
  const [editPort, setEditPort] = useState('');
  const [editScheme, setEditScheme] = useState('');
  const [editBaseline, setEditBaseline] = useState<Record<FormTab, string> | null>(null);
  const [editRawConfig, setEditRawConfig] = useState('');
  // The raw config as loaded, or null until the Advanced tab has loaded it.
  const [rawBaseline, setRawBaseline] = useState<string | null>(null);
  const [failoverDirty, setFailoverDirty] = useState(false);
  const [discardConfirm, setDiscardConfirm] = useState(false);
  const [resetConfirm, setResetConfirm] = useState(false);
  // Guards the async manual-config probe against a dialog reopened for another domain.
  const openDomainId = useRef<number | null>(null);
  const [editConfigBackend, setEditConfigBackend] = useState('caddy');
  const [configManual, setConfigManual] = useState(false);
  const [advancedError, setAdvancedError] = useState('');
  const [editLoading, setEditLoading] = useState(false);
  const [takeoverPlan, setTakeoverPlan] = useState<DNSTakeoverPlan | null>(null);
  const [takeoverLoading, setTakeoverLoading] = useState(false);
  const [takeoverError, setTakeoverError] = useState('');

  const undoableDelete = useUndoableDelete();
  const [deleteTarget, setDeleteTarget] = useState<Domain | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [bulkConfirm, setBulkConfirm] = useState(false);

  const fetchData = useCallback(async () => {
    try {
      const [d, a, z, s, p] = await Promise.all([api.listDomains(), api.listAgents(), api.listAllZones(), api.getSettings(), api.listProviders()]);
      setDomains(d.filter((x) => !pendingDeletes.current.has(x.id)));
      setAgents(a); setZones(z); setProviders(p);
      setAcmeConfigured(!!s.find((st) => st.key === 'acme_email')?.value?.trim());
      const adopted = a.filter((ag) => ag.status === 'adopted' || ag.status === 'offline');
      const serverResults = await Promise.all(
        adopted.map(async (ag) => {
          try {
            const srvs = await api.listServers(ag.id);
            return srvs.map((s) => ({ ...s, agentName: ag.name }));
          } catch { return [] as ServerWithAgent[]; }
        }),
      );
      setAllServers(serverResults.flat());
      hasData.current = true;
      setLoadError('');
      setStale(false);
      setLastOkAt(new Date().toISOString());
    } catch (err) {
      // No toast per failed poll: the page itself says what is wrong.
      if (hasData.current) setStale(true);
      // A network failure says nothing beyond the card's title; an API error
      // carries the server's reason.
      else setLoadError(err instanceof ApiError ? errMessage(err, t('domains.loadFailed')) : t('domains.unreachableBody'));
    } finally {
      setLoading(false);
    }
  }, [t]);

  // Poll instead of fetching once: domain status flips out-of-band (agent
  // apply-ACKs, DNS reconciliation, TLS issuance) and the table should reflect
  // that without a reload. Pauses while the tab is hidden.
  usePolling(fetchData, 10000);

  const getZoneName = (zoneId: string) => zones.find((z) => z.id === zoneId)?.name ?? '';
  const getServerInfo = (serverId: string) => allServers.find((s) => s.id === serverId);
  const fqdnOf = (d: Domain) => domainFqdn(d.subdomain, getZoneName(d.zone_id));
  // The proxy setting only means something on Cloudflare zones (#126).
  const zoneSupportsProxy = (zoneId: string) => {
    const zone = zones.find((z) => z.id === zoneId);
    return !!zone && !!providers.find((p) => p.id === zone.provider_id)?.supports_proxied;
  };

  // Resolve the agent that will serve a domain (via its server) so the edit form
  // can grey out options the agent's selected backend can't honor (§8). Returns
  // undefined when the agent is unknown or hasn't reported its capability matrix
  // yet — in which case every option stays enabled (no false negatives).
  const getAgentForDomain = (d: Domain): Agent | undefined => {
    const srv = getServerInfo(d.server_id);
    if (!srv) return undefined;
    return agents.find((a) => a.id === srv.agent_id);
  };
  // detailDomain is a snapshot captured when the modal opened; re-derive the
  // displayed domain from the freshly polled list by id so status/error_msg
  // updates show up while the modal is open.
  const liveDomain = detailDomain ? domains.find((d) => d.id === detailDomain.id) ?? detailDomain : null;
  const detailAgent = liveDomain ? getAgentForDomain(liveDomain) : undefined;
  // The server picked in the Target block, when it belongs to another agent:
  // saving then moves the domain (DNS, certificate and route follow).
  const editServerInfo = editServer ? getServerInfo(editServer) : undefined;
  const moveTarget = editServerInfo && detailAgent && editServerInfo.agent_id !== detailAgent.id ? editServerInfo : undefined;
  const caps = detailAgent?.proxy_capabilities;
  // A capability is "supported" unless the agent reported it false. With no
  // reported matrix we leave everything enabled.
  const supports = (key: keyof ProxyCapabilities) => !caps || caps[key];
  // Without a detected proxy kind the messages fall back to a wording that
  // does not name the backend.
  const backendKind = detailAgent?.proxy_detection?.kind ?? '';
  const backendMsg = (key: string) =>
    backendKind ? t(`domains.${key}`, { backend: backendKind }) : t(`domains.${key}Generic`);
  const unsupportedHint = (key: keyof ProxyCapabilities) =>
    supports(key) ? undefined : backendMsg('capUnsupported');
  // Path routes are proxied by the domain's agent, so only its servers qualify.
  const routeServers = detailAgent ? allServers.filter((s) => s.agent_id === detailAgent.id) : allServers;
  const updateRoute = (i: number, patch: Partial<PathRouteEdit>) =>
    setEditRoutes(editRoutes.map((r, j) => (j === i ? { ...r, ...patch } : r)));

  // Per-row values shared by the table (sm and up), the card list (phones),
  // search and sorting.
  const rowInfo = (d: Domain) => {
    const zone = getZoneName(d.zone_id);
    const srv = getServerInfo(d.server_id);
    // With failover backups the record may point at another agent than the
    // primary's (#74).
    const activeSrv = d.active_server_id ? getServerInfo(d.active_server_id) : srv;
    const onBackup = !!d.active_server_id && d.active_server_id !== d.server_id;
    const backupCount = d.backup_server_ids?.length ?? 0;
    const servingAgent = agents.find((a) => a.id === (activeSrv ?? srv)?.agent_id);
    let target: string;
    if (d.cert_only) target = t('domains.modeCertOnly');
    else if (srv) target = targetAddress(srv.address, d.port);
    else target = d.port ? `:${d.port}` : '—';
    if (!d.cert_only && d.proxy_config?.upstream_scheme === 'https') target = `https://${target}`;
    return {
      fqdn: zone ? domainFqdn(d.subdomain, zone) : d.subdomain,
      target,
      targetTitle: srv ? `${srv.name} (${srv.agentName})` : undefined,
      serverName: srv?.name ?? '',
      agentName: activeSrv?.agentName ?? srv?.agentName ?? '—',
      // The record points at an agent that is not connected: the domain is
      // most likely unreachable, whatever its last reported status says.
      agentOffline: servingAgent?.status === 'offline' && d.status !== 'deleting',
      onBackup,
      backupCount,
    };
  };
  type RowInfo = ReturnType<typeof rowInfo>;
  const infoById = new Map(domains.map((d) => [d.id, rowInfo(d)] as const));
  const infoOf = (d: Domain): RowInfo => infoById.get(d.id) ?? rowInfo(d);

  const needle = query.trim().toLowerCase();
  const scoped = domains.filter((d) => {
    if (serverFilter && d.server_id !== serverFilter) return false;
    if (agentFilter !== 'all') {
      const srv = getServerInfo(d.server_id);
      if (!srv || srv.agent_id !== agentFilter) return false;
    }
    if (!needle) return true;
    const info = infoOf(d);
    return [info.fqdn, info.target, info.serverName, info.agentName].some((v) => v.toLowerCase().includes(needle));
  });
  const statusCount = (s: string) => (s === 'all' ? scoped.length : scoped.filter((d) => d.status === s).length);
  const statusRank = (d: Domain) => (infoOf(d).agentOffline ? STATUS_RANK.offline : STATUS_RANK[d.status] ?? 9);
  const compare = (a: Domain, b: Domain): number => {
    const byName = infoOf(a).fqdn.localeCompare(infoOf(b).fqdn);
    switch (sort.key) {
      case 'status': return statusRank(a) - statusRank(b) || byName;
      case 'agent': return infoOf(a).agentName.localeCompare(infoOf(b).agentName) || byName;
      case 'synced': {
        const ta = a.last_synced ? Date.parse(a.last_synced) : 0;
        const tb = b.last_synced ? Date.parse(b.last_synced) : 0;
        return ta - tb || byName;
      }
      default: return byName;
    }
  };
  const filtered = scoped
    .filter((d) => statusFilter === 'all' || d.status === statusFilter)
    .sort((a, b) => (sort.dir === 'asc' ? compare(a, b) : compare(b, a)));
  const filtersActive = statusFilter !== 'all' || agentFilter !== 'all' || !!serverFilter || !!needle;
  const clearFilters = () => {
    setAgentFilter('all');
    setQuery('');
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      ['status', 'server', 'q'].forEach((k) => next.delete(k));
      return next;
    }, { replace: true });
  };

  // A selection only ever covers rows the user can see: rows hidden by a
  // filter or search drop out of it, so a bulk delete cannot hit them.
  const visibleKey = filtered.map((d) => d.id).join(',');
  useEffect(() => {
    const visible = new Set(visibleKey ? visibleKey.split(',').map(Number) : []);
    setSelected((prev) => {
      if ([...prev].every((id) => visible.has(id))) return prev;
      return new Set([...prev].filter((id) => visible.has(id)));
    });
  }, [visibleKey]);
  const selectedRows = filtered.filter((d) => selected.has(d.id));

  // "/" focuses the search box, as on GitHub and most list views.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
      const el = e.target as HTMLElement | null;
      if (el?.closest('input, textarea, select, [contenteditable="true"]')) return;
      if (document.querySelector('[role="dialog"]')) return;
      e.preventDefault();
      document.getElementById('domain-search')?.focus();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);

  const toggleSort = (key: SortKey) =>
    setSort((s) => (s.key === key ? { key, dir: s.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: 'asc' }));

  function resetCreate() {
    setCreateSub(''); setCreateZone(''); setCreateServer(''); setCreatePort('80');
    setCreateWebsocket(false); setCreateForceHttps(true); setCreateCertOnly(false); setCreateProxied('keep');
    setCreateWildcard(false);
  }

  function openCreate(prefill?: { server?: string; port?: string }) {
    setCreateError('');
    // With only one zone there is nothing to choose.
    if (!createZone && zones.length === 1) setCreateZone(zones[0].id);
    if (prefill?.server && allServers.some((s) => s.id === prefill.server)) setCreateServer(prefill.server);
    if (prefill?.port && validPort(prefill.port)) setCreatePort(prefill.port);
    setShowCreate(true);
  }

  async function handleCreate() {
    if (!createZone) { setCreateError(t('domains.selectDnsZone')); return; }
    setCreateLoading(true);
    setCreateError('');
    try {
      await api.createDomain({
        subdomain: createSub, zone_id: createZone, server_id: createServer,
        port: createCertOnly ? 0 : parseInt(createPort, 10),
        websocket: createWebsocket, force_https: createForceHttps, cert_only: createCertOnly,
        ...(!createCertOnly && zoneSupportsProxy(createZone) && createProxied !== 'keep'
          ? { proxied: proxiedValue(createProxied) }
          : {}),
        ...(createWildcard && wildcardEligible(createSub) ? { proxy_config: { tls_wildcard: true } } : {}),
      });
      toast.success(t('domains.created', { fqdn: domainFqdn(createSub, getZoneName(createZone)) }));
      setShowCreate(false);
      resetCreate();
      fetchData();
    } catch (err) {
      setCreateError(errMessage(err, t('domains.createFailed')));
    } finally {
      setCreateLoading(false);
    }
  }

  function openDetail(d: Domain) {
    const form: EditForm = {
      serverId: d.server_id,
      port: d.cert_only ? '' : String(d.port || ''),
      scheme: d.proxy_config?.upstream_scheme === 'https' ? 'https' : '',
      websocket: d.websocket || d.proxy_config?.websocket || false,
      forceHttps: d.force_https || d.proxy_config?.force_https || false,
      maxBody: d.proxy_config?.max_body_size ?? '',
      proxied: proxiedChoice(d.proxied),
      accessLog: d.proxy_config?.access_log ?? '',
      errorLogLevel: d.proxy_config?.error_log_level ?? '',
      wildcard: d.proxy_config?.tls_wildcard ?? false,
      headers: d.proxy_config?.custom_request_headers
        ? Object.entries(d.proxy_config.custom_request_headers).map(([key, value]) => ({ key, value }))
        : [],
      routes: (d.proxy_config?.routes ?? []).map(pathRouteEdit),
    };
    setDetailDomain(d);
    setEditTab('general');
    setEditWebsocket(form.websocket);
    setEditForceHttps(form.forceHttps);
    setEditMaxBody(form.maxBody);
    setEditProxied(form.proxied);
    setEditAccessLog(form.accessLog);
    setEditErrorLogLevel(form.errorLogLevel);
    setEditWildcard(form.wildcard);
    setEditHeaders(form.headers);
    setEditRoutes(form.routes);
    setEditServer(form.serverId);
    setEditPort(form.port);
    setEditScheme(form.scheme);
    setEditBaseline(formFingerprint(form));
    setEditRawConfig('');
    setRawBaseline(null);
    setEditConfigBackend('caddy');
    setConfigManual(d.manual_config || !!d.manual_artifact);
    setFailoverDirty(false);
    setAdvancedError('');
    setTakeoverPlan(null);
    setTakeoverError('');
    // The list flag misses some ways a domain becomes manual (accepted drift,
    // a pinned rollback); the config endpoint knows them all.
    openDomainId.current = d.id;
    api.getDomainConfig(d.id)
      .then((cfg) => { if (openDomainId.current === d.id) setConfigManual(cfg.manual); })
      .catch(() => { /* keep the list flag */ });
  }

  // Deep links: ?new=1 (optionally &server=<id>&port=<n>) opens the create
  // dialog, ?edit=<domainId> opens that domain's settings once the list has
  // loaded. The params are dropped after use so a reload or Back does not
  // reopen the dialog.
  useEffect(() => {
    if (!wantNew && wantEdit === null) return;
    if (loading) return;
    if (wantNew) {
      openCreate({ server: searchParams.get('server') ?? undefined, port: searchParams.get('port') ?? undefined });
    }
    if (wantEdit !== null) {
      const target = domains.find((d) => String(d.id) === wantEdit);
      if (target) openDetail(target);
      else toast.error(t('domains.linkNotFound'));
    }
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      next.delete('new');
      next.delete('edit');
      if (wantNew) { next.delete('server'); next.delete('port'); }
      return next;
    }, { replace: true });
    // openCreate/openDetail only read state that the deps already cover.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wantNew, wantEdit, loading, domains, setSearchParams, toast, t]);

  const currentForm = formFingerprint({
    serverId: editServer, port: editPort, scheme: editScheme,
    websocket: editWebsocket, forceHttps: editForceHttps, maxBody: editMaxBody, proxied: editProxied,
    accessLog: editAccessLog, errorLogLevel: editErrorLogLevel, wildcard: editWildcard,
    headers: editHeaders, routes: editRoutes,
  });
  const dirtyTabs = editBaseline ? FORM_TABS.filter((tab) => currentForm[tab] !== editBaseline[tab]) : [];
  const advancedDirty = rawBaseline !== null && editRawConfig !== rawBaseline;
  const unsavedLabels = [
    ...dirtyTabs,
    ...(failoverDirty ? ['failover' as const] : []),
    ...(advancedDirty ? ['advanced' as const] : []),
  ];

  function closeDetail() {
    openDomainId.current = null;
    setDiscardConfirm(false);
    setFailoverDirty(false);
    setDetailDomain(null);
  }
  // Esc, X and a backdrop click ask before throwing edits away.
  function requestCloseDetail() {
    if (unsavedLabels.length > 0) setDiscardConfirm(true);
    else closeDetail();
  }

  const tabLabel = (tab: EditTab) => {
    switch (tab) {
      case 'general': return t('domains.tabGeneral');
      case 'headers': return t('domains.tabHeaders');
      case 'routes': return t('domains.tabRoutes');
      case 'failover': return t('failover.tab');
      default: return t('domains.tabAdvanced');
    }
  };

  // The takeover deletes every record at the name, so the dashboard first
  // fetches the dry run and shows those records; only the confirm button
  // makes the destructive call.
  async function previewTakeover() {
    if (!detailDomain) return;
    setTakeoverLoading(true);
    setTakeoverError('');
    try {
      const res = await api.previewDnsTakeover(detailDomain.id);
      setTakeoverPlan(res.plan);
    } catch (err) {
      setTakeoverError(errMessage(err, t('domains.takeoverFailed')));
    } finally {
      setTakeoverLoading(false);
    }
  }

  async function confirmTakeover() {
    if (!detailDomain || !takeoverPlan) return;
    setTakeoverLoading(true);
    setTakeoverError('');
    try {
      const res = await api.dnsTakeover(detailDomain.id, takeoverPlan.delete.map((rec) => rec.id));
      toast.success(res.message);
      setTakeoverPlan(null);
      fetchData();
    } catch (err) {
      // A changed record set (409) leaves nothing changed; drop the stale
      // list so the operator previews again.
      setTakeoverPlan(null);
      setTakeoverError(errMessage(err, t('domains.takeoverFailed')));
      fetchData();
    } finally {
      setTakeoverLoading(false);
    }
  }

  function dnsOwner(d: Domain) {
    if (!d.dns_record_id) return t('domains.dnsNone');
    return d.dns_managed ? t('domains.dnsManaged') : t('domains.dnsAdopted');
  }

  async function handleSaveDetail() {
    if (!detailDomain) return;
    const certOnly = !!detailDomain.cert_only;
    if (!certOnly && !validPort(editPort)) {
      setEditTab('general');
      return;
    }
    setEditLoading(true);
    try {
      const proxiedChanged = !certOnly && zoneSupportsProxy(detailDomain.zone_id) &&
        editProxied !== proxiedChoice(detailDomain.proxied);
      const serverChanged = !!editServer && editServer !== detailDomain.server_id;
      const port = Number(editPort);
      const portChanged = !certOnly && port !== detailDomain.port;
      const schemeChanged = !certOnly && editScheme !== (detailDomain.proxy_config?.upstream_scheme === 'https' ? 'https' : '');
      const proxyConfig = {
        ...proxyConfigChanges(detailDomain.proxy_config, {
          websocket: editWebsocket, force_https: editForceHttps,
          max_body_size: editMaxBody, custom_request_headers: editHeaders,
          access_log: editAccessLog, error_log_level: editErrorLogLevel,
          routes: certOnly ? undefined : editRoutes,
          tls_wildcard: editWildcard,
        }),
        ...(schemeChanged ? { upstream_scheme: editScheme || null } : {}),
      };
      await api.updateDomain(detailDomain.id, {
        ...(serverChanged ? { server_id: editServer } : {}),
        ...(portChanged ? { port } : {}),
        ...(proxiedChanged ? { proxied: proxiedValue(editProxied) } : {}),
        websocket: editWebsocket, force_https: editForceHttps,
        proxy_config: Object.keys(proxyConfig).length > 0 ? proxyConfig : undefined,
      });
      const movedTo = serverChanged && moveTarget ? moveTarget.agentName : '';
      if (configManual) toast.push(t('domains.updatedManual'), 'info');
      else if (movedTo) toast.success(t('domains.updatedMoved', { agent: movedTo }));
      else toast.success(t('domains.updated'));
      closeDetail();
      fetchData();
    } catch (err) {
      toast.error(errMessage(err, t('domains.saveFailed')));
    } finally {
      setEditLoading(false);
    }
  }

  async function openAdvanced() {
    if (!detailDomain) return;
    setEditTab('advanced');
    setAdvancedError('');
    try {
      const cfg = await api.getDomainConfig(detailDomain.id);
      const backend = cfg.backend || 'caddy';
      setEditConfigBackend(backend);
      setConfigManual(cfg.manual);
      // Caddy config is a JSON object; nginx/apache configs are native text.
      const text = typeof cfg.config === 'string' ? cfg.config : JSON.stringify(cfg.config, null, 2);
      setEditRawConfig(text);
      setRawBaseline(text);
    } catch (err) {
      setAdvancedError(errMessage(err, t('domains.loadConfigFailed')));
    }
  }

  async function handleSaveAdvanced() {
    if (!detailDomain) return;
    let payload: unknown;
    if (editConfigBackend === 'caddy') {
      try {
        payload = JSON.parse(editRawConfig);
      } catch (e) {
        setAdvancedError(t('domains.invalidJson', { msg: e instanceof Error ? e.message : 'could not parse' }));
        return;
      }
    } else {
      // nginx/apache: the override is native config text, sent as a JSON string.
      payload = editRawConfig;
    }
    setAdvancedError('');
    setEditLoading(true);
    try {
      const domainId = detailDomain.id;
      await api.updateDomainConfig(domainId, payload);
      toast.success(t('domains.manualSaved'));
      closeDetail();
      fetchData();
      // The agent ACKs the apply asynchronously (pending → active/error), so
      // refetch once more shortly after — and surface the error if it failed.
      window.clearTimeout(ackRefetchTimer.current);
      ackRefetchTimer.current = window.setTimeout(() => {
        fetchData();
        api.getDomain(domainId)
          .then((d) => { if (d.status === 'error' && d.error_msg) toast.error(d.error_msg); })
          .catch(() => { /* the regular poll catches up */ });
      }, 3000);
    } catch (err) {
      setAdvancedError(errMessage(err, t('domains.saveConfigFailed')));
    } finally {
      setEditLoading(false);
    }
  }

  // Runs after the confirmation. The dialog stays open so the operator sees
  // the domain follow its settings again.
  async function handleResetConfig() {
    if (!detailDomain) return;
    setResetConfirm(false);
    setEditLoading(true);
    try {
      await api.resetDomainConfig(detailDomain.id);
      toast.success(t('domains.configReset'));
      setConfigManual(false);
      setRawBaseline(null);
      setEditRawConfig('');
      if (editTab === 'advanced') openAdvanced();
      fetchData();
    } catch (err) {
      const msg = errMessage(err, t('domains.resetFailed'));
      setAdvancedError(msg);
      if (editTab !== 'advanced') toast.error(msg);
    } finally {
      setEditLoading(false);
    }
  }

  // Runs after the user confirmed: the row goes away at once and the API
  // delete fires when the undo window lapses.
  function removeDomain(d: Domain) {
    const index = domains.findIndex((x) => x.id === d.id);
    pendingDeletes.current.add(d.id);
    setDomains((prev) => prev.filter((x) => x.id !== d.id));
    setSelected((prev) => { const n = new Set(prev); n.delete(d.id); return n; });
    if (detailDomain?.id === d.id) closeDetail();
    const restore = () => {
      pendingDeletes.current.delete(d.id);
      setDomains((prev) => {
        if (prev.some((x) => x.id === d.id)) return prev;
        const at = index < 0 ? prev.length : Math.min(index, prev.length);
        return [...prev.slice(0, at), d, ...prev.slice(at)];
      });
    };
    undoableDelete({
      message: t('domains.deleted', { fqdn: fqdnOf(d) }),
      doDelete: async () => {
        try { await api.deleteDomain(d.id); } finally { pendingDeletes.current.delete(d.id); }
      },
      onUndo: restore,
      failMessage: t('domains.deleteFailed'),
    });
  }

  function deleteMessage(d: Domain) {
    let msg = t('domains.deleteMsg', { fqdn: fqdnOf(d) });
    if (!d.cert_only && d.dns_record_id) {
      msg += ' ' + (d.dns_managed ? t('domains.deleteMsgDnsManaged') : t('domains.deleteMsgDnsKept'));
    }
    return msg + ' ' + t('domains.deleteUndoHint');
  }

  function toggleSelected(id: number) {
    setSelected((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  }

  // Same undo window as a single delete. All requests start at once, so a
  // page exit inside the window sends every one of them (see lib/undo).
  function handleBulkDelete() {
    const targets = selectedRows;
    setBulkConfirm(false);
    if (targets.length === 0) return;
    const ids = new Set(targets.map((d) => d.id));
    ids.forEach((id) => pendingDeletes.current.add(id));
    setDomains((prev) => prev.filter((x) => !ids.has(x.id)));
    setSelected(new Set());
    const restore = (list: Domain[]) => {
      list.forEach((d) => pendingDeletes.current.delete(d.id));
      setDomains((prev) => {
        const have = new Set(prev.map((x) => x.id));
        return [...prev, ...list.filter((d) => !have.has(d.id))];
      });
    };
    undoableDelete({
      message: t('domains.bulkDone', { count: targets.length }),
      doDelete: async () => {
        const results = await Promise.allSettled(targets.map((d) => api.deleteDomain(d.id)));
        targets.forEach((d) => pendingDeletes.current.delete(d.id));
        const failed = targets.filter((_, i) => results[i].status === 'rejected');
        if (failed.length > 0) {
          restore(failed);
          toast.error(t('domains.bulkPartial', { ok: targets.length - failed.length, fail: failed.length }));
          fetchData();
        }
      },
      onUndo: () => restore(targets),
      failMessage: t('domains.deleteFailed'),
    });
  }

  function bulkMessage(): string {
    const names = selectedRows.map((d) => infoOf(d).fqdn);
    const lines = [t('domains.bulkMsg', { count: names.length }), ''];
    lines.push(...names.slice(0, BULK_NAMES_SHOWN).map((n) => `• ${n}`));
    if (names.length > BULK_NAMES_SHOWN) lines.push(t('domains.bulkMore', { count: names.length - BULK_NAMES_SHOWN }));
    const withRecord = selectedRows.filter((d) => !d.cert_only && d.dns_record_id);
    const managed = withRecord.filter((d) => d.dns_managed).length;
    const kept = withRecord.length - managed;
    const dns = [
      managed > 0 ? t('domains.bulkDnsManaged', { count: managed }) : '',
      kept > 0 ? t('domains.bulkDnsKept', { count: kept }) : '',
    ].filter(Boolean).join(' ');
    lines.push('');
    if (dns) lines.push(dns);
    lines.push(t('domains.deleteUndoHint'));
    return lines.join('\n');
  }

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted" role="status">{t('common.loading')}</div>;

  // A domain uses central (NurProxy-issued) TLS unless it opts out via ssl_mode
  // off or a self-acme/off tls_policy — mirrors the orchestrator's
  // TLSPolicyForDomain. If any such domain exists but no ACME email is set, those
  // domains won't get HTTPS certificates, so warn and point to Settings.
  const usesCentralTLS = (d: Domain) =>
    d.ssl_mode !== 'off' &&
    d.proxy_config?.tls_policy !== 'self-acme' &&
    d.proxy_config?.tls_policy !== 'off';
  const showAcmeWarning = !acmeConfigured && domains.some(usesCentralTLS);

  const allSelected = filtered.length > 0 && filtered.every((d) => selected.has(d.id));
  const toggleAll = (on: boolean) => setSelected(on ? new Set(filtered.map((d) => d.id)) : new Set());
  const serverFilterInfo = serverFilter ? getServerInfo(serverFilter) : undefined;

  const chip = 'inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium';
  const proxiedChip = (
    <span title={t('domains.proxiedBadgeTitle')} className={cn(chip, 'bg-warning-soft text-warning-fg')}>
      {t('domains.proxiedBadge')}
    </span>
  );
  const manualChip = (
    <span title={t('domains.manualChipTitle')} className={cn(chip, 'bg-info-soft text-info-fg')}>
      {t('domains.manualChip')}
    </span>
  );
  const nameExtras = (d: Domain) => (
    <>
      {d.proxied === true && proxiedChip}
      {(d.manual_config || d.manual_artifact) && manualChip}
    </>
  );
  const agentExtras = (info: RowInfo) => (
    <>
      {info.onBackup && (
        <span title={t('failover.onBackupTitle')} className={cn(chip, 'bg-warning-soft text-warning-fg')}>
          {t('failover.onBackup')}
        </span>
      )}
      {!info.onBackup && info.backupCount > 0 && (
        <span className="text-xs text-fg-faint">{t('failover.backupCount', { count: info.backupCount })}</span>
      )}
    </>
  );
  // Status plus, for problems, the reason in one line, so an operator does not
  // have to open every red row to learn why.
  const statusCell = (d: Domain, info: RowInfo) => {
    const reason = d.status === 'error' || d.status === 'degraded' ? d.error_msg || d.dns_error : undefined;
    return (
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-1.5">
          {!(info.agentOffline && d.status === 'active') && <StatusBadge status={d.status} />}
          {info.agentOffline && (
            <span title={t('domains.agentOfflineTitle', { agent: info.agentName })} className={cn(chip, 'px-2.5 bg-danger-soft text-danger-fg')}>
              <span className="h-1.5 w-1.5 rounded-full bg-danger" aria-hidden="true" />
              {t('domains.agentOffline')}
            </span>
          )}
        </div>
        {reason && (
          <p title={reason} className={cn('mt-1 line-clamp-2 max-w-72 break-words text-xs', d.status === 'error' ? 'text-danger-fg' : 'text-warning-fg')}>
            {reason}
          </p>
        )}
      </div>
    );
  };
  const rowActions = (d: Domain, fqdn: string) => (
    <div className="flex items-center justify-end gap-1">
      <Button variant="secondary" size="sm" onClick={() => openDetail(d)} aria-label={t('domains.editAria', { fqdn })}>
        <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
        {t('domains.edit')}
      </Button>
      <span className="mx-1 h-5 w-px bg-border" aria-hidden="true" />
      <button
        type="button"
        onClick={() => setDeleteTarget(d)}
        aria-label={t('domains.deleteAria', { fqdn })}
        title={t('domains.deleteAria', { fqdn })}
        className="flex h-8 w-8 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-danger-soft hover:text-danger-fg"
      >
        <Trash2 className="h-4 w-4" aria-hidden="true" />
      </button>
    </div>
  );
  const sortHeader = (key: SortKey, label: string) => {
    const active = sort.key === key;
    const Icon = !active ? ArrowUpDown : sort.dir === 'asc' ? ArrowUp : ArrowDown;
    return (
      <th className="px-4 py-2" aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}>
        <button type="button" onClick={() => toggleSort(key)}
          className={cn('-mx-1.5 inline-flex items-center gap-1 rounded px-1.5 py-1 uppercase tracking-wide transition-colors hover:text-fg', active && 'text-fg')}>
          {label}
          <Icon className={cn('h-3.5 w-3.5', !active && 'opacity-40')} aria-hidden="true" />
        </button>
      </th>
    );
  };
  const sortLabel = (key: SortKey) => {
    switch (key) {
      case 'status': return t('domains.colStatus');
      case 'agent': return t('domains.colAgent');
      case 'synced': return t('domains.colSynced');
      default: return t('domains.colDomain');
    }
  };

  const createMissing = [
    !createSub && t('domains.subdomain'),
    !createZone && t('domains.zone'),
    !createServer && t('domains.server'),
  ].filter(Boolean) as string[];

  const formTabActive = editTab === 'general' || editTab === 'headers' || editTab === 'routes';
  const manualActive = configManual || !!liveDomain?.manual_config || !!liveDomain?.manual_artifact;
  const portInvalid = !!liveDomain && !liveDomain.cert_only && !validPort(editPort);

  // Server choices for create and the Target block, grouped by agent order.
  const serverOptions = agents
    .filter((a) => a.status !== 'pending')
    .flatMap((a) => allServers.filter((s) => s.agent_id === a.id));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('domains.title')}</h1>
          <p className="mt-1 text-sm text-fg-muted">{t('domains.subtitle')}</p>
        </div>
        <Button onClick={() => openCreate()} disabled={!!loadError && !lastOkAt}>
          <Plus className="h-4 w-4" aria-hidden="true" />
          {t('domains.newDomain')}
        </Button>
      </div>

      {loadError && !lastOkAt ? (
        <Callout tone="danger" title={t('domains.unreachableTitle')}>
          <p>{loadError}</p>
          <Button variant="secondary" size="sm" className="mt-2" onClick={() => { setLoading(true); fetchData(); }}>{t('common.retry')}</Button>
        </Callout>
      ) : (
        <>
          {stale && (
            <p className="flex flex-wrap items-center gap-x-2 text-sm text-warning-fg" role="status">
              {t('domains.stale', { time: seen(lastOkAt ?? undefined) })}
              <button type="button" onClick={fetchData} className="font-medium underline underline-offset-2 hover:no-underline">{t('common.retry')}</button>
            </p>
          )}

          {showAcmeWarning && (
            <Callout tone="warning" title={t('domains.acmeWarningTitle')}>
              <p className="max-w-prose">
                {t('domains.acmeWarningBody')}{' '}
                <Link to="/settings" className="font-semibold text-current underline underline-offset-2 hover:no-underline">{t('domains.acmeWarningLink')}</Link>
              </p>
            </Callout>
          )}

          {/* Toolbar: search, status filter, agent filter, bulk actions */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <div className="relative w-full sm:w-72">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-faint" aria-hidden="true" />
                <Input id="domain-search" type="search" value={query} controlSize="sm"
                  onChange={(e) => setQuery(e.target.value)}
                  onKeyDown={(e) => { if (e.key === 'Escape' && query) { e.preventDefault(); setQuery(''); } }}
                  placeholder={t('domains.searchPh')} aria-label={t('domains.searchLabel')} aria-keyshortcuts="/"
                  className="h-10 pl-9 pr-8 sm:h-8" />
                <kbd className="pointer-events-none absolute right-2 top-1/2 hidden -translate-y-1/2 rounded border border-border px-1.5 font-mono text-[11px] text-fg-faint sm:block" aria-hidden="true">/</kbd>
              </div>
              <Select value={agentFilter} onChange={(e) => setAgentFilter(e.target.value)} controlSize="sm"
                aria-label={t('domains.agentFilter')} className="h-10 w-auto min-w-36 sm:h-8">
                <option value="all">{t('domains.allAgents')}</option>
                {agents.filter((a) => a.status !== 'pending').map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </Select>
              <Select value={sort.key} onChange={(e) => setSort({ key: e.target.value as SortKey, dir: 'asc' })} controlSize="sm"
                aria-label={t('domains.sortBy')} className="h-10 w-auto sm:hidden">
                {SORT_KEYS.map((k) => <option key={k} value={k}>{t('domains.sortOption', { col: sortLabel(k) })}</option>)}
              </Select>
              {serverFilter && (
                <span className="inline-flex h-10 items-center gap-1 rounded-lg border border-accent bg-accent-soft pl-3 pr-1 text-sm text-fg sm:h-8">
                  {t('domains.serverFilter', { server: serverFilterInfo ? serverLabel(serverFilterInfo) : serverFilter })}
                  <button type="button" onClick={() => setParam('server', '')} aria-label={t('domains.serverFilterClear')} title={t('domains.serverFilterClear')}
                    className="flex h-7 w-7 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg">
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <div className="flex flex-wrap gap-1.5" role="group" aria-label={t('domains.colStatus')}>
                {STATUS_FILTERS.map((s) => {
                  const active = statusFilter === s;
                  const count = statusCount(s);
                  return (
                    <button key={s} type="button" onClick={() => setStatusFilter(s)} aria-pressed={active}
                      className={cn(
                        'inline-flex h-10 items-center gap-1.5 rounded-lg border px-3 text-sm font-medium transition-colors sm:h-8',
                        active
                          ? 'border-accent bg-accent-soft text-fg'
                          : 'border-border bg-surface text-fg-muted hover:bg-surface-2 hover:text-fg',
                        !active && count === 0 && s !== 'all' && 'text-fg-faint',
                      )}>
                      {s === 'all' ? t('domains.filterAll') : t('status.' + s)}
                      <span className={cn('tabular-nums text-xs', active ? 'text-fg-muted' : 'text-fg-faint')}>{count}</span>
                    </button>
                  );
                })}
              </div>
              {selectedRows.length > 0 && (
                <div className="ml-auto flex items-center gap-2">
                  <span className="text-sm text-fg-muted">{t('domains.selected', { count: selectedRows.length })}</span>
                  <Button variant="ghost" size="sm" onClick={() => setSelected(new Set())}>{t('common.clear')}</Button>
                  <Button variant="danger" size="sm" onClick={() => setBulkConfirm(true)}>
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    {t('domains.deleteSelected')}
                  </Button>
                </div>
              )}
            </div>
          </div>

          {filtered.length === 0 ? (
            <EmptyState
              title={domains.length === 0 ? t('domains.noneYet') : t('domains.noMatches')}
              description={domains.length === 0 ? t('domains.noneYetBody') : t('domains.noMatchesBody')}
              action={domains.length === 0
                ? <Button onClick={() => openCreate()}>{t('domains.createDomain')}</Button>
                : filtersActive ? <Button variant="secondary" onClick={clearFilters}>{t('domains.clearFilters')}</Button> : undefined}
            />
          ) : (
            <>
              {/* Phones: one card per domain, so status and actions stay visible. */}
              <ul className="space-y-3 sm:hidden">
                {filtered.map((d) => {
                  const info = infoOf(d);
                  const isSel = selected.has(d.id);
                  return (
                    <li key={d.id} className={cn('rounded-xl border bg-surface shadow-card', isSel ? 'border-accent' : 'border-border')}>
                      <div className="flex items-start gap-1 py-2 pl-1 pr-4">
                        <label className="flex h-10 w-10 flex-shrink-0 cursor-pointer items-center justify-center">
                          <input type="checkbox" className="block h-4 w-4" checked={isSel} onChange={() => toggleSelected(d.id)}
                            aria-label={t('domains.selectOne', { fqdn: info.fqdn })} />
                        </label>
                        <div className="min-w-0 flex-1 pt-2">
                          <div className="flex flex-wrap items-start justify-between gap-x-2 gap-y-1">
                            <button type="button" onClick={() => openDetail(d)} className="min-w-0 break-words text-left font-medium text-fg hover:underline">
                              {info.fqdn}
                            </button>
                            {statusCell(d, info)}
                          </div>
                          <p className="mt-1 break-all font-mono text-xs text-fg-muted" title={info.targetTitle}>{info.target}</p>
                          <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-fg-muted">
                            <span>{info.agentName}</span>
                            {agentExtras(info)}
                            {nameExtras(d)}
                            <span className="text-fg-faint">· {seen(d.last_synced)}</span>
                          </div>
                        </div>
                      </div>
                      <div className="border-t border-border px-4 py-2">{rowActions(d, info.fqdn)}</div>
                    </li>
                  );
                })}
              </ul>

              <div className="hidden overflow-x-auto rounded-xl border border-border bg-surface shadow-card sm:block">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-border text-xs font-semibold uppercase tracking-wide text-fg-muted">
                    <tr>
                      <th className="w-12 p-0 align-middle">
                        <label className="flex h-11 w-12 cursor-pointer items-center justify-center">
                          <input type="checkbox" className="block h-4 w-4" aria-label={t('domains.selectAll')}
                            checked={allSelected} onChange={(e) => toggleAll(e.target.checked)} />
                        </label>
                      </th>
                      {sortHeader('name', t('domains.colDomain'))}
                      <th className="px-4 py-3">{t('domains.colTarget')}</th>
                      {sortHeader('agent', t('domains.colAgent'))}
                      {sortHeader('status', t('domains.colStatus'))}
                      {sortHeader('synced', t('domains.colSynced'))}
                      <th className="px-4 py-3"><span className="sr-only">{t('domains.colActions')}</span></th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {filtered.map((d) => {
                      const info = infoOf(d);
                      const isSel = selected.has(d.id);
                      return (
                        <tr key={d.id} className={cn('transition-colors', isSel ? 'bg-accent-soft/50' : 'hover:bg-surface-2')}>
                          <td className="p-0 align-middle">
                            <label className="flex h-12 w-12 cursor-pointer items-center justify-center">
                              <input type="checkbox" className="block h-4 w-4" checked={isSel} onChange={() => toggleSelected(d.id)}
                                aria-label={t('domains.selectOne', { fqdn: info.fqdn })} />
                            </label>
                          </td>
                          <td className="px-4 py-2 align-middle">
                            <div className="flex flex-wrap items-center gap-2">
                              <button type="button" onClick={() => openDetail(d)} className="text-left font-medium text-fg hover:underline">
                                {info.fqdn}
                              </button>
                              {nameExtras(d)}
                            </div>
                          </td>
                          <td className="px-4 py-2 align-middle font-mono text-xs text-fg-muted" title={info.targetTitle}>{info.target}</td>
                          <td className="px-4 py-2 align-middle text-fg-muted">
                            <div className="flex flex-wrap items-center gap-2">
                              <span>{info.agentName}</span>
                              {agentExtras(info)}
                            </div>
                          </td>
                          <td className="px-4 py-2 align-middle">{statusCell(d, info)}</td>
                          <td className="whitespace-nowrap px-4 py-2 align-middle text-xs text-fg-muted">{seen(d.last_synced)}</td>
                          <td className="px-4 py-2 align-middle">{rowActions(d, info.fqdn)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
      {/* Create modal */}
      <Modal
        open={showCreate}
        onClose={() => setShowCreate(false)}
        title={t('domains.createTitle')}
        footer={
          <>
            {createMissing.length > 0 && (
              <span className="min-w-0 flex-1 text-xs text-fg-muted">{t('domains.stillNeeded', { fields: createMissing.join(', ') })}</span>
            )}
            <div className="ml-auto flex flex-shrink-0 gap-2">
              <Button variant="secondary" onClick={() => setShowCreate(false)}>{t('common.cancel')}</Button>
              <Button onClick={handleCreate} loading={createLoading} disabled={createMissing.length > 0}>{t('domains.create')}</Button>
            </div>
          </>
        }
      >
        <div className="space-y-4">
          {createError && <Callout tone="danger">{createError}</Callout>}
          {/* The mode decides which of the fields below exist, so it comes first. */}
          <div role="radiogroup" aria-label={t('domains.modeLabel')} className="grid grid-cols-2 gap-2">
            {([false, true] as const).map((certOnly) => {
              const active = createCertOnly === certOnly;
              return (
                <button key={String(certOnly)} type="button" role="radio" aria-checked={active}
                  onClick={() => setCreateCertOnly(certOnly)}
                  className={cn(
                    'flex flex-col justify-start rounded-lg border px-3 py-2.5 text-left transition-colors',
                    active ? 'border-accent bg-accent-soft/60' : 'border-border-input hover:bg-surface-2',
                  )}>
                  <span className="flex items-center gap-2 text-sm font-medium text-fg">
                    <span className={cn('flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-full border', active ? 'border-accent' : 'border-border-strong')} aria-hidden="true">
                      {active && <span className="h-2 w-2 rounded-full bg-accent" />}
                    </span>
                    {certOnly ? t('domains.modeCertOnly') : t('domains.modeProxy')}
                  </span>
                  <span className="mt-1 block text-xs text-fg-muted">{certOnly ? t('domains.modeCertOnlyDesc') : t('domains.modeProxyDesc')}</span>
                </button>
              );
            })}
          </div>
          <Field label={t('domains.subdomain')} hint={createSub && createZone ? t('domains.fqdnPreview', { fqdn: domainFqdn(createSub, getZoneName(createZone)) }) : t('domains.subdomainApexHint')}>
            <Input value={createSub} onChange={(e) => setCreateSub(e.target.value)} placeholder={t('domains.subdomainPh')} />
          </Field>
          <Field label={t('domains.zone')} help="zone">
            <Select value={createZone} onChange={(e) => setCreateZone(e.target.value)}>
              <option value="">{t('domains.selectZone')}</option>
              {zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}
            </Select>
          </Field>
          <Field label={t('domains.server')} help="server">
            <Select value={createServer} onChange={(e) => setCreateServer(e.target.value)}>
              <option value="">{t('domains.selectServer')}</option>
              {serverOptions.map((s) => <option key={s.id} value={s.id}>{serverLabel(s)}</option>)}
            </Select>
          </Field>
          {!createCertOnly && (
            <>
              <Field label={t('domains.port')}>
                <Input type="number" value={createPort} onChange={(e) => setCreatePort(e.target.value)} min={1} max={65535} className="sm:w-32" />
              </Field>
              <div>
                <span className="flex items-center gap-1.5"><Checkbox label={t('domains.websocket')} checked={createWebsocket} onChange={(e) => setCreateWebsocket(e.target.checked)} /><HelpTip term="websocket" /></span>
                <span className="flex items-center gap-1.5"><Checkbox label={t('domains.forceHttps')} checked={createForceHttps} onChange={(e) => setCreateForceHttps(e.target.checked)} /><HelpTip term="force-https" /></span>
              </div>
            </>
          )}
          {!createCertOnly && zoneSupportsProxy(createZone) && (
            <Field label={t('domains.proxied')} hint={t('domains.proxiedHint')}>
              <Select value={createProxied} onChange={(e) => setCreateProxied(e.target.value as ProxiedChoice)}>
                <option value="keep">{t('domains.proxiedKeep')}</option>
                <option value="on">{t('domains.proxiedOn')}</option>
                <option value="off">{t('domains.proxiedOff')}</option>
              </Select>
            </Field>
          )}
          {!createCertOnly && zoneSupportsProxy(createZone) && createProxied === 'on' && (
            <Callout tone="info">{t('domains.proxiedHelp')}</Callout>
          )}
          {wildcardEligible(createSub) && createZone && (
            <div>
              <Checkbox label={t('domains.tlsWildcard')} checked={createWildcard} onChange={(e) => setCreateWildcard(e.target.checked)} />
              <p className="mt-0.5 pl-6.5 text-xs text-fg-faint">{t('domains.tlsWildcardHint', { zone: getZoneName(createZone) })}</p>
            </div>
          )}
          {createWildcard && wildcardEligible(createSub) && (
            <Callout tone="warning">{t('domains.tlsWildcardWarning')}</Callout>
          )}
          {createCertOnly && (
            <Callout tone="info">
              {t('domains.certOnlyHelp')}
              {createSub && createZone && (
                <span className="mt-1 block break-all font-mono text-xs">/var/lib/nurproxy-agent/certs/{createSub}.{getZoneName(createZone)}.crt (+ .key.plain)</span>
              )}
            </Callout>
          )}
        </div>
      </Modal>

      {/* Detail / edit modal — tabbed */}
      <Modal
        open={detailDomain !== null}
        onClose={requestCloseDetail}
        title={t('domains.settingsTitle')}
        description={liveDomain ? fqdnOf(liveDomain) : undefined}
        wide
        footer={liveDomain && (
          <>
            <Button variant="danger-ghost" className="mr-auto" onClick={() => setDeleteTarget(liveDomain)}>
              <Trash2 className="h-4 w-4" aria-hidden="true" />
              {t('common.delete')}
            </Button>
            {editTab === 'advanced' ? (
              <>
                {configManual && <Button variant="secondary" onClick={() => setResetConfirm(true)} loading={editLoading}>{t('domains.resetAuto')}</Button>}
                <Button onClick={handleSaveAdvanced} loading={editLoading}>{t('domains.saveManual')}</Button>
              </>
            ) : (formTabActive || dirtyTabs.length > 0) && (
              <div className="ml-auto flex min-w-0 items-center gap-3">
                <span className="min-w-0 text-right text-xs text-fg-muted" aria-live="polite">
                  {dirtyTabs.length > 0
                    ? t('domains.unsavedIn', { tabs: dirtyTabs.map(tabLabel).join(', ') })
                    : t('domains.noUnsaved')}
                </span>
                <Button className="flex-shrink-0" onClick={handleSaveDetail} loading={editLoading} disabled={dirtyTabs.length === 0 || portInvalid}>{t('domains.saveChanges')}</Button>
              </div>
            )}
          </>
        )}
      >
        {liveDomain && (
          <div className="space-y-5">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <StatusBadge status={liveDomain.status} />
                <span className="text-xs text-fg-muted">{t('domains.lastSynced', { time: seen(liveDomain.last_synced) })}</span>
              </div>

              {liveDomain.error_msg && <Callout tone="danger">{liveDomain.error_msg}</Callout>}

              {!liveDomain.cert_only && (
                <div className="space-y-3 rounded-lg bg-surface-2 px-3 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-sm text-fg-muted" title={liveDomain.dns_record_id ? t('domains.dns', { id: liveDomain.dns_record_id }) : undefined}>
                      {dnsOwner(liveDomain)}
                    </span>
                    {!takeoverPlan && (
                      <Button variant="secondary" size="sm" onClick={previewTakeover} loading={takeoverLoading}>{t('domains.takeoverPreview')}</Button>
                    )}
                  </div>
                  {takeoverError && <Callout tone="danger">{takeoverError}</Callout>}
                  {takeoverPlan && (
                    <div className="space-y-3">
                      {takeoverPlan.delete.length > 0 ? (
                        <Callout tone="warning" title={t('domains.takeoverDeletes', { count: takeoverPlan.delete.length, fqdn: takeoverPlan.fqdn })}>
                          <ul className="mt-1 space-y-0.5 font-mono text-xs">
                            {takeoverPlan.delete.map((rec) => (
                              <li key={rec.id}>{rec.type} {rec.name} → {rec.content}{rec.proxied ? ` (${t('domains.takeoverProxied')})` : ''}</li>
                            ))}
                          </ul>
                        </Callout>
                      ) : (
                        <Callout tone="info">{takeoverPlan.action === 'adopt' ? t('domains.takeoverAdopt', { fqdn: takeoverPlan.fqdn, target: takeoverPlan.target }) : t('domains.takeoverCreate', { fqdn: takeoverPlan.fqdn, target: takeoverPlan.target })}</Callout>
                      )}
                      <p className="text-xs text-fg-muted">{t('domains.takeoverOwnership', { target: takeoverPlan.target })}</p>
                      <div className="flex flex-wrap justify-end gap-2">
                        <Button variant="secondary" size="sm" onClick={() => setTakeoverPlan(null)}>{t('common.cancel')}</Button>
                        <Button variant={takeoverPlan.delete.length > 0 ? 'danger' : 'primary'} size="sm" onClick={confirmTakeover} loading={takeoverLoading}>
                          {takeoverPlan.delete.length > 0 ? t('domains.takeoverConfirmDelete', { count: takeoverPlan.delete.length }) : t('domains.takeoverConfirm')}
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            {manualActive && editTab !== 'advanced' && (
              <Callout tone="warning">
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
                  <span>{t('domains.manualLine')}</span>
                  <Button variant="secondary" size="sm" onClick={() => setResetConfirm(true)} loading={editLoading}>{t('domains.resetAuto')}</Button>
                </div>
              </Callout>
            )}

            {/* Tabs */}
            <div role="tablist" aria-label={t('domains.settingsTitle')} className="flex flex-wrap border-b border-border">
              {((liveDomain.cert_only ? ['general', 'headers', 'advanced'] : ['general', 'headers', 'routes', 'failover', 'advanced']) as EditTab[]).map((tab) => {
                const active = editTab === tab;
                const dirty = (dirtyTabs as EditTab[]).includes(tab);
                return (
                  <button key={tab} type="button" role="tab" aria-selected={active}
                    onClick={() => (tab === 'advanced' ? openAdvanced() : setEditTab(tab))}
                    className={cn(
                      'inline-flex flex-shrink-0 items-center gap-1.5 whitespace-nowrap border-b-2 px-3 py-2 text-sm font-medium transition-colors',
                      active ? 'border-accent text-accent' : 'border-transparent text-fg-muted hover:text-fg',
                    )}>
                    {tabLabel(tab)}
                    {dirty && (
                      <span className="h-1.5 w-1.5 rounded-full bg-accent" title={t('domains.unsavedTab')}>
                        <span className="sr-only">{t('domains.unsavedTab')}</span>
                      </span>
                    )}
                  </button>
                );
              })}
            </div>

            {editTab === 'general' && (
              <div className="space-y-4">
                <fieldset className="space-y-3 rounded-lg border border-border p-3">
                  <legend className="px-1 text-sm font-medium text-fg">{t('domains.targetTitle')}</legend>
                  <Field label={t('domains.server')} help="server" htmlFor="domain-target-server"
                    hint={moveTarget && detailAgent ? (
                      <span className="text-warning-fg">{t('domains.moveHint', { from: detailAgent.name, to: moveTarget.agentName })}</span>
                    ) : undefined}>
                    <Select id="domain-target-server" value={editServer} onChange={(e) => setEditServer(e.target.value)}>
                      {!serverOptions.some((s) => s.id === editServer) && <option value={editServer}>{editServer || '—'}</option>}
                      {serverOptions.map((s) => <option key={s.id} value={s.id}>{serverLabel(s)}</option>)}
                    </Select>
                  </Field>
                  {!liveDomain.cert_only && (
                    <div className="flex flex-wrap gap-3">
                      <Field label={t('domains.port')} className="w-32" htmlFor="domain-target-port"
                        hint={portInvalid ? <span className="text-danger-fg">{t('domains.portInvalid')}</span> : undefined}>
                        <Input id="domain-target-port" type="number" inputMode="numeric" min={1} max={65535} value={editPort}
                          aria-invalid={portInvalid} onChange={(e) => setEditPort(e.target.value)} />
                      </Field>
                      <Field label={t('domains.upstreamScheme')} className="w-32" htmlFor="domain-target-scheme">
                        <Select id="domain-target-scheme" value={editScheme} onChange={(e) => setEditScheme(e.target.value)}>
                          <option value="">http</option>
                          <option value="https">https</option>
                        </Select>
                      </Field>
                    </div>
                  )}
                </fieldset>
                <div>
                  <span className="flex items-center gap-1.5" title={unsupportedHint('websocket')}><Checkbox label={t('domains.websocket')} checked={editWebsocket} disabled={!supports('websocket')} onChange={(e) => setEditWebsocket(e.target.checked)} /><HelpTip term="websocket" /></span>
                  <span className="flex items-center gap-1.5" title={unsupportedHint('force_https')}><Checkbox label={t('domains.forceHttps')} checked={editForceHttps} disabled={!supports('force_https')} onChange={(e) => setEditForceHttps(e.target.checked)} /><HelpTip term="force-https" /></span>
                  {(!supports('websocket') || !supports('force_https')) && (
                    <p className="mt-1 text-xs text-fg-muted">{backendMsg('capUnsupported')}</p>
                  )}
                </div>
                {!liveDomain.cert_only && zoneSupportsProxy(liveDomain.zone_id) && (
                  <>
                    <Field label={t('domains.proxied')} hint={t('domains.proxiedHint')}>
                      <Select value={editProxied} onChange={(e) => setEditProxied(e.target.value as ProxiedChoice)}>
                        <option value="keep">{t('domains.proxiedKeep')}</option>
                        <option value="on">{t('domains.proxiedOn')}</option>
                        <option value="off">{t('domains.proxiedOff')}</option>
                      </Select>
                    </Field>
                    {editProxied === 'on' && <Callout tone="info">{t('domains.proxiedHelp')}</Callout>}
                  </>
                )}
                {(() => {
                  const eligible = wildcardEligible(liveDomain.subdomain, liveDomain.ssl_mode, liveDomain.proxy_config?.tls_policy);
                  return (
                    <>
                      <div>
                        {/* Stays editable while set, so an opt-in that no longer fits can be cleared. */}
                        <Checkbox label={t('domains.tlsWildcard')} checked={editWildcard} disabled={!eligible && !editWildcard} onChange={(e) => setEditWildcard(e.target.checked)} />
                        <p className="mt-0.5 pl-6.5 text-xs text-fg-faint">
                          {eligible ? t('domains.tlsWildcardHint', { zone: getZoneName(liveDomain.zone_id) }) : t('domains.tlsWildcardUnavailable')}
                        </p>
                      </div>
                      {editWildcard && <Callout tone="warning">{t('domains.tlsWildcardWarning')}</Callout>}
                    </>
                  );
                })()}
                <Field label={t('domains.maxBodySize')} help="max-body-size" hint={supports('reverse_proxy') ? t('domains.maxBodyHint') : unsupportedHint('reverse_proxy')}>
                  <Input value={editMaxBody} onChange={(e) => setEditMaxBody(e.target.value)} placeholder={t('domains.maxBodyPh')} />
                </Field>
                {/* An unsupported option stays editable while it is set, so a
                    value saved for another backend can still be reset. */}
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field label={t('domains.accessLog')} hint={supports('access_log') ? t('domains.accessLogHint') : backendMsg('logUnsupported')}>
                    <Select value={editAccessLog} disabled={!supports('access_log') && editAccessLog === ''} onChange={(e) => setEditAccessLog(e.target.value)}>
                      <option value="">{t('domains.logDefault')}</option>
                      <option value="off">{t('domains.accessLogOff')}</option>
                    </Select>
                  </Field>
                  <Field label={t('domains.errorLogLevel')} hint={supports('error_log_level') ? t('domains.errorLogLevelHint') : backendMsg('logUnsupported')}>
                    <Select value={editErrorLogLevel} disabled={!supports('error_log_level') && editErrorLogLevel === ''} onChange={(e) => setEditErrorLogLevel(e.target.value)}>
                      <option value="">{t('domains.logDefault')}</option>
                      {ERROR_LOG_LEVELS.map((level) => <option key={level} value={level}>{level}</option>)}
                    </Select>
                  </Field>
                </div>
                <DiskCertificates domainId={liveDomain.id} />
              </div>
            )}

            {editTab === 'headers' && (
              <div className="space-y-4">
                {!supports('custom_headers') && (
                  <Callout tone="warning">{unsupportedHint('custom_headers')}</Callout>
                )}
                <div className="flex items-center justify-between gap-3">
                  <p className="text-sm font-medium text-fg">{t('domains.customHeaders')}</p>
                  {editHeaders.length > 0 && (
                    <Button variant="secondary" size="sm" onClick={() => setEditHeaders([...editHeaders, { key: '', value: '' }])} disabled={!supports('custom_headers')}>
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      {t('domains.addHeader')}
                    </Button>
                  )}
                </div>
                {editHeaders.length === 0 && (
                  <div className="rounded-lg border border-dashed border-border-strong px-4 py-6 text-center">
                    <p className="text-sm text-fg-muted">{t('domains.noHeaders')}</p>
                    <Button variant="secondary" size="sm" className="mt-3" onClick={() => setEditHeaders([{ key: '', value: '' }])} disabled={!supports('custom_headers')}>
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      {t('domains.addHeader')}
                    </Button>
                  </div>
                )}
                {editHeaders.map((h, i) => (
                  <div key={i} className="flex items-center gap-2">
                    <Input aria-label={t('domains.headerName')} className="min-w-0 flex-1" value={h.key} disabled={!supports('custom_headers')} onChange={(e) => { const n = [...editHeaders]; n[i] = { ...n[i], key: e.target.value }; setEditHeaders(n); }} placeholder={t('domains.headerName')} />
                    <Input aria-label={t('domains.headerValue')} className="min-w-0 flex-1" value={h.value} disabled={!supports('custom_headers')} onChange={(e) => { const n = [...editHeaders]; n[i] = { ...n[i], value: e.target.value }; setEditHeaders(n); }} placeholder={t('domains.headerValue')} />
                    <button type="button" onClick={() => setEditHeaders(editHeaders.filter((_, j) => j !== i))} aria-label={t('domains.removeHeader')} title={t('domains.removeHeader')}
                      className="flex h-[38px] w-9 flex-shrink-0 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-danger-soft hover:text-danger-fg">
                      <X className="h-4 w-4" />
                    </button>
                  </div>
                ))}
              </div>
            )}

            {editTab === 'failover' && (
              <DomainFailoverPanel domain={liveDomain} servers={allServers} agents={agents} onSaved={fetchData} onDirtyChange={setFailoverDirty} />
            )}

            {editTab === 'routes' && (
              <div className="space-y-4">
                {/* Unsupported routes stay removable, so a list saved for
                    another backend can still be cleared. */}
                {!supports('path_routes') && (
                  <Callout tone="warning">{backendMsg('routesUnsupported')}</Callout>
                )}
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-fg">{t('domains.routes')}</p>
                    <p className="mt-0.5 max-w-prose text-sm text-fg-muted">{t('domains.routesIntro')}</p>
                  </div>
                  {editRoutes.length > 0 && (
                    <Button variant="secondary" size="sm" className="flex-shrink-0"
                      onClick={() => setEditRoutes([...editRoutes, { match: 'prefix', path: '', server_id: liveDomain.server_id, port: '', upstream_scheme: '', websocket: false, strip_prefix: false }])}
                      disabled={!supports('path_routes') || editRoutes.length >= 32}>
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      {t('domains.addRoute')}
                    </Button>
                  )}
                </div>
                <details className="group rounded-lg bg-surface-2 px-3 py-2 text-sm">
                  <summary className="cursor-pointer font-medium text-fg-muted hover:text-fg">{t('domains.routesRulesTitle')}</summary>
                  <p className="mt-2 max-w-prose text-fg-muted">{t('domains.routesRules')}</p>
                </details>
                {editRoutes.length === 0 && (
                  <div className="rounded-lg border border-dashed border-border-strong px-4 py-6 text-center">
                    <p className="text-sm text-fg-muted">{t('domains.noRoutes')}</p>
                    <Button variant="secondary" size="sm" className="mt-3"
                      onClick={() => setEditRoutes([{ match: 'prefix', path: '', server_id: liveDomain.server_id, port: '', upstream_scheme: '', websocket: false, strip_prefix: false }])}
                      disabled={!supports('path_routes')}>
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      {t('domains.addRoute')}
                    </Button>
                  </div>
                )}
                {editRoutes.map((r, i) => (
                  <div key={i} className="space-y-2 rounded-lg border border-border p-3">
                    <div className="flex flex-wrap gap-2">
                      <Select aria-label={t('domains.routeMatch')} value={r.match} className="w-auto" onChange={(e) => updateRoute(i, { match: e.target.value as PathRouteEdit['match'] })}>
                        <option value="prefix">{t('domains.routePrefix')}</option>
                        <option value="exact">{t('domains.routeExact')}</option>
                      </Select>
                      <div className="min-w-40 flex-1">
                        <Input aria-label={t('domains.routePath')} value={r.path} onChange={(e) => updateRoute(i, { path: e.target.value })} placeholder="/api" className="font-mono placeholder:font-sans" />
                      </div>
                      <button type="button" onClick={() => setEditRoutes(editRoutes.filter((_, j) => j !== i))} aria-label={t('domains.removeRoute')} title={t('domains.removeRoute')}
                        className="flex h-[38px] w-9 flex-shrink-0 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-danger-soft hover:text-danger-fg">
                        <X className="h-4 w-4" />
                      </button>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <div className="min-w-40 flex-1">
                        <Select aria-label={t('domains.routeServer')} value={r.server_id} onChange={(e) => updateRoute(i, { server_id: e.target.value })}>
                          {!routeServers.some((s) => s.id === r.server_id) && <option value={r.server_id}>{r.server_id || '—'}</option>}
                          {routeServers.map((s) => <option key={s.id} value={s.id}>{s.name} ({s.address})</option>)}
                        </Select>
                      </div>
                      <div className="w-24">
                        <Input aria-label={t('domains.routePort')} value={r.port} inputMode="numeric" onChange={(e) => updateRoute(i, { port: e.target.value })} placeholder={t('domains.routePort')} />
                      </div>
                      <Select aria-label={t('domains.routeScheme')} value={r.upstream_scheme} className="w-auto" onChange={(e) => updateRoute(i, { upstream_scheme: e.target.value })}>
                        <option value="">http</option>
                        <option value="https">https</option>
                      </Select>
                    </div>
                    <div className="flex flex-wrap gap-x-6">
                      <Checkbox label={t('domains.websocket')} checked={r.websocket} onChange={(e) => updateRoute(i, { websocket: e.target.checked })} />
                      {r.match === 'prefix' && (
                        <Checkbox label={t('domains.routeStrip')} checked={r.strip_prefix} onChange={(e) => updateRoute(i, { strip_prefix: e.target.checked })} />
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {editTab === 'advanced' && (
              <div className="space-y-4">
                <Callout tone={configManual ? 'warning' : 'neutral'} title={t('domains.manualConfig')}>
                  {configManual ? t('domains.manualActiveBody') : t('domains.manualConfigBody')}
                </Callout>
                {advancedError && <Callout tone="danger">{advancedError}</Callout>}
                <p className="text-xs text-fg-muted">
                  {t('domains.configBackend', { backend: editConfigBackend })}
                </p>
                <Textarea
                  value={editRawConfig}
                  onChange={(e) => { setEditRawConfig(e.target.value); setAdvancedError(''); }}
                  aria-label={t('domains.manualConfig')}
                  className="h-[max(12rem,calc(84vh-32rem))] resize-y font-mono text-xs leading-5 sm:text-xs"
                  spellCheck={false}
                />
              </div>
            )}
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => { if (deleteTarget) removeDomain(deleteTarget); setDeleteTarget(null); }}
        title={t('domains.deleteTitle')}
        message={deleteTarget ? deleteMessage(deleteTarget) : ''}
        confirmLabel={t('domains.deleteConfirm')}
        danger
      />

      <ConfirmDialog
        open={bulkConfirm}
        onClose={() => setBulkConfirm(false)}
        onConfirm={handleBulkDelete}
        title={t('domains.bulkTitle')}
        message={bulkConfirm ? bulkMessage() : ''}
        confirmLabel={t('domains.bulkConfirm', { count: selectedRows.length })}
        danger
      />

      <ConfirmDialog
        open={discardConfirm}
        onClose={() => setDiscardConfirm(false)}
        onConfirm={closeDetail}
        title={t('domains.discardTitle')}
        message={t('domains.discardMsg', { tabs: unsavedLabels.map(tabLabel).join(', ') })}
        confirmLabel={t('domains.discardConfirm')}
        danger
      />

      <ConfirmDialog
        open={resetConfirm}
        onClose={() => setResetConfirm(false)}
        onConfirm={handleResetConfig}
        title={t('domains.resetTitle')}
        message={t('domains.resetMsg')}
        confirmLabel={t('domains.resetConfirm')}
        danger
      />
    </div>
  );
}
