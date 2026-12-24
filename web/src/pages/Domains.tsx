import { useState, useCallback, useEffect, useRef, useId, type MouseEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import i18n from '../lib/i18n';
import { usePolling } from '../lib/usePolling';
import { useFollowUp, useLatest } from '../lib/useFollowUp';
import { useUnsavedGuard } from '../lib/useUnsavedGuard';
import { useTranslation } from 'react-i18next';
import { AlertCircle, ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, Check, ExternalLink, FileText, HelpCircle, History, Lock, Pencil, Plus, RotateCw, Search, Trash2, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { proxyConfigChanges, wildcardEligible, pathRouteEdit, splitTypedName, switchChanges, type DomainSwitches, type PathRouteEdit, type ProxyConfigUpdate } from '../lib/proxy-config';
import { accessDraftFromConfig, accessPatch, accessErrors, accessDirtyTabs, accessErrorFromApi, accessErrorTab, accessPasswordFrom, copyAccessFrom, hasAccessSettings, isProtected, type AccessDraft } from '../lib/access';
import LoadError from '../components/LoadError';
import { ResetToSettingsDialog } from '../components/ResetToSettingsDialog';
import DomainAccessPanel from '../components/DomainAccessPanel';
import type { Domain, Agent, Server, Zone, Provider, ProxyCapabilities, DNSTakeoverPlan, CertificateInfo, ConfigArtifact } from '../lib/types';
import { formatRelativeTime, domainFqdn } from '../lib/utils';
import { cn } from '../lib/cn';
import { backendApplies, domainBackend, domainDnsRecord, domainServing, effectiveDomainStatus } from '../lib/status';
import { describeReason, type ReasonKind } from '../lib/reasons';
import { clockTime, refreshAttention } from '../lib/attention';
import { activityLink } from '../lib/activity';
import { agentLogPaths } from '../lib/recovery-ui';
import LogTailViewer from '../components/LogTailViewer';
import StatusBadge from '../components/StatusBadge';
import Modal from '../components/Modal';
import ConfirmDialog from '../components/ConfirmDialog';
import EmptyState from '../components/EmptyState';
import Button from '../components/Button';
import { buttonClass } from '../components/button-styles';
import Callout from '../components/Callout';
import HelpTip from '../components/HelpTip';
import CertificateChip from '../components/CertificateChip';
import CertificateSection from '../components/CertificateSection';
import DomainFailoverPanel, { MAX_BACKUPS } from '../components/DomainFailoverPanel';
import DomainErrorPagePanel from '../components/DomainErrorPagePanel';
import DomainMaintenancePanel from '../components/DomainMaintenancePanel';
import { maintenanceActive } from '../lib/maintenance';
import { useDomainMaintenance } from '../lib/useDomainMaintenance';
import { EDIT_TABS, unsavedTabs, type EditTab } from '../lib/domain-tabs';
import { domainErrorPageDraft, domainErrorPageProblem, type DomainErrorPageView } from '../lib/error-page';
import { IPv6OnlyWarning } from '../components/AnchorFamilies';
import { ClientIPNote, TunnelRefusalCallout, TunnelWarnings } from '../components/AgentTunnel';
import { domainClientIPMissing, isTunnelEdge, subdomainLevels, tunnelRefusal, tunnelWarnings, type TunnelRefusal, type TunnelWarning } from '../lib/tunnel';
import { anchorIPv6Only } from '../lib/anchorFamilies';
import { ReachabilityChip } from '../components/Reachability';
import { useAgentsReachability } from '../lib/useAgentsReachability';
import { Field, Input, Select, Checkbox } from '../components/Field';
import { useToast, errMessage } from '../components/toast-context';
import { useUndoableDelete } from '../lib/undo';

function seen(date?: string) {
  return date ? formatRelativeTime(date) : i18n.t('time.never');
}

// Natural order, so gitea-5 comes before gitea-45.
const naturalCompare = (a: string, b: string) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });

/**
 * A "?" next to a label whose explanation is only needed now and then. Hover,
 * focus or a tap shows the text; it never takes room in the form.
 */
function TextTip({ text, label }: { text: string; label: string }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <span className="relative inline-flex" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button type="button" aria-label={label} aria-describedby={open ? id : undefined} aria-expanded={open}
        onClick={() => setOpen((v) => !v)} onFocus={() => setOpen(true)} onBlur={() => setOpen(false)}
        onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false); }}
        className="flex h-5 w-5 items-center justify-center rounded-full text-fg-faint transition-colors hover:text-fg focus-visible:text-fg">
        <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
      {open && (
        <span id={id} role="tooltip"
          className="absolute left-1/2 top-full z-30 mt-1.5 w-64 -translate-x-1/2 rounded-lg border border-border bg-surface px-3 py-2 text-xs font-normal leading-5 text-fg shadow-card">
          {text}
        </span>
      )}
    </span>
  );
}

/**
 * A host name that wraps only after a dot, never inside a label, so a long
 * name on a phone reads "gitea-13.sandbox." / "test" rather than "gitea-13.sandbox.t" / "est".
 */
function FqdnText({ fqdn }: { fqdn: string }) {
  const labels = fqdn.split('.');
  return (
    <span className="[overflow-wrap:normal] [word-break:normal]">
      {labels.map((label, i) => (
        <span key={i}>{label}{i < labels.length - 1 && <>.<wbr /></>}</span>
      ))}
    </span>
  );
}

// The DNS provider refused the token: the docs section that lists the
// permissions it needs (the fix itself is "Check DNS provider").
const DNS_AUTH_HELP = '/help/domains#dns-provider-refuses-the-token-401-403';

// The upstream a pinned (hand-edited) route really sends traffic to: the first
// Caddy "dial", nginx proxy_pass or Apache ProxyPass target in the artifact.
function liveUpstream(content: string): string | undefined {
  try {
    const route: unknown = JSON.parse(content);
    let dial: string | undefined;
    const walk = (node: unknown, depth: number) => {
      if (dial || depth > 12 || node === null || typeof node !== 'object') return;
      if (Array.isArray(node)) { for (const n of node) walk(n, depth + 1); return; }
      const d = (node as { dial?: unknown }).dial;
      if (typeof d === 'string') { dial = d; return; }
      for (const v of Object.values(node)) walk(v, depth + 1);
    };
    walk(route, 0);
    return dial;
  } catch {
    const m = /proxy_pass\s+(?:https?:\/\/)?([^;/\s]+)/.exec(content) ?? /ProxyPass\s+\S+\s+(?:https?:\/\/)?([^\s/]+)/i.exec(content);
    return m?.[1];
  }
}

// Mirrors proxymodel's body size rule: a number with an optional k/m/g unit, or "unlimited".
const BODY_SIZE_RE = /^\s*(unlimited|[0-9]+\s*[kmg]?b?)\s*$/i;

// The client-side half of proxymodel's path route rules, so a bad path is
// marked at the field instead of coming back as a toast after Save.
function routePathProblem(r: PathRouteEdit, all: PathRouteEdit[]): string | null {
  const p = r.path.trim();
  if (!p) return 'required';
  if (!/^\/[A-Za-z0-9\-._/]*$/.test(p)) return 'chars';
  if (p.includes('//')) return 'double';
  if (p.split('/').some((seg) => seg === '.' || seg === '..')) return 'dots';
  if (r.match === 'prefix' && p === '/') return 'root';
  if (r.match === 'prefix' && p.endsWith('/')) return 'trailing';
  if (all.filter((o) => o.match === r.match && o.path.trim() === p).length > 1) return 'duplicate';
  return null;
}

// A domain uses central (NurProxy-issued) TLS unless it opts out via ssl_mode
// off or a self-acme/off tls_policy — mirrors the orchestrator's TLSPolicyForDomain.
function usesCentralTLS(d: Domain): boolean {
  return d.ssl_mode !== 'off' && d.proxy_config?.tls_policy !== 'self-acme' && d.proxy_config?.tls_policy !== 'off';
}

// The address a visitor would open: https unless the domain serves no TLS at all.
function siteUrl(d: Domain, fqdn: string): string {
  const plain = !usesCentralTLS(d) && d.proxy_config?.tls_policy !== 'self-acme';
  return `${plain ? 'http' : 'https'}://${fqdn}/`;
}

type ErrorCause ='dns_conflict' | 'dns_auth' | 'apply' | 'other';

// A domain's dns_error is known to be about its DNS record; error_msg can be anything (undefined: read it from the text).
function domainReasonKind(d: Pick<Domain, 'dns_error'>, raw: string): ReasonKind | undefined {
  return d.dns_error && d.dns_error === raw ? 'dns' : undefined;
}

// Sorts a domain's error into the fix the dialog offers next to "Try again".
function errorCause(msg: string): ErrorCause {
  if (/already exists|record exists|conflicting record|foreign record|not owned/i.test(msg)) return 'dns_conflict';
  if (/\b(401|403)\b|unauthori[sz]ed|forbidden|authentication|invalid (api )?token|permission denied.*(dns|provider)/i.test(msg)) return 'dns_auth';
  if (/apply|reload|caddy|nginx|apache|validat|config/i.test(msg)) return 'apply';
  return 'other';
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

// Cert-only domains serve no vhost and have no generated proxy config, so
// only the server and the certificate mean anything there.
const CERT_ONLY_TABS: EditTab[] = ['general', 'certificate'];
const tabsOf = (d: Domain): EditTab[] => (d.cert_only ? CERT_ONLY_TABS : EDIT_TABS);
// What a cert-only domain is about is its certificate, so it opens there.
const defaultTab = (d: Domain): EditTab => (d.cert_only ? 'certificate' : 'general');
// How long the inline "Saved" stays next to the Save button.
const SAVED_NOTE_MS = 5000;
type FormTab = 'general' | 'headers' | 'routes' | 'advanced';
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
    general: JSON.stringify([f.serverId, f.port, f.scheme, f.websocket, f.forceHttps]),
    headers: JSON.stringify(f.headers),
    routes: JSON.stringify(f.routes),
    advanced: JSON.stringify([f.maxBody, f.proxied, f.accessLog, f.errorLogLevel, f.wildcard]),
  };
}

const FORM_TABS: FormTab[] = ['general', 'headers', 'routes', 'advanced'];
// The last entry of the create dialog's server select: leave to add a server.
const NEW_SERVER = '__new__';
const STATUS_FILTERS = ['all', 'active', 'degraded', 'pending', 'error', 'not_served', 'deleting'];
// Chips that stay visible at zero; the others only show up when they count something.
const ALWAYS_SHOWN_FILTERS = new Set(['all', 'active']);
type SortKey = 'name' | 'status' | 'agent' | 'synced';
const SORT_KEYS: SortKey[] = ['name', 'status', 'agent', 'synced'];
// Status sort puts what needs attention first.
const STATUS_RANK: Record<string, number> = { error: 0, not_served: 1, degraded: 2, not_applied: 3, pending: 4, deleting: 5, active: 6 };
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
  // Certificates and config artifacts are extras: when one of them fails to
  // load the list still works, it only loses the HTTPS chip or drift marker.
  const [certs, setCerts] = useState<CertificateInfo[]>([]);
  const [artifacts, setArtifacts] = useState<ConfigArtifact[]>([]);
  const [dryRun, setDryRun] = useState(false);
  const [loading, setLoading] = useState(true);
  // R3: a failed first load shows an error card, never the first-run empty
  // state; a failed refresh keeps the last data and marks it stale.
  const [loadError, setLoadError] = useState<unknown>(null);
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
  // ?protected=1: only domains behind a password or an IP allow list.
  const protectedOnly = searchParams.get('protected') === '1';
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
  const [createProxied, setCreateProxied] = useState<ProxiedChoice>('off');
  const [createWildcard, setCreateWildcard] = useState(false);
  const [createLoading, setCreateLoading] = useState(false);
  const [createError, setCreateError] = useState('');
  // Why the orchestrator refused the domain on a tunnel edge (REQ-766).
  const [createRefusal, setCreateRefusal] = useState<TunnelRefusal | null>(null);
  const [editRefusal, setEditRefusal] = useState<TunnelRefusal | null>(null);
  const [editWarnings, setEditWarnings] = useState<TunnelWarning[]>([]);
  const [createDiscard, setCreateDiscard] = useState(false);
  // Set when the typed subdomain ended in ".<zone>" and that suffix was dropped.
  const [createStripped, setCreateStripped] = useState('');
  const [retrying, setRetrying] = useState(false);

  // Reloads in quick succession after a change until the row shows the
  // server's new state; the 10 s poll takes over after that.
  const startFollowUp = useFollowUp();

  // Domains inside their undo window. The poll keeps them out of the list so a
  // refetch does not bring a row back that the user just deleted.
  const pendingDeletes = useRef(new Set<number>());

  // Detail / edit
  const [detailDomain, setDetailDomain] = useState<Domain | null>(null);
  const [editTab, setEditTab] = useState<EditTab>('general');
  const [editWebsocket, setEditWebsocket] = useState(false);
  const [editForceHttps, setEditForceHttps] = useState(true);
  // The two switches as the form was filled; only a changed one is saved.
  const [filledSwitches, setFilledSwitches] = useState<DomainSwitches>({ websocket: false, force_https: true });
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
  // Failover backups and access settings are drafts of the same dialog: they
  // count as unsaved edits and go out with the one footer Save.
  const [editBackups, setEditBackups] = useState<string[]>([]);
  const [backupsBaseline, setBackupsBaseline] = useState<string[]>([]);
  // The domain's own error page: loaded separately (the domain list carries
  // only its size and digest), a draft like the backups. null = no own page.
  const [errorPageView, setErrorPageView] = useState<DomainErrorPageView | null>(null);
  const [errorPageLoadError, setErrorPageLoadError] = useState('');
  const [editErrorPage, setEditErrorPage] = useState<string | null>(null);
  const maintenance = useDomainMaintenance();
  const [accessDraft, setAccessDraft] = useState<AccessDraft | null>(null);
  const [accessBaseline, setAccessBaseline] = useState<AccessDraft | null>(null);
  // A field the API refused on the last Save; cleared by the next edit there.
  const [accessApiErrors, setAccessApiErrors] = useState<Record<string, string>>({});
  // Access fields left once (blur) show their error; before that only a
  // Save attempt reveals them, so ticking "Require a password" is not red.
  const [accessTouched, setAccessTouched] = useState<Set<string>>(new Set());
  const [saveAttempted, setSaveAttempted] = useState(false);
  // Rename: the draft name while the rename dialog is open.
  const [rename, setRename] = useState<{ sub: string; zone: string } | null>(null);
  const [renameError, setRenameError] = useState('');
  const [renaming, setRenaming] = useState(false);
  // "Open it" on a duplicate name while the create form holds more input.
  const [openDupConfirm, setOpenDupConfirm] = useState<Domain | null>(null);
  const [failoverReload, setFailoverReload] = useState(0);
  // Inline confirmation next to Save; the dialog stays open after saving.
  const [savedNote, setSavedNote] = useState<{ text: string; at: number } | null>(null);
  const [discardConfirm, setDiscardConfirm] = useState(false);
  const [resetConfirm, setResetConfirm] = useState(false);
  // The proxy log of the agent serving the open domain, filtered to its host name.
  const [proxyLog, setProxyLog] = useState<{ agentId: string; agentName: string; path: string; host: string } | null>(null);
  // Asks before the deprecated API-only path rewrite of the open domain is cleared.
  const [rewriteConfirm, setRewriteConfirm] = useState(false);
  const [rewriteClearing, setRewriteClearing] = useState(false);
  // Guards the async manual-config probe against a dialog reopened for another domain.
  const openDomainId = useRef<number | null>(null);
  const [configManual, setConfigManual] = useState(false);
  const [editLoading, setEditLoading] = useState(false);
  // The last "Try again" of the open domain; checked once the retry had time to run.
  const [retry, setRetry] = useState<{ id: number; at: number; checked: boolean } | null>(null);
  // "+ Add server" from the create dialog when some entries would not survive the trip.
  const [addServerConfirm, setAddServerConfirm] = useState(false);
  const navigate = useNavigate();
  const [takeoverPlan, setTakeoverPlan] = useState<DNSTakeoverPlan | null>(null);
  const [takeoverLoading, setTakeoverLoading] = useState(false);
  const [takeoverError, setTakeoverError] = useState('');

  const undoableDelete = useUndoableDelete();
  const [deleteTarget, setDeleteTarget] = useState<Domain | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [bulkConfirm, setBulkConfirm] = useState(false);

  const fetchData = useCallback(async () => {
    try {
      const extras = Promise.all([
        api.listCertificates().catch(() => null),
        api.listArtifacts().catch(() => null),
      ]);
      const [d, a, z, s, p] = await Promise.all([api.listDomains(), api.listAgents(), api.listAllZones(), api.getSettings(), api.listProviders()]);
      const [c, arts] = await extras;
      if (c) setCerts(c);
      if (arts) setArtifacts(arts);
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
      setLoadError(null);
      setStale(false);
      setLastOkAt(new Date().toISOString());
    } catch (err) {
      // No toast per failed poll: the page itself says what is wrong.
      if (hasData.current) setStale(true);
      else setLoadError(err);
    } finally {
      setLoading(false);
    }
  }, []);

  // Poll instead of fetching once: domain status flips out-of-band (agent
  // apply-ACKs, DNS reconciliation, TLS issuance) and the table should reflect
  // that without a reload. Pauses while the tab is hidden.
  usePolling(fetchData, 10000, { topics: ['domain', 'cert', 'agent', 'server'] });
  // The outside check of each agent that serves a domain: only a failure shows, as a quiet chip.
  const reachByAgent = useAgentsReachability(agents.filter((a) => a.status !== 'pending').map((a) => a.id));
  // Test mode issues self-signed certificates, so the "no email" warning does not apply there.
  useEffect(() => {
    api.health().then((h) => setDryRun(!!(h.dry_run || h.acme_dry_run))).catch(() => { /* keep false */ });
  }, []);

  const getZoneName = (zoneId: string) => zones.find((z) => z.id === zoneId)?.name ?? '';
  const getServerInfo = (serverId: string) => allServers.find((s) => s.id === serverId);
  const fqdnOf = (d: Domain) => domainFqdn(d.subdomain, getZoneName(d.zone_id));
  // The proxy setting only means something on Cloudflare zones (#126).
  const zoneSupportsProxy = (zoneId: string) => {
    const zone = zones.find((z) => z.id === zoneId);
    return !!zone && !!providers.find((p) => p.id === zone.provider_id)?.supports_proxied;
  };

  // A CNAME on the zone apex needs CNAME flattening (only Cloudflare has it);
  // elsewhere an apex domain gets A/AAAA records with its agent's addresses.
  const zoneAllowsApex = (zoneId: string) => {
    const zone = zones.find((z) => z.id === zoneId);
    return !zone || providers.find((p) => p.id === zone.provider_id)?.apex_cname !== false;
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
  const agentOfServer = (serverId: string) => {
    const srv = getServerInfo(serverId);
    return srv ? agents.find((a) => a.id === srv.agent_id) : undefined;
  };
  // The new domain's server sits on a tunnel edge: its record is always proxied.
  const createTunnelAgent = createServer ? agentOfServer(createServer) : undefined;
  const createOnTunnel = !createCertOnly && isTunnelEdge(createTunnelAgent);
  const agentServesZone = (agentId: string, zoneId: string) => {
    const zs = agents.find((a) => a.id === agentId)?.zones;
    return !zs || zs.some((z) => z.id === zoneId);
  };
  const certByDomain = new Map<number, CertificateInfo>();
  for (const c of certs) for (const id of c.domain_ids ?? []) certByDomain.set(id, c);
  const artifactByDomain = new Map<number, ConfigArtifact>();
  for (const a of artifacts) if (a.domain_id) artifactByDomain.set(a.domain_id, a);

  const rowInfo = (d: Domain) => {
    const zone = getZoneName(d.zone_id);
    const srv = getServerInfo(d.server_id);
    // With failover backups the record may point at another agent than the
    // primary's (#74).
    const activeSrv = d.active_server_id ? getServerInfo(d.active_server_id) : srv;
    const onBackup = !!d.active_server_id && d.active_server_id !== d.server_id;
    const backupCount = d.backup_server_ids?.length ?? 0;
    const servingAgent = agents.find((a) => a.id === (activeSrv ?? srv)?.agent_id);
    const serving = domainServing(d, agentOfServer);
    const cert = certByDomain.get(d.id);
    const art = artifactByDomain.get(d.id);
    const pinned = !!(d.manual_config || d.manual_artifact);
    // A pinned route serves what its hand-edited config says, not the model.
    const live = pinned && art ? liveUpstream(art.content) : undefined;
    let target: string;
    if (d.cert_only) target = '—';
    else if (live) target = live;
    else if (srv) target = targetAddress(srv.address, d.port);
    else target = '—';
    if (!d.cert_only && !live && d.proxy_config?.upstream_scheme === 'https') target = `https://${target}`;
    // An upstream the agent cannot reach, when that is what the status shows.
    const downBackend = domainBackend(d, getServerInfo);
    const backend = backendApplies(d, serving, downBackend) ? downBackend : undefined;
    let status: string = effectiveDomainStatus(d, serving, backend);
    // Backend reasons go through describeReason; our own are already worded.
    const backendReason = !backend && (status === 'error' || status === 'degraded') ? d.error_msg || d.dns_error : undefined;
    let reason = backendReason ? describeReason(t, backendReason, domainReasonKind(d, backendReason)).text : undefined;
    // Central TLS without a certificate serves plain HTTP only: limited, not active.
    const noCert = status === 'active' && usesCentralTLS(d) && (cert?.state === 'missing' || cert?.state === 'pending');
    // An expired certificate makes browsers refuse the site: limited as well.
    const certExpired = status === 'active' && !d.cert_only && cert?.state === 'expired';
    if (noCert) {
      status = 'degraded';
      reason = t('domains.reasonNoCert');
    } else if (certExpired) {
      status = 'degraded';
      reason = t('domains.reasonCertExpired');
    }
    if (status === 'not_served' && servingAgent) {
      reason = serving === 'proxy_down'
        ? t('domains.reasonProxyDown', { agent: servingAgent.name })
        : serving === 'tunnel_down'
        ? t('domains.reasonTunnelDown', { agent: servingAgent.name })
        : t('domains.reasonAgentOffline', { agent: servingAgent.name });
    }
    if (backend) {
      const upstream = targetAddress(getServerInfo(backend.serverId)?.address ?? '', backend.port);
      reason = backend.path === undefined
        ? t('domains.backend.down', { target: upstream })
        : t('domains.backend.routeDown', { path: backend.path, target: upstream });
      if (backend.since) reason += ` · ${t('banner.since', { time: clockTime(backend.since) })}`;
    }
    return {
      fqdn: zone ? domainFqdn(d.subdomain, zone) : d.subdomain,
      target,
      targetTitle: live ? t('domains.liveTargetTitle') : srv ? `${srv.name} (${srv.agentName})` : undefined,
      serverName: srv?.name ?? '',
      agentName: activeSrv?.agentName ?? srv?.agentName ?? '—',
      servingAgent,
      serving,
      backend,
      status,
      reason,
      reasonRaw: backendReason,
      // The HTTPS chip next to the status already says both.
      certInChip: noCert || certExpired,
      cert,
      pinned,
      live,
      drifted: !!art && (art.drifted || art.apply_state === 'drifted'),
      onBackup,
      backupCount,
      // The serving agent's anchor has only AAAA: visitors without IPv6 do not get here.
      ipv6Only: !d.cert_only && !!servingAgent && anchorIPv6Only(servingAgent),
      // The serving agent's latest outside check; a failure is a hint, the status stays.
      reach: !d.cert_only && servingAgent ? reachByAgent[servingAgent.id] : undefined,
    };
  };
  type RowInfo = ReturnType<typeof rowInfo>;
  const infoById = new Map(domains.map((d) => [d.id, rowInfo(d)] as const));
  const infoOf = (d: Domain): RowInfo => infoById.get(d.id) ?? rowInfo(d);
  const statusById = useLatest(new Map(domains.map((d) => [d.id, infoOf(d).status] as const)));
  // Follows one domain after a change until `done` holds for its status
  // (undefined once the domain is gone from the list).
  const followDomain = (id: number, done: (status: string | undefined) => boolean, onDone?: () => void, key = 'domain') =>
    startFollowUp(`${key}-${id}`, fetchData, { settled: () => done(statusById.current.get(id)), onDone });
  const notPending = (status: string | undefined) => status !== 'pending';

  // While the open domain stays pending past the follow-up after a save (a
  // certificate order, an agent that is slow to apply), the header keeps
  // following it every 2 s instead of waiting for the regular poll.
  const detailStatus = liveDomain ? infoOf(liveDomain).status : undefined;
  useEffect(() => {
    if (detailStatus !== 'pending') return;
    const id = window.setTimeout(() => { void fetchData(); }, 2000);
    return () => window.clearTimeout(id);
  }, [detailStatus, domains, fetchData]);

  // The result of "Try again": fixed → a toast and the callout goes away;
  // still failing → the callout says when it was last tried.
  const retriedStatus = retry ? (() => { const d = domains.find((x) => x.id === retry.id); return d ? infoOf(d).status : undefined; })() : undefined;
  useEffect(() => {
    if (!retry?.checked) return;
    if (retriedStatus === 'active') {
      toast.success(t('domains.retryFixed'));
      setRetry(null);
    }
  }, [retry?.checked, retriedStatus, toast, t]);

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
  // Chips, filter and sort all use the effective status, so a domain on an
  // offline agent counts as "Not served", never as Active (same as Overview).
  const statusCount = (s: string) => (s === 'all' ? scoped.length : scoped.filter((d) => infoOf(d).status === s).length);
  const statusRank = (d: Domain) => STATUS_RANK[infoOf(d).status] ?? 9;
  const compare = (a: Domain, b: Domain): number => {
    const byName = naturalCompare(infoOf(a).fqdn, infoOf(b).fqdn);
    switch (sort.key) {
      case 'status': return statusRank(a) - statusRank(b) || byName;
      case 'agent': return naturalCompare(infoOf(a).agentName, infoOf(b).agentName) || byName;
      case 'synced': {
        const ta = a.last_synced ? Date.parse(a.last_synced) : 0;
        const tb = b.last_synced ? Date.parse(b.last_synced) : 0;
        return ta - tb || byName;
      }
      default: return byName;
    }
  };
  const protectedCount = scoped.filter((d) => isProtected(d.proxy_config)).length;
  const filtered = scoped
    .filter((d) => statusFilter === 'all' || infoOf(d).status === statusFilter)
    .filter((d) => !protectedOnly || isProtected(d.proxy_config))
    .sort((a, b) => (sort.dir === 'asc' ? compare(a, b) : compare(b, a)));
  const filtersActive = statusFilter !== 'all' || agentFilter !== 'all' || !!serverFilter || !!needle || protectedOnly;
  const clearFilters = () => {
    setAgentFilter('all');
    setQuery('');
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      ['status', 'server', 'q', 'protected'].forEach((k) => next.delete(k));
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
    setCreateRefusal(null);
    setCreateSub(''); setCreateZone(''); setCreateServer(''); setCreatePort('80');
    setCreateWebsocket(false); setCreateForceHttps(acmeConfigured || dryRun); setCreateCertOnly(false); setCreateProxied('off');
    setCreateWildcard(false); setCreateStripped('');
  }

  // "app.example.com" typed into the subdomain field means "app" in zone
  // example.com: pick that zone, drop the suffix and say so under the field.
  // The selected zone is tried first, so a pick the user made wins.
  function applySubdomain(raw: string, zoneId: string) {
    const selected = zones.filter((z) => z.id === zoneId);
    const split = splitTypedName(raw, selected) ?? splitTypedName(raw, zones);
    if (split) {
      setCreateSub(split.sub);
      setCreateZone(split.zoneId);
      setCreateStripped(getZoneName(split.zoneId));
    } else {
      setCreateSub(raw);
      if (raw !== createSub) setCreateStripped('');
    }
  }

  const createDirty = showCreate && (!!createSub || !!createServer || createPort !== '80' || createCertOnly || createWebsocket || createWildcard);
  // The name is taken when the loaded list already has it in that zone; the
  // server would refuse it too, but only after Create.
  const createDuplicate = createZone && createSub.trim()
    ? domains.find((d) => d.zone_id === createZone && d.subdomain.toLowerCase() === createSub.trim().toLowerCase())
    : undefined;
  // A served domain on the apex of a zone whose provider cannot put a CNAME
  // there gets the agent's addresses, except on a tunnel edge, whose domains
  // are CNAMEs to the tunnel: the server refuses that, the form says so first.
  const createApexAddress = !!createZone && !createCertOnly && createSub.trim() === '@' && !zoneAllowsApex(createZone);
  const createApexRefused = createApexAddress && createOnTunnel;
  // "+ Add server" carries what the server form can hand back; the rest of
  // the form is lost on the way, so only then does it ask first.
  const addServerHref = (() => {
    const p = new URLSearchParams({ add: '1', next: 'domain' });
    if (createSub.trim()) p.set('subdomain', createSub.trim());
    if (createZone) p.set('zone', createZone);
    if (!createCertOnly && createPort !== '80' && validPort(createPort)) p.set('port', createPort);
    return `/servers?${p.toString()}`;
  })();
  const addServerLoses = createCertOnly || createWebsocket || createWildcard;
  // Going to "+ Add server" hands the form over on purpose (it asks itself when something would be lost).
  const [toAddServer, setToAddServer] = useState(false);
  // The palette and links can leave a filled create form too.
  const createGuard = useUnsavedGuard(createDirty && !toAddServer);
  function closeCreate() {
    setCreateDiscard(false);
    setShowCreate(false);
    resetCreate();
  }
  function requestCloseCreate() {
    if (createDirty) setCreateDiscard(true);
    else closeCreate();
  }

  function openCreate(prefill?: { server?: string; port?: string; subdomain?: string; zone?: string }) {
    setCreateError('');
    // Without an email no certificate can be issued, so forcing HTTPS would
    // redirect visitors to a site that cannot answer on HTTPS.
    if (!createSub && !createServer) setCreateForceHttps(acmeConfigured || dryRun);
    // The zone comes as id or name; with only one zone there is nothing to choose.
    const wantZone = prefill?.zone ? zones.find((z) => z.id === prefill.zone || z.name === prefill.zone)?.id : undefined;
    const zone = wantZone ?? (createZone || (zones.length === 1 ? zones[0].id : ''));
    if (zone) setCreateZone(zone);
    if (prefill?.server && allServers.some((s) => s.id === prefill.server)) setCreateServer(prefill.server);
    if (prefill?.port && validPort(prefill.port)) setCreatePort(prefill.port);
    if (prefill?.subdomain && !createSub) applySubdomain(prefill.subdomain, zone);
    setShowCreate(true);
  }

  async function handleCreate() {
    if (!createZone) { setCreateError(t('domains.selectDnsZone')); return; }
    setCreateLoading(true);
    setCreateError('');
    setCreateRefusal(null);
    try {
      const created = await api.createDomain({
        subdomain: createSub, zone_id: createZone, server_id: createServer,
        port: createCertOnly ? 0 : parseInt(createPort, 10),
        websocket: createWebsocket, force_https: createForceHttps, cert_only: createCertOnly,
        // A tunnel edge needs proxied records; the orchestrator sets that itself.
        ...(!createCertOnly && zoneSupportsProxy(createZone) && !createOnTunnel
          ? { proxied: proxiedValue(createProxied) }
          : {}),
        ...(createWildcard && wildcardEligible(createSub) ? { proxy_config: { tls_wildcard: true } } : {}),
      });
      toast.success(t('domains.created', { fqdn: domainFqdn(createSub, getZoneName(createZone)) }));
      for (const w of tunnelWarnings(created)) toast.push(t(`tunnel.warning.${w.code}.toast`, { hostname: w.hostname, defaultValue: w.message }), 'info');
      closeCreate();
      fetchData();
      followDomain(created.id, (status) => status !== undefined && notPending(status));
      void refreshAttention();
    } catch (err) {
      const refusal = err instanceof ApiError ? tunnelRefusal(err.data) : null;
      if (refusal) setCreateRefusal(refusal);
      else setCreateError(errMessage(err, t('domains.createFailed')));
    } finally {
      setCreateLoading(false);
    }
  }

  // Fills every draft of the dialog from a domain and makes that the saved
  // state. keepBackups leaves an unsaved backup list alone (a partial save).
  function initForm(d: Domain, keepBackups = false) {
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
    setEditWebsocket(form.websocket);
    setEditForceHttps(form.forceHttps);
    setFilledSwitches({ websocket: form.websocket, force_https: form.forceHttps });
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
    const backups = d.backup_server_ids ?? [];
    setBackupsBaseline(backups);
    if (!keepBackups) setEditBackups(backups);
    const access = accessDraftFromConfig(d.proxy_config ?? {});
    setAccessDraft(access);
    setAccessBaseline(access);
    setAccessApiErrors({});
    setAccessTouched(new Set());
    setSaveAttempted(false);
  }

  function openDetail(d: Domain, tab?: EditTab) {
    setEditRefusal(null);
    setEditWarnings([]);
    const startTab = tab && tabsOf(d).includes(tab) ? tab : defaultTab(d);
    setDetailDomain(d);
    setEditTab(startTab);
    // The open dialog lives in the URL (?edit=<id>&tab=…), so a reload or a
    // shared link lands on the same place.
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      next.set('edit', String(d.id));
      if (startTab === defaultTab(d)) next.delete('tab'); else next.set('tab', startTab);
      return next;
    }, { replace: true });
    initForm(d);
    setConfigManual(d.manual_config || !!d.manual_artifact);
    setSavedNote(null);
    setTakeoverPlan(null);
    setTakeoverError('');
    // The list flag misses some ways a domain becomes manual (accepted drift,
    // a pinned rollback); the config endpoint knows them all.
    openDomainId.current = d.id;
    // Cert-only domains have no generated config to ask about.
    if (!d.cert_only) api.getDomainConfig(d.id)
      .then((cfg) => { if (openDomainId.current === d.id) setConfigManual(cfg.manual); })
      .catch(() => { /* keep the list flag */ });
    setErrorPageView(null);
    setEditErrorPage(null);
    if (!d.cert_only) loadErrorPage(d.id);
    maintenance.open(d.cert_only ? null : d.id);
  }

  function loadErrorPage(id: number) {
    setErrorPageLoadError('');
    api.getDomainErrorPage(id)
      .then((v) => {
        if (openDomainId.current !== id) return;
        setErrorPageView(v);
        setEditErrorPage(domainErrorPageDraft(v));
      })
      .catch((err) => { if (openDomainId.current === id) setErrorPageLoadError(errMessage(err, t('domainErrorPage.loadFailed'))); });
  }

  // Deep links: ?new=1 (optionally &server=<id>&port=<n>&subdomain=<label>&zone=<id|name>) opens the create
  // dialog and is dropped after use. ?edit=<domainId>[&tab=<tab>] opens that
  // domain's settings once the list has loaded and stays in the URL while the
  // dialog is open, so reload and Back behave.
  const wantTab = searchParams.get('tab');
  useEffect(() => {
    // Not before the list is there: a failed first load is not "domain not found".
    if (loading || !hasData.current) return;
    if (wantNew) {
      openCreate({
        server: searchParams.get('server') ?? undefined,
        port: searchParams.get('port') ?? undefined,
        subdomain: searchParams.get('subdomain') ?? undefined,
        zone: searchParams.get('zone') ?? undefined,
      });
      setSearchParams((prev) => {
        const next = new URLSearchParams(prev);
        ['new', 'server', 'port', 'subdomain', 'zone'].forEach((k) => next.delete(k));
        return next;
      }, { replace: true });
    }
    if (wantEdit === null) {
      // Back (or a link) removed ?edit while the dialog was open.
      if (detailDomain && !discardConfirm) closeDetail();
      return;
    }
    if (detailDomain && String(detailDomain.id) === wantEdit) {
      const tab = (wantTab ?? defaultTab(detailDomain)) as EditTab;
      if (tab !== editTab && tabsOf(detailDomain).includes(tab)) setEditTab(tab);
      return;
    }
    const target = domains.find((d) => String(d.id) === wantEdit);
    if (target) openDetail(target, (wantTab ?? undefined) as EditTab | undefined);
    else {
      toast.error(t('domains.linkNotFound'));
      setSearchParams((prev) => {
        const next = new URLSearchParams(prev);
        next.delete('edit'); next.delete('tab');
        return next;
      }, { replace: true });
    }
    // openCreate/openDetail/closeDetail only read state that the deps already cover.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wantNew, wantEdit, wantTab, loading, domains, setSearchParams, toast, t]);

  function selectTab(tab: EditTab) {
    setEditTab(tab);
    setParam('tab', detailDomain && tab === defaultTab(detailDomain) ? '' : tab);
  }

  const currentForm = formFingerprint({
    serverId: editServer, port: editPort, scheme: editScheme,
    websocket: editWebsocket, forceHttps: editForceHttps, maxBody: editMaxBody, proxied: editProxied,
    accessLog: editAccessLog, errorLogLevel: editErrorLogLevel, wildcard: editWildcard,
    headers: editHeaders, routes: editRoutes,
  });
  const dirtyTabs = editBaseline ? FORM_TABS.filter((tab) => currentForm[tab] !== editBaseline[tab]) : [];
  const portInvalid = !!detailDomain && !detailDomain.cert_only && !validPort(editPort);
  const bodyInvalid = editMaxBody.trim() !== '' && !BODY_SIZE_RE.test(editMaxBody);
  const routeProblems = editRoutes.map((r) => routePathProblem(r, editRoutes));
  const routePortInvalid = editRoutes.map((r) => r.port.trim() !== '' && !validPort(r.port));
  const routesInvalid = routeProblems.some(Boolean) || routePortInvalid.some(Boolean);
  const backupsDirty = editBackups.join(',') !== backupsBaseline.join(',');
  const errorPageDirty = !!errorPageView && editErrorPage !== domainErrorPageDraft(errorPageView);
  const errorPageInvalid = !!errorPageView && domainErrorPageProblem(editErrorPage, errorPageView.max_bytes) !== '';
  const accessTabsDirty = accessDraft && accessBaseline ? accessDirtyTabs(accessDraft, accessBaseline) : { headers: false, access: false };
  const accessChanged = accessTabsDirty.headers || accessTabsDirty.access;
  const accessProblems = accessDraft ? accessErrors(accessDraft) : {};
  // What the access fields show: errors of fields already left, all of them
  // after a Save attempt, and whatever the API refused.
  const accessShown: Record<string, string> = { ...accessApiErrors };
  for (const [key, msg] of Object.entries(accessProblems)) {
    if (saveAttempted || accessTouched.has(key)) accessShown[key] = msg;
  }
  // Every tab with an unsaved edit, in tab order, for the footer and the dots.
  const unsavedLabels = unsavedTabs(dirtyTabs, {
    maintenance: maintenance.dirty, backups: backupsDirty, errorPage: errorPageDirty,
    access: accessTabsDirty.access, headers: accessTabsDirty.headers,
  });
  const detailDirty = !!detailDomain && unsavedLabels.length > 0;
  // Problems per tab. The form fields mark themselves as they are typed; the
  // access fields count once they are shown.
  const errorCount: Partial<Record<EditTab, number>> = {};
  const addErrors = (tab: EditTab, n: number) => { if (n > 0) errorCount[tab] = (errorCount[tab] ?? 0) + n; };
  addErrors('general', (portInvalid ? 1 : 0) + (maintenance.problem ? 1 : 0));
  addErrors('advanced', (bodyInvalid ? 1 : 0) + (errorPageInvalid ? 1 : 0));
  addErrors('routes', routeProblems.filter((p, i) => p && (editRoutes[i].path !== '' || saveAttempted)).length + routePortInvalid.filter(Boolean).length);
  for (const key of Object.keys(accessShown)) addErrors(accessErrorTab(key), 1);
  const errorTabs = EDIT_TABS.filter((tab) => (errorCount[tab] ?? 0) > 0);
  const shownErrors = errorTabs.reduce((n, tab) => n + (errorCount[tab] ?? 0), 0);
  // Any problem at all, shown or not yet: Save then goes to it instead of the API.
  const saveBlocked = portInvalid || bodyInvalid || routesInvalid || errorPageInvalid || maintenance.problem !== '' || Object.keys(accessProblems).length > 0;
  // Links inside the dialog (Edit in Config, Open agent, …) ask first while
  // something is unsaved.
  const guard = useUnsavedGuard(detailDirty);

  const touchAccess = (key: string) => setAccessTouched((prev) => (prev.has(key) ? prev : new Set(prev).add(key)));
  const changeAccess = (next: AccessDraft) => { setAccessDraft(next); setAccessApiErrors({}); };
  // Other domains whose access settings can be copied into this one.
  const copyOptions = detailDomain
    ? domains.filter((x) => x.id !== detailDomain.id && !x.cert_only && hasAccessSettings(x.proxy_config))
      .map((x) => ({ id: x.id, fqdn: fqdnOf(x) }))
      .sort((a, b) => naturalCompare(a.fqdn, b.fqdn))
    : [];
  function copyAccess(fromId: number) {
    const src = domains.find((x) => x.id === fromId);
    if (!src || !accessDraft) return;
    changeAccess(copyAccessFrom(accessDraft, src.proxy_config, { id: src.id, fqdn: fqdnOf(src) }));
    toast.push(t('domains.accessCopied', { fqdn: fqdnOf(src) }), 'info');
  }

  function startRename() {
    if (!liveDomain) return;
    setRenameError('');
    setRename({ sub: liveDomain.subdomain, zone: liveDomain.zone_id });
  }
  const renameTaken = rename && detailDomain
    ? domains.find((x) => x.id !== detailDomain.id && x.zone_id === rename.zone && x.subdomain.toLowerCase() === rename.sub.trim().toLowerCase())
    : undefined;
  const renameUnchanged = !!rename && !!detailDomain && rename.sub.trim() === detailDomain.subdomain && rename.zone === detailDomain.zone_id;
  async function clearPathRewrite() {
    if (!detailDomain) return;
    const id = detailDomain.id;
    setRewriteClearing(true);
    try {
      await api.updateDomain(id, { proxy_config: { path_strip: null, path_rewrite: null } });
      const fresh = await api.getDomain(id).catch(() => null);
      if (fresh && openDomainId.current === id) setDetailDomain(fresh);
      setRewriteConfirm(false);
      toast.success(t('domains.pathRewrite.removed'));
      fetchData();
      followDomain(id, notPending);
    } catch (err) {
      toast.error(errMessage(err, t('domains.saveFailed')));
    } finally {
      setRewriteClearing(false);
    }
  }

  // Renames only the name: unsaved edits on the tabs stay drafts.
  async function handleRename() {
    if (!detailDomain || !rename) return;
    const id = detailDomain.id;
    const sub = rename.sub.trim();
    setRenaming(true);
    setRenameError('');
    try {
      await api.updateDomain(id, {
        ...(sub !== detailDomain.subdomain ? { subdomain: sub } : {}),
        ...(rename.zone !== detailDomain.zone_id ? { zone_id: rename.zone } : {}),
      });
      const fresh = await api.getDomain(id).catch(() => null);
      if (fresh && openDomainId.current === id) setDetailDomain(fresh);
      toast.success(t('domains.renamed', { fqdn: domainFqdn(sub, getZoneName(rename.zone)) }));
      setRename(null);
      fetchData();
      followDomain(id, notPending);
      void refreshAttention();
    } catch (err) {
      setRenameError(errMessage(err, t('domains.renameFailed')));
    } finally {
      setRenaming(false);
    }
  }

  function closeDetail() {
    openDomainId.current = null;
    setDiscardConfirm(false);
    setDetailDomain(null);
    setSavedNote(null);
    setRetry(null);
    setSearchParams((prev) => {
      if (!prev.has('edit') && !prev.has('tab')) return prev;
      const next = new URLSearchParams(prev);
      next.delete('edit'); next.delete('tab');
      return next;
    }, { replace: true });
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
      case 'access': return t('domains.tabAccess');
      case 'failover': return t('failover.tab');
      case 'certificate': return t('domains.tabCertificate');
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
      followDomain(detailDomain.id, notPending);
      void refreshAttention();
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
    const rec = domainDnsRecord(d);
    if (rec === 'none') return t('domains.dnsNone');
    return rec === 'managed' ? t('domains.dnsManaged') : t('domains.dnsAdopted');
  }

  // One Save for the whole dialog: the form tabs and Access go out in one
  // PUT, a changed backup list, error page and maintenance right after it.
  // The dialog stays open, takes the saved state as its new baseline and
  // shows the live status.
  async function handleSaveDetail() {
    if (!detailDomain) return;
    const certOnly = !!detailDomain.cert_only;
    if (saveBlocked) {
      // Save stays clickable: it reveals every problem and goes to the first.
      setSaveAttempted(true);
      const accessTabs = new Set<EditTab>(Object.keys(accessProblems).map(accessErrorTab));
      const firstTab = EDIT_TABS.find((tab) =>
        (tab === 'general' && (portInvalid || maintenance.problem !== '')) || (tab === 'advanced' && (bodyInvalid || errorPageInvalid)) || (tab === 'routes' && routesInvalid) || accessTabs.has(tab));
      if (firstTab) selectTab(firstTab);
      window.setTimeout(() => {
        const el = document.querySelector<HTMLElement>('[role="dialog"] [aria-invalid="true"]');
        el?.focus();
        el?.scrollIntoView({ block: 'center', behavior: 'smooth' });
      }, 50);
      return;
    }
    const id = detailDomain.id;
    const formChanged = dirtyTabs.length > 0 || accessChanged;
    const serverChanged = !!editServer && editServer !== detailDomain.server_id;
    const movedTo = serverChanged && moveTarget ? moveTarget.agentName : '';
    let formSaved = false;
    let maintenanceFailed = false;
    let savedWarnings: TunnelWarning[] = [];
    setEditLoading(true);
    setEditRefusal(null);
    try {
      if (formChanged) {
        const proxiedChanged = !certOnly && zoneSupportsProxy(detailDomain.zone_id) &&
          editProxied !== proxiedChoice(detailDomain.proxied);
        const port = Number(editPort);
        const portChanged = !certOnly && port !== detailDomain.port;
        const schemeChanged = !certOnly && editScheme !== (detailDomain.proxy_config?.upstream_scheme === 'https' ? 'https' : '');
        const copyPasswordFrom = accessChanged && accessDraft ? accessPasswordFrom(accessDraft) : undefined;
        const switches = switchChanges(filledSwitches, { websocket: editWebsocket, force_https: editForceHttps });
        const proxyConfig: ProxyConfigUpdate = {
          ...proxyConfigChanges(detailDomain.proxy_config, {
            ...switches,
            max_body_size: editMaxBody, custom_request_headers: editHeaders,
            access_log: editAccessLog, error_log_level: editErrorLogLevel,
            routes: certOnly ? undefined : editRoutes,
            tls_wildcard: editWildcard,
          }),
          ...(schemeChanged ? { upstream_scheme: editScheme || null } : {}),
          ...(accessChanged && accessDraft && accessBaseline ? accessPatch(accessDraft, accessBaseline) as ProxyConfigUpdate : {}),
        };
        // basic_auth_from: a password copied from another domain is taken
        // over on the server, since the browser never sees the hash.
        const body: Parameters<typeof api.updateDomain>[1] & { basic_auth_from?: number } = {
          ...(serverChanged ? { server_id: editServer } : {}),
          ...(portChanged ? { port } : {}),
          ...(proxiedChanged ? { proxied: proxiedValue(editProxied) } : {}),
          ...switches,
          proxy_config: Object.keys(proxyConfig).length > 0 ? proxyConfig : undefined,
          ...(copyPasswordFrom !== undefined ? { basic_auth_from: copyPasswordFrom } : {}),
        };
        const saved = await api.updateDomain(id, body);
        savedWarnings = tunnelWarnings(saved);
        formSaved = true;
      }
      if (backupsDirty) await api.setDomainBackups(id, editBackups);
      if (errorPageDirty) {
        const v = await api.updateDomainErrorPage(id, editErrorPage);
        if (openDomainId.current === id) {
          setErrorPageView(v);
          setEditErrorPage(domainErrorPageDraft(v));
        }
      }
      if (maintenance.dirty) {
        maintenanceFailed = true;
        await maintenance.save();
        maintenanceFailed = false;
      }
      const fresh = await api.getDomain(id).catch(() => null);
      if (openDomainId.current === id && fresh) {
        setDetailDomain(fresh);
        initForm(fresh);
      }
      setFailoverReload((n) => n + 1);
      setEditWarnings(savedWarnings);
      setSavedNote({ text: movedTo ? t('domains.savedMoving', { agent: movedTo }) : t('domains.savedInline'), at: Date.now() });
      if (configManual && formChanged) toast.push(t('domains.updatedManual'), 'info');
      fetchData();
      followDomain(id, notPending);
      void refreshAttention();
    } catch (err) {
      // A refused access field is shown at the field, on its tab; a domain
      // the agent's tunnel cannot carry gets its reason above the form.
      const refusal = !formSaved && err instanceof ApiError ? tunnelRefusal(err.data) : null;
      if (refusal) setEditRefusal(refusal);
      const accessErr = formSaved || maintenanceFailed ? undefined : accessErrorFromApi(err);
      if (accessErr) {
        setAccessApiErrors(accessErr);
        selectTab(accessErrorTab(Object.keys(accessErr)[0]));
      }
      if (maintenanceFailed) selectTab('general');
      toast.error(errMessage(err, maintenanceFailed ? t('maintenance.saveFailed') : backupsDirty && (formSaved || !formChanged) ? t('failover.saveFailed') : t('domains.saveFailed')));
      // The settings went through but something after them did not: take the
      // saved settings as the new baseline and keep the backup list as edited.
      if (formSaved || maintenanceFailed) {
        const fresh = await api.getDomain(id).catch(() => null);
        if (openDomainId.current === id && fresh) {
          setDetailDomain(fresh);
          initForm(fresh, true);
        }
        fetchData();
      }
    } finally {
      setEditLoading(false);
    }
  }

  // The inline "Saved" fades after a few seconds or with the next edit.
  useEffect(() => {
    if (!savedNote) return;
    const id = window.setTimeout(() => setSavedNote(null), SAVED_NOTE_MS);
    return () => window.clearTimeout(id);
  }, [savedNote]);
  useEffect(() => { if (detailDirty) setSavedNote(null); }, [detailDirty]);

  // Runs the domain's push, DNS pass and certificate issuance again now. The
  // dialog stays open; a few seconds later the callout says whether the
  // problem is still there, or a toast says it is fixed.
  async function handleRetry(d: Domain) {
    setRetrying(true);
    try {
      const res = await api.retryDomain(d.id);
      if (res.pushed.length === 0 && (res.offline?.length ?? 0) > 0) {
        toast.push(t('domains.retryOffline', { agents: res.offline!.join(', ') }), 'info');
      }
      setRetry({ id: d.id, at: Date.now(), checked: false });
      fetchData();
      // A retry that fixed the domain shows as soon as it is active; one that
      // did not is reported when the follow-up runs out (about 4 s).
      followDomain(d.id, (status) => status === 'active', () => {
        void refreshAttention();
        setRetry((r) => (r && r.id === d.id ? { ...r, checked: true } : r));
      }, 'retry');
    } catch (err) {
      toast.error(errMessage(err, t('domains.retryFailed')));
    } finally {
      setRetrying(false);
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
        followDomain(d.id, (status) => status === undefined);
        void refreshAttention();
      },
      onUndo: restore,
      failMessage: t('domains.deleteFailed'),
    });
  }

  function deleteMessage(d: Domain) {
    let msg: string;
    if (d.cert_only) msg = t('domains.deleteMsgCertOnly', { fqdn: fqdnOf(d) });
    else if (d.proxy_config?.tls_wildcard) msg = t('domains.deleteMsgWildcard', { fqdn: fqdnOf(d), zone: getZoneName(d.zone_id) });
    else msg = t('domains.deleteMsg', { fqdn: fqdnOf(d) });
    const rec = domainDnsRecord(d);
    if (!d.cert_only && rec !== 'none') {
      msg += ' ' + (rec === 'managed' ? t('domains.deleteMsgDnsManaged') : t('domains.deleteMsgDnsKept'));
    }
    // The versions go with the domain; one generated version is nothing to miss.
    const versions = artifactByDomain.get(d.id)?.live_version ?? 0;
    if (versions > 1) msg += ' ' + t('domains.deleteMsgHistory', { count: versions });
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
        const gone = targets.filter((_, i) => results[i].status === 'fulfilled');
        startFollowUp('bulk-delete', fetchData, { settled: () => gone.every((d) => !statusById.current.has(d.id)) });
        void refreshAttention();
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
    const withRecord = selectedRows.filter((d) => !d.cert_only && domainDnsRecord(d) !== 'none');
    const managed = withRecord.filter((d) => domainDnsRecord(d) === 'managed').length;
    const kept = withRecord.length - managed;
    const dns = [
      managed > 0 ? t('domains.bulkDnsManaged', { count: managed }) : '',
      kept > 0 ? t('domains.bulkDnsKept', { count: kept }) : '',
    ].filter(Boolean).join(' ');
    lines.push('');
    if (dns) lines.push(dns);
    if (selectedRows.some((d) => (artifactByDomain.get(d.id)?.live_version ?? 0) > 1)) lines.push(t('domains.bulkMsgHistory'));
    lines.push(t('domains.deleteUndoHint'));
    return lines.join('\n');
  }

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted" role="status">{t('common.loading')}</div>;

  // Central-TLS domains get no certificate while no ACME email is set. Test
  // mode issues self-signed ones without it, so the warning stays away there.
  const showAcmeWarning = !acmeConfigured && !dryRun && domains.some(usesCentralTLS);

  // With everything in one status the chips would only repeat the count.
  const showStatusChips = statusFilter !== 'all' || STATUS_FILTERS.filter((s) => s !== 'all' && statusCount(s) > 0).length > 1;
  const allSelected = filtered.length > 0 && filtered.every((d) => selected.has(d.id));
  const toggleAll = (on: boolean) => setSelected(on ? new Set(filtered.map((d) => d.id)) : new Set());
  const serverFilterInfo = serverFilter ? getServerInfo(serverFilter) : undefined;

  const chip = 'inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium';
  // "Maintenance" next to the status: the domain is fine, it answers 503 on purpose.
  const maintenanceChip = (d: Domain) => {
    if (!maintenanceActive(d.maintenance, Date.now())) return null;
    const until = d.maintenance?.until;
    return (
      <span title={until ? t('maintenance.chipUntil', { time: new Date(until).toLocaleString() }) : t('maintenance.chipTitle')}
        className={cn(chip, 'bg-warning-soft text-warning-fg')}>{t('maintenance.chip')}</span>
    );
  };
  // A small "open the site" icon next to a name; cert-only domains serve nothing here.
  const openSite = (d: Domain, fqdn: string) => (d.cert_only ? null : (
    <a href={siteUrl(d, fqdn)} target="_blank" rel="noreferrer" aria-label={t('domains.openSiteAria', { fqdn })} title={t('domains.openSite')}
      className="inline-flex h-6 w-6 flex-shrink-0 items-center justify-center rounded-md text-fg-faint transition-colors hover:bg-surface-2 hover:text-fg">
      <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
    </a>
  ));
  const protectedTitle = (d: Domain) => [
    d.proxy_config?.basic_auth ? t('domains.protectedPassword') : '',
    d.proxy_config?.ip_allowlist?.length ? t('domains.protectedAllowlist', { count: d.proxy_config.ip_allowlist.length }) : '',
  ].filter(Boolean).join(' · ');
  const nameExtras = (d: Domain, info: RowInfo) => (
    <>
      {isProtected(d.proxy_config) && (
        <span title={protectedTitle(d)} className={cn(chip, 'bg-surface-2 text-fg-muted')}>
          <Lock className="h-3 w-3" aria-hidden="true" />{t('domains.protectedChip')}
        </span>
      )}
      {d.proxied === true && (
        <span title={t('domains.proxiedBadgeTitle')} className={cn(chip, 'bg-warning-soft text-warning-fg')}>{t('domains.proxiedBadge')}</span>
      )}
      {d.cert_only && <span className={cn(chip, 'bg-surface-2 text-fg-muted')}>{t('domains.certOnlyChip')}</span>}
      {info.pinned && (
        <span title={t('domains.manualChipTitle')} className={cn(chip, 'bg-info-soft text-info-fg')}>{t('domains.manualChip')}</span>
      )}
      {info.drifted && (
        <Link to={`/config?artifact=dom-${d.id}`} title={t('domains.driftChipTitle')}
          className={cn(chip, 'bg-warning-soft text-warning-fg hover:underline')}>{t('domains.driftChip')}</Link>
      )}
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
      {info.ipv6Only && (
        <span title={t('anchorFamilies.warnBody')} className={cn(chip, 'bg-warning-soft text-warning-fg')}>{t('anchorFamilies.chip')}</span>
      )}
      {info.servingAgent && <ReachabilityChip agent={info.servingAgent} rows={info.reach} className={chip} />}
    </>
  );
  // Status plus, for problems, the reason in one line, so an operator does not
  // have to open every red row to learn why.
  const statusCell = (d: Domain, info: RowInfo) => {
    // "No certificate" already shows in the HTTPS chip next to it.
    const reason = info.certInChip ? undefined : info.reason;
    return (
      <div className="min-w-0">
        <span className="inline-flex flex-wrap items-center gap-1.5"><StatusBadge status={info.status} />{maintenanceChip(d)}</span>
        {reason && (
          <p title={info.reasonRaw ?? reason} className={cn('mt-1 line-clamp-2 max-w-72 break-words text-xs', info.status === 'degraded' ? 'text-warning-fg' : 'text-danger-fg')}>
            {reason}
          </p>
        )}
      </div>
    );
  };
  // A click anywhere on a row opens its dialog, except on the row's own
  // controls (checkbox, links, buttons).
  const openFromRow = (e: MouseEvent, d: Domain) => {
    if ((e.target as HTMLElement).closest('a, button, input, label, select')) return;
    if (window.getSelection()?.toString()) return;
    openDetail(d);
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
  const createPortInvalid = !createCertOnly && !validPort(createPort);

  const manualActive = configManual || !!liveDomain?.manual_config || !!liveDomain?.manual_artifact;
  const detailInfo = liveDomain ? infoOf(liveDomain) : undefined;
  const servingSince = detailInfo?.servingAgent?.last_seen;

  // Server choices for create and the Target block, grouped by agent order.
  const serverOptions = agents
    .filter((a) => a.status !== 'pending')
    .flatMap((a) => allServers.filter((s) => s.agent_id === a.id));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('domains.title')}</h1>
        </div>
        <Button onClick={() => openCreate()} disabled={!!loadError && !lastOkAt}>
          <Plus className="h-4 w-4" aria-hidden="true" />
          {t('domains.newDomain')}
        </Button>
      </div>

      {loadError && !lastOkAt ? (
        <LoadError error={loadError} what={t('domains.title')} onRetry={() => { setLoading(true); fetchData(); }} />
      ) : (
        <>
          {stale && (
            <p className="flex flex-wrap items-center gap-x-2 text-sm text-warning-fg" role="status">
              {t('domains.stale', { time: seen(lastOkAt ?? undefined) })}
              <button type="button" onClick={fetchData} className="font-medium underline underline-offset-2 hover:no-underline">{t('common.retry')}</button>
            </p>
          )}

          {showAcmeWarning && (
            <p role="status" className="flex flex-wrap items-center gap-x-2 rounded-lg bg-warning-soft px-3 py-2 text-sm text-warning-fg">
              <span>{t('domains.acmeWarningLine')}</span>
              <Link to="/settings#tls" className="font-semibold underline underline-offset-2 hover:no-underline">{t('domains.acmeWarningLink')}</Link>
            </p>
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
              {(showStatusChips || protectedCount > 0 || protectedOnly) && (
              <div className="-mx-4 flex gap-1.5 overflow-x-auto px-4 sm:mx-0 sm:flex-wrap sm:overflow-visible sm:px-0" role="group" aria-label={t('domains.filtersLabel')}>
                {showStatusChips && STATUS_FILTERS.map((s) => {
                  const active = statusFilter === s;
                  const count = statusCount(s);
                  if (count === 0 && !active && !ALWAYS_SHOWN_FILTERS.has(s)) return null;
                  return (
                    <button key={s} type="button" onClick={() => setStatusFilter(s)} aria-pressed={active}
                      className={cn(
                        'inline-flex h-10 flex-shrink-0 items-center gap-1.5 rounded-lg border px-3 text-sm font-medium transition-colors sm:h-8',
                        active
                          ? 'border-accent bg-accent-soft text-fg'
                          : 'border-border bg-surface text-fg-muted hover:bg-surface-2 hover:text-fg',
                        !active && count === 0 && s !== 'all' && 'text-fg-faint',
                      )}>
                      {s === 'all' ? t('domains.filterAll') : s === 'not_served' ? t('domains.notServed') : t('status.' + s)}
                      <span className={cn('tabular-nums text-xs', active ? 'text-fg-muted' : 'text-fg-faint')}>{count}</span>
                    </button>
                  );
                })}
                {(protectedCount > 0 || protectedOnly) && (
                  <button type="button" onClick={() => setParam('protected', protectedOnly ? '' : '1')} aria-pressed={protectedOnly}
                    className={cn(
                      'inline-flex h-10 flex-shrink-0 items-center gap-1.5 rounded-lg border px-3 text-sm font-medium transition-colors sm:h-8',
                      protectedOnly ? 'border-accent bg-accent-soft text-fg' : 'border-border bg-surface text-fg-muted hover:bg-surface-2 hover:text-fg',
                      showStatusChips && 'sm:ml-2',
                    )}>
                    <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                    {t('domains.protectedChip')}
                    <span className={cn('tabular-nums text-xs', protectedOnly ? 'text-fg-muted' : 'text-fg-faint')}>{protectedCount}</span>
                  </button>
                )}
              </div>
              )}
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
              description={domains.length === 0 ? (serverOptions.length === 0 ? t('domains.emptyNoServers') : t('domains.noneYetBody')) : t('domains.noMatchesBody')}
              action={domains.length === 0
                ? serverOptions.length === 0
                  ? <Link to="/servers?add=1&next=domain" className={buttonClass('primary', 'md')}><Plus className="h-4 w-4" aria-hidden="true" />{t('domains.addServer')}</Link>
                  : <Button onClick={() => openCreate()}>{t('domains.createDomain')}</Button>
                : filtersActive ? <Button variant="secondary" onClick={clearFilters}>{t('domains.clearFilters')}</Button> : undefined}
            />
          ) : (
            <>
              {/* Phones: one compact card per domain; tapping it opens the dialog. */}
              <ul className="space-y-2 sm:hidden">
                {filtered.map((d) => {
                  const info = infoOf(d);
                  const isSel = selected.has(d.id);
                  return (
                    <li key={d.id} onClick={(e) => openFromRow(e, d)}
                      className={cn('cursor-pointer rounded-xl border bg-surface shadow-card', isSel ? 'border-accent' : 'border-border')}>
                      <div className="flex items-start gap-0.5 py-1 pl-0.5 pr-0.5">
                        <label className="flex h-10 w-10 flex-shrink-0 cursor-pointer items-center justify-center">
                          <input type="checkbox" className="block h-4 w-4" checked={isSel} onChange={() => toggleSelected(d.id)}
                            aria-label={t('domains.selectOne', { fqdn: info.fqdn })} />
                        </label>
                        <div className="min-w-0 flex-1 py-2">
                          {/* The reason gets its own line below, so the name keeps the width. */}
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex min-w-0 items-center gap-0.5">
                              <button type="button" onClick={() => openDetail(d)} className="min-w-0 text-left font-medium text-fg hover:underline">
                                <FqdnText fqdn={info.fqdn} />
                              </button>
                              {openSite(d, info.fqdn)}
                            </div>
                            <span className="flex flex-shrink-0 items-center gap-1.5">{maintenanceChip(d)}<StatusBadge status={info.status} /></span>
                          </div>
                          {info.reason && !info.certInChip && (
                            <p title={info.reasonRaw ?? info.reason}
                              className={cn('mt-0.5 line-clamp-2 text-xs', info.status === 'degraded' ? 'text-warning-fg' : 'text-danger-fg')}>
                              {info.reason}
                            </p>
                          )}
                          <p className="mt-0.5 truncate text-xs text-fg-muted" title={info.targetTitle}>
                            {info.target !== '—' && <><span className="font-mono">{info.target}</span> · </>}{info.agentName}
                          </p>
                          <div className="mt-1 flex items-center gap-1.5 overflow-x-auto whitespace-nowrap text-xs text-fg-muted">
                            {agentExtras(info)}
                            {nameExtras(d, info)}
                            <CertificateChip cert={info.cert} compact />
                            {!d.cert_only && <span className="text-fg-faint">{seen(d.last_synced)}</span>}
                          </div>
                        </div>
                        <button type="button" onClick={() => setDeleteTarget(d)}
                          aria-label={t('domains.deleteAria', { fqdn: info.fqdn })} title={t('domains.deleteAria', { fqdn: info.fqdn })}
                          className="flex h-10 w-10 flex-shrink-0 items-center justify-center rounded-lg text-fg-faint transition-colors hover:bg-danger-soft hover:text-danger-fg">
                          <Trash2 className="h-4 w-4" aria-hidden="true" />
                        </button>
                      </div>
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
                      <th className="px-4 py-3">{t('domains.colHttps')}</th>
                      {sortHeader('synced', t('domains.colSynced'))}
                      <th className="px-4 py-3"><span className="sr-only">{t('domains.colActions')}</span></th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {filtered.map((d) => {
                      const info = infoOf(d);
                      const isSel = selected.has(d.id);
                      return (
                        <tr key={d.id} onClick={(e) => openFromRow(e, d)}
                          className={cn('cursor-pointer transition-colors', isSel ? 'bg-accent-soft/50' : 'hover:bg-surface-2')}>
                          <td className="p-0 align-middle">
                            <label className="flex h-12 w-12 cursor-pointer items-center justify-center">
                              <input type="checkbox" className="block h-4 w-4" checked={isSel} onChange={() => toggleSelected(d.id)}
                                aria-label={t('domains.selectOne', { fqdn: info.fqdn })} />
                            </label>
                          </td>
                          <td className="px-4 py-2 align-middle">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="inline-flex items-center gap-0.5">
                                <button type="button" onClick={() => openDetail(d)} className="text-left font-medium text-fg hover:underline">
                                  <FqdnText fqdn={info.fqdn} />
                                </button>
                                {openSite(d, info.fqdn)}
                              </span>
                              {nameExtras(d, info)}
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
                          <td className="px-4 py-2 align-middle"><CertificateChip cert={info.cert} compact /></td>
                          <td className="whitespace-nowrap px-4 py-2 align-middle text-xs text-fg-muted">{d.cert_only ? '—' : seen(d.last_synced)}</td>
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
        onClose={requestCloseCreate}
        title={t('domains.createTitle')}
        footer={
          <>
            {createMissing.length > 0 && (
              <span className="min-w-0 flex-1 text-xs text-fg-muted">{t('domains.stillNeeded', { fields: createMissing.join(', ') })}</span>
            )}
            <div className="ml-auto flex flex-shrink-0 gap-2">
              <Button variant="secondary" onClick={requestCloseCreate}>{t('common.cancel')}</Button>
              <Button onClick={handleCreate} loading={createLoading} disabled={createMissing.length > 0 || createPortInvalid || !!createDuplicate || createApexRefused}>{t('domains.create')}</Button>
            </div>
          </>
        }
      >
        <div className="space-y-4">
          {createError && <Callout tone="danger">{createError}</Callout>}
          {createRefusal && <TunnelRefusalCallout refusal={createRefusal} />}
          {/* The mode decides which of the fields below exist, so it comes first. */}
          <div role="radiogroup" aria-label={t('domains.modeLabel')} className="grid grid-cols-2 gap-2">
            {([false, true] as const).map((certOnly) => {
              const active = createCertOnly === certOnly;
              const label = certOnly ? t('domains.modeCertOnly') : t('domains.modeProxy');
              return (
                <div key={String(certOnly)}
                  className={cn('flex items-center rounded-lg border pr-2 transition-colors',
                    active ? 'border-accent bg-accent-soft/60' : 'border-border-input hover:bg-surface-2')}>
                  <button type="button" role="radio" aria-checked={active} onClick={() => setCreateCertOnly(certOnly)}
                    className="flex min-w-0 flex-1 items-center gap-2 py-2.5 pl-3 text-left text-sm font-medium text-fg">
                    <span className={cn('flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-full border', active ? 'border-accent' : 'border-border-strong')} aria-hidden="true">
                      {active && <span className="h-2 w-2 rounded-full bg-accent" />}
                    </span>
                    {label}
                  </button>
                  <TextTip label={label} text={certOnly ? t('domains.modeCertOnlyDesc') : t('domains.modeProxyDesc')} />
                </div>
              );
            })}
          </div>
          <Field label={t('domains.subdomain')} htmlFor="create-subdomain"
            hint={createDuplicate ? (
              <span className="text-danger-fg">
                {t('domains.duplicate', { fqdn: domainFqdn(createSub.trim(), getZoneName(createZone)) })}{' '}
                <button type="button" className="font-medium underline underline-offset-2 hover:no-underline"
                  onClick={() => {
                    const dup = createDuplicate;
                    // The name itself is taken anyway; anything else typed would be lost.
                    if (createServer || createPort !== '80' || createCertOnly || createWebsocket || createWildcard) setOpenDupConfirm(dup);
                    else { closeCreate(); openDetail(dup); }
                  }}>{t('domains.duplicateOpen')}</button>
              </span>
            ) : createApexRefused
              ? <span className="text-danger-fg">{t('providerForm.apexRefused', { zone: getZoneName(createZone) })}</span>
              : createStripped
              ? <span className="text-info-fg">{t('domains.zoneStripped', { zone: createStripped })}</span>
              : createApexAddress
              ? t('domains.apexAddressHint', { zone: getZoneName(createZone) })
              : createSub && createZone ? t('domains.fqdnPreview', { fqdn: domainFqdn(createSub, getZoneName(createZone)) }) : t('domains.subdomainApexHint')}>
            <Input id="create-subdomain" value={createSub} aria-invalid={!!createDuplicate || createApexRefused} onChange={(e) => applySubdomain(e.target.value, createZone)} placeholder={t('domains.subdomainPh')} />
          </Field>
          <Field label={t('domains.zone')} help="zone" htmlFor="create-zone">
            <Select id="create-zone" value={createZone} onChange={(e) => { setCreateZone(e.target.value); if (createSub) applySubdomain(createSub, e.target.value); }}>
              <option value="">{t('domains.selectZone')}</option>
              {zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}
            </Select>
          </Field>
          <Field label={t('domains.server')} help="server" htmlFor="create-server">
            {serverOptions.length === 0 ? (
              <p className="flex flex-wrap items-center gap-x-2 text-sm text-fg-muted">
                {t('domains.noServersYet')}
                <Link to={addServerHref} className="inline-flex items-center gap-1 font-medium text-accent hover:underline"
                  onClick={(e) => { if (addServerLoses) { e.preventDefault(); setAddServerConfirm(true); } else setToAddServer(true); }}>
                  <Plus className="h-3.5 w-3.5" aria-hidden="true" />{t('domains.addServer')}
                </Link>
              </p>
            ) : (
              <Select id="create-server" value={createServer} onChange={(e) => {
                if (e.target.value !== NEW_SERVER) { setCreateServer(e.target.value); return; }
                // Same hand-off as "+ Add server" with no servers yet.
                if (addServerLoses) setAddServerConfirm(true);
                else { setToAddServer(true); navigate(addServerHref); }
              }}>
                <option value="">{t('domains.selectServer')}</option>
                {serverOptions.map((s) => <option key={s.id} value={s.id}>{serverLabel(s)}</option>)}
                <option value={NEW_SERVER}>{t('domains.newServerOption')}</option>
              </Select>
            )}
          </Field>
          {!createCertOnly && (
            <>
              <Field label={t('domains.port')} htmlFor="create-port"
                hint={createPortInvalid ? <span className="text-danger-fg">{t('domains.portInvalid')}</span> : undefined}>
                <Input id="create-port" type="number" inputMode="numeric" value={createPort} onChange={(e) => setCreatePort(e.target.value)} min={1} max={65535}
                  aria-invalid={createPortInvalid} className="sm:w-32" />
              </Field>
              <div>
                <span className="flex items-center gap-1.5"><Checkbox label={t('domains.websocket')} checked={createWebsocket} onChange={(e) => setCreateWebsocket(e.target.checked)} /><HelpTip term="websocket" /></span>
                <span className="flex items-center gap-1.5"><Checkbox label={t('domains.forceHttps')} checked={createForceHttps} onChange={(e) => setCreateForceHttps(e.target.checked)} /><HelpTip term="force-https" /></span>
                {!acmeConfigured && !dryRun && (
                  <p className="pl-6.5 text-xs text-fg-muted">
                    {t('domains.forceHttpsNoEmail')}{' '}
                    <Link to="/settings#tls" className="font-medium text-accent hover:underline">{t('domains.acmeWarningLink')}</Link>
                  </p>
                )}
              </div>
            </>
          )}
          {createOnTunnel && createTunnelAgent && (
            <Callout tone="info" title={t('tunnel.createOnEdgeTitle', { agent: createTunnelAgent.name })}>
              <p>{t('tunnel.createOnEdge')}</p>
              {subdomainLevels(createSub) > 1 && <p className="mt-1">{t('tunnel.createMultiLevel')}</p>}
            </Callout>
          )}
          {!createCertOnly && zoneSupportsProxy(createZone) && !createOnTunnel && (
            <Field label={t('domains.proxied')} htmlFor="create-proxied">
              <Select id="create-proxied" value={createProxied} onChange={(e) => setCreateProxied(e.target.value as ProxiedChoice)}>
                <option value="off">{t('domains.proxiedOff')}</option>
                <option value="on">{t('domains.proxiedOn')}</option>
              </Select>
            </Field>
          )}
          {!createCertOnly && zoneSupportsProxy(createZone) && createProxied === 'on' && !createOnTunnel && (
            <Callout tone="info">{t('domains.proxiedHelp')}</Callout>
          )}
          {wildcardEligible(createSub) && createZone && (
            <span className="flex items-center gap-1.5">
              <Checkbox label={t('domains.tlsWildcard')} checked={createWildcard} onChange={(e) => setCreateWildcard(e.target.checked)} />
              <TextTip label={t('domains.tlsWildcard')} text={t('domains.tlsWildcardHint', { zone: getZoneName(createZone) })} />
            </span>
          )}
          {createWildcard && wildcardEligible(createSub) && (
            <Callout tone="warning">{t('domains.tlsWildcardWarning')}</Callout>
          )}
          {createCertOnly && createSub && createZone && (
            <p className="text-xs text-fg-muted">
              {t('domains.certOnlyPath')}{' '}
              <span className="break-all font-mono">/var/lib/nurproxy-agent/certs/{domainFqdn(createSub, getZoneName(createZone))}.crt</span>
            </p>
          )}
        </div>
      </Modal>

      <ConfirmDialog
        open={addServerConfirm}
        onClose={() => setAddServerConfirm(false)}
        onConfirm={() => { setAddServerConfirm(false); setToAddServer(true); navigate(addServerHref); }}
        title={t('domains.discardTitle')}
        message={t('domains.addServerLoses')}
        confirmLabel={t('domains.addServerContinue')}
      />

      <ConfirmDialog
        open={createDiscard}
        onClose={() => setCreateDiscard(false)}
        onConfirm={closeCreate}
        title={t('domains.discardTitle')}
        message={t('domains.discardCreateMsg')}
        confirmLabel={t('domains.discardConfirm')}
        danger
      />

      <ConfirmDialog
        open={createGuard.pending}
        onClose={createGuard.stay}
        onConfirm={() => { closeCreate(); createGuard.proceed(); }}
        title={t('domains.discardTitle')}
        message={t('domains.discardCreateMsg')}
        confirmLabel={t('domains.discardConfirm')}
        danger
      />

      {/* Detail / edit modal — tabbed */}
      <Modal
        open={detailDomain !== null}
        onClose={requestCloseDetail}
        title={liveDomain ? fqdnOf(liveDomain) : ''}
        description={liveDomain ? (
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            {!liveDomain.cert_only && (
              <a href={siteUrl(liveDomain, fqdnOf(liveDomain))} target="_blank" rel="noreferrer"
                className="inline-flex items-center gap-1 font-medium text-accent hover:underline">
                {t('domains.openSite')}
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            )}
            <button type="button" onClick={startRename} disabled={editLoading || liveDomain.status === 'deleting'}
              className="font-medium text-accent hover:underline disabled:opacity-60">{t('domains.rename')}</button>
          </span>
        ) : undefined}
        wide
        footer={liveDomain && (
          <>
            <Button variant="danger-ghost" className="mr-auto" onClick={() => setDeleteTarget(liveDomain)}>
              <Trash2 className="h-4 w-4" aria-hidden="true" />
              <span className="hidden sm:inline">{t('common.delete')}</span>
            </Button>
            <div className="ml-auto flex min-w-0 items-center gap-3">
              <span className="min-w-0 text-right text-xs text-fg-muted" aria-live="polite">
                {shownErrors > 0 ? (
                  <span className="inline-flex items-center gap-1 font-medium text-danger-fg">
                    <AlertCircle className="h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" />
                    {t('domains.fixErrors', { count: shownErrors, tabs: errorTabs.map(tabLabel).join(', ') })}
                  </span>
                ) : unsavedLabels.length > 0
                  ? t('domains.unsavedIn', { tabs: unsavedLabels.map(tabLabel).join(', ') })
                  : savedNote && (
                    <span className="inline-flex items-center gap-1 text-success-fg">
                      <Check className="h-3.5 w-3.5" aria-hidden="true" />{savedNote.text}
                    </span>
                  )}
              </span>
              {/* The Certificate tab acts at once (renew, upload); Save only shows
                  there when another tab holds edits. */}
              {(editTab !== 'certificate' || unsavedLabels.length > 0) && (
                <Button className="flex-shrink-0" onClick={handleSaveDetail} loading={editLoading}
                  disabled={unsavedLabels.length === 0}>{t('domains.saveChanges')}</Button>
              )}
            </div>
          </>
        )}
      >
        {liveDomain && detailInfo && (() => {
          const d = liveDomain;
          const info = detailInfo;
          const rawProblem = d.error_msg || d.dns_error || '';
          const problem = info.status === 'not_served' || ((info.status === 'error' || info.status === 'degraded') && !!(info.reason || rawProblem));
          const described = info.reasonRaw ? describeReason(t, info.reasonRaw, domainReasonKind(d, info.reasonRaw)) : { text: info.reason ?? describeReason(t, rawProblem, domainReasonKind(d, rawProblem)).text, hint: undefined, helpHref: undefined };
          const cause = errorCause(rawProblem);
          // A refused DNS token already links to the provider settings; Learn
          // more goes to the docs on what the token needs instead.
          const helpHref = cause === 'dns_auth' && info.status !== 'not_served' ? DNS_AUTH_HELP : described.helpHref;
          const dnsRecord = domainDnsRecord(d);
          const ownsRecord = dnsRecord === 'managed';
          const canTakeover = !d.cert_only && !ownsRecord;
          const configLink = `/config?artifact=dom-${d.id}`;
          const actionLink = 'inline-flex items-center gap-1 font-medium underline underline-offset-2 hover:no-underline';
          const dnsBadge = dnsRecord === 'none' ? t('domains.dnsBadgeNone') : dnsRecord === 'managed' ? t('domains.dnsBadgeManaged') : t('domains.dnsBadgeAdopted');
          const tabs = tabsOf(d);
          const eligible = wildcardEligible(d.subdomain, d.ssl_mode, d.proxy_config?.tls_policy);
          // Not served: servers on other online agents that serve this zone
          // are a way out, as the new target or as a backup.
          const otherServers = info.status === 'not_served' && !info.backend && info.servingAgent && !d.cert_only
            ? serverOptions.filter((s) => s.agent_id !== info.servingAgent!.id && domainServing({ server_id: s.id }, agentOfServer) === 'served'
              && agentServesZone(s.agent_id, d.zone_id))
            : [];
          const canAddBackup = otherServers.length > 0 && editBackups.length < MAX_BACKUPS
            && otherServers.some((s) => !editBackups.some((b) => getServerInfo(b)?.agent_id === s.agent_id));
          const retried = retry && retry.id === d.id && retry.checked ? retry : null;
          // Set through the API only and deprecated: shown so the route explains itself, never edited here.
          const pathRewrite = d.cert_only ? '' : [
            d.proxy_config?.path_strip && t('domains.pathRewrite.strip', { path: d.proxy_config.path_strip }),
            d.proxy_config?.path_rewrite && t('domains.pathRewrite.rewrite', { path: d.proxy_config.path_rewrite }),
          ].filter(Boolean).join(', ');
          // The proxy's log explains a problem, so it is offered only next to one,
          // and only when the serving agent is connected and reported that file.
          const proxyLogPath = !d.cert_only && info.servingAgent?.status === 'adopted' ? agentLogPaths(info.servingAgent).proxy : undefined;
          return (
          <div className="space-y-5">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                <StatusBadge status={info.status} />
                {maintenanceChip(d)}
                {!d.cert_only && <span className="text-xs text-fg-muted">{t('domains.lastSynced', { time: seen(d.last_synced) })}</span>}
                {!d.cert_only && (
                  <span title={dnsOwner(d)} className={cn(chip, ownsRecord ? 'bg-surface-2 text-fg-muted' : 'bg-warning-soft text-warning-fg')}>{dnsBadge}</span>
                )}
                {info.servingAgent && <ReachabilityChip agent={info.servingAgent} rows={info.reach} className={chip} />}
                {canTakeover && !takeoverPlan && cause !== 'dns_conflict' && (
                  <button type="button" onClick={previewTakeover} disabled={takeoverLoading}
                    className="text-xs font-medium text-accent hover:underline disabled:opacity-60">{t('domains.takeoverPreview')}</button>
                )}
                <span className="ml-auto inline-flex items-center gap-x-3">
                  <Link to={activityLink('domain', String(d.id))} className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline">
                    <History className="h-3 w-3" aria-hidden="true" />
                    {t('domains.history')}
                  </Link>
                  {!d.cert_only && (
                    <Link to={configLink} className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline">
                      {t('domains.configHistory')}
                      <ArrowRight className="h-3 w-3" aria-hidden="true" />
                    </Link>
                  )}
                </span>
              </div>

              {info.ipv6Only && <IPv6OnlyWarning />}
              {editRefusal && <TunnelRefusalCallout refusal={editRefusal} />}
              <TunnelWarnings warnings={editWarnings} />
              {!d.cert_only && info.servingAgent && domainClientIPMissing(d, info.servingAgent) && <ClientIPNote agent={info.servingAgent} where="domain" />}
              {problem && (
                <Callout tone={info.status === 'degraded' ? 'warning' : 'danger'}>
                  <p className="break-words">
                    {described.text}
                    {info.status === 'not_served' && info.serving === 'agent_offline' && servingSince && (
                      <span> · {t('domains.offlineSince', { time: seen(servingSince) })}</span>
                    )}
                  </p>
                  {described.hint && <p className="mt-0.5 text-xs opacity-90">{described.hint}</p>}
                  {retried && (
                    <p className="mt-0.5 text-xs font-medium" role="status">
                      {t('domains.retriedStillFailing', { time: seen(new Date(retried.at).toISOString()) })}
                    </p>
                  )}
                  <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm">
                    {info.serving !== 'agent_offline' && !info.backend && (
                      <button type="button" onClick={() => handleRetry(d)} disabled={retrying || (!!retry && retry.id === d.id && !retry.checked)} className={cn(actionLink, 'disabled:opacity-60')}>
                        <RotateCw className={cn('h-3.5 w-3.5', (retrying || (!!retry && retry.id === d.id && !retry.checked)) && 'animate-spin')} aria-hidden="true" />
                        {t('domains.retry')}
                      </button>
                    )}
                    {otherServers.length > 0 && (
                      <button type="button" className={actionLink}
                        onClick={() => { selectTab('general'); window.setTimeout(() => document.getElementById('domain-target-server')?.focus(), 0); }}>
                        {t('domains.moveToAgent')}
                      </button>
                    )}
                    {canAddBackup && (
                      <button type="button" className={actionLink}
                        onClick={() => { selectTab('failover'); window.setTimeout(() => document.getElementById('failover-add')?.focus(), 0); }}>
                        {t('domains.addBackup')}
                      </button>
                    )}
                    {info.status === 'not_served' && !info.backend && info.servingAgent && (
                      <Link to={`/agents?agent=${encodeURIComponent(info.servingAgent.name)}`} className={actionLink}>
                        {t('domains.openAgent', { agent: info.servingAgent.name })}
                      </Link>
                    )}
                    {info.backend && (
                      <Link to={`/servers?edit=${encodeURIComponent(info.backend.serverId)}`} className={actionLink}>
                        {t('domains.backend.openServer', { server: getServerInfo(info.backend.serverId)?.name ?? '' })}
                      </Link>
                    )}
                    {proxyLogPath && info.servingAgent && (
                      <button type="button" className={actionLink} onClick={() => setProxyLog({ agentId: info.servingAgent!.id, agentName: info.servingAgent!.name, path: proxyLogPath, host: info.fqdn })}>
                        <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                        {t('logtail.proxyLog')}
                      </button>
                    )}
                    {info.status !== 'not_served' && cause === 'dns_conflict' && canTakeover && !takeoverPlan && (
                      <button type="button" onClick={previewTakeover} disabled={takeoverLoading} className={actionLink}>{t('domains.takeoverPreview')}</button>
                    )}
                    {info.status !== 'not_served' && cause === 'dns_auth' && (
                      <Link to="/settings#providers" className={actionLink}>{t('domains.checkProvider')}</Link>
                    )}
                    {info.status !== 'not_served' && cause === 'apply' && (
                      <Link to={configLink} className={actionLink}>{t('domains.viewConfig')}</Link>
                    )}
                    {helpHref && (helpHref.startsWith('/')
                      ? <Link to={helpHref} className={actionLink}>{t('domains.learnMore')}</Link>
                      : <a href={helpHref} target="_blank" rel="noreferrer" className={actionLink}>{t('domains.learnMore')}</a>)}
                  </div>
                </Callout>
              )}

              {info.drifted && editTab !== 'advanced' && (
                <p className="flex flex-wrap items-center gap-x-2 rounded-lg bg-warning-soft px-3 py-2 text-sm text-warning-fg">
                  {t('domains.driftLine', { agent: info.servingAgent?.name ?? info.agentName })}
                  <Link to={configLink} className={actionLink}>{t('domains.driftReview')}</Link>
                </p>
              )}

              {manualActive && editTab !== 'advanced' && (
                <p className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg bg-info-soft px-3 py-2 text-sm text-info-fg">
                  <span>{info.live ? t('domains.pinnedLineLive', { target: info.live }) : t('domains.manualLine')}</span>
                  <Link to={`${configLink}&edit=1`} className={actionLink}>{t('domains.editInConfig')}</Link>
                  <button type="button" onClick={() => setResetConfirm(true)} disabled={editLoading} className={actionLink}>{t('domains.resetAuto')}</button>
                </p>
              )}

              {takeoverError && <Callout tone="danger">{takeoverError}</Callout>}
              {takeoverPlan && (
                <div className="space-y-3 rounded-lg bg-surface-2 px-3 py-2.5">
                  {takeoverPlan.delete.length > 0 ? (
                    <Callout tone="warning" title={t('domains.takeoverDeletes', { count: takeoverPlan.delete.length, fqdn: takeoverPlan.fqdn })}>
                      <ul className="mt-1 space-y-0.5 font-mono text-xs">
                        {takeoverPlan.delete.map((rec) => (
                          <li key={rec.id}>{rec.type} {rec.name} → {rec.content}{rec.proxied ? ` (${t('domains.takeoverProxied')})` : ''}</li>
                        ))}
                      </ul>
                    </Callout>
                  ) : (
                    <Callout tone="info">{takeoverPlan.action === 'adopt'
                      ? t(takeoverPlan.address ? 'domains.takeoverAdoptAddress' : 'domains.takeoverAdopt', { fqdn: takeoverPlan.fqdn, target: takeoverPlan.target })
                      : t(takeoverPlan.address ? 'domains.takeoverCreateAddress' : 'domains.takeoverCreate', { fqdn: takeoverPlan.fqdn, target: takeoverPlan.target })}</Callout>
                  )}
                  <p className="text-xs text-fg-muted">{t(takeoverPlan.address ? 'domains.takeoverOwnershipAddress' : 'domains.takeoverOwnership', { target: takeoverPlan.target })}</p>
                  <div className="flex flex-wrap justify-end gap-2">
                    <Button variant="secondary" size="sm" onClick={() => setTakeoverPlan(null)}>{t('common.cancel')}</Button>
                    <Button variant={takeoverPlan.delete.length > 0 ? 'danger' : 'primary'} size="sm" onClick={confirmTakeover} loading={takeoverLoading}>
                      {takeoverPlan.delete.length > 0 ? t('domains.takeoverConfirmDelete', { count: takeoverPlan.delete.length }) : t('domains.takeoverConfirm')}
                    </Button>
                  </div>
                </div>
              )}
            </div>

            {/* Tabs: a select on phones, where seven tabs do not fit in a row. */}
            <Select aria-label={t('domains.tabsLabel')} value={editTab} onChange={(e) => selectTab(e.target.value as EditTab)} className="sm:hidden">
              {tabs.map((tab) => (
                <option key={tab} value={tab}>{tabLabel(tab)}{errorTabs.includes(tab) ? ` (${t('domains.tabHasError')})` : unsavedLabels.includes(tab) ? ' •' : ''}</option>
              ))}
            </Select>
            <div role="tablist" aria-label={t('domains.tabsLabel')} className="-mx-1 hidden overflow-x-auto border-b border-border px-1 sm:flex">
              {tabs.map((tab) => {
                const active = editTab === tab;
                const dirty = unsavedLabels.includes(tab);
                const hasError = errorTabs.includes(tab);
                return (
                  <button key={tab} type="button" role="tab" aria-selected={active}
                    onClick={() => selectTab(tab)}
                    className={cn(
                      'inline-flex flex-shrink-0 items-center gap-1.5 whitespace-nowrap border-b-2 px-3 py-2 text-sm font-medium transition-colors',
                      active ? 'border-accent text-accent' : 'border-transparent text-fg-muted hover:text-fg',
                      hasError && !active && 'text-danger-fg',
                    )}>
                    {tabLabel(tab)}
                    {hasError ? (
                      <AlertCircle className="h-3.5 w-3.5 text-danger-fg" role="img" aria-label={t('domains.tabHasError')} />
                    ) : dirty && (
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
                    ) : info.live ? (
                      <span className="text-info-fg">{t('domains.pinnedTargetHint', { target: info.live })}</span>
                    ) : undefined}>
                    <Select id="domain-target-server" value={editServer} onChange={(e) => setEditServer(e.target.value)}>
                      {!serverOptions.some((s) => s.id === editServer) && <option value={editServer}>{editServer || '—'}</option>}
                      {serverOptions.map((s) => <option key={s.id} value={s.id}>{serverLabel(s)}</option>)}
                    </Select>
                  </Field>
                  {!d.cert_only && (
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
                {!d.cert_only && (
                  <div>
                    <span className="flex items-center gap-1.5" title={unsupportedHint('websocket')}><Checkbox label={t('domains.websocket')} checked={editWebsocket} disabled={!supports('websocket') && !editWebsocket} onChange={(e) => setEditWebsocket(e.target.checked)} /><HelpTip term="websocket" /></span>
                    <span className="flex items-center gap-1.5" title={unsupportedHint('force_https')}><Checkbox label={t('domains.forceHttps')} checked={editForceHttps} disabled={!supports('force_https') && !editForceHttps} onChange={(e) => setEditForceHttps(e.target.checked)} /><HelpTip term="force-https" /></span>
                  </div>
                )}
                {!d.cert_only && (
                  <div className="border-t border-border pt-4">
                    <DomainMaintenancePanel key={d.id} draft={maintenance} manualConfig={configManual} disabled={editLoading} onSaved={() => fetchData()} />
                  </div>
                )}
              </div>
            )}

            {editTab === 'certificate' && (
              <CertificateSection key={d.id} domainId={d.id} onChanged={() => { fetchData(); void refreshAttention(); }} />
            )}

            {editTab === 'advanced' && (
              <div className="space-y-5">
                {!d.cert_only && (
                  <div className="space-y-4">
                    {zoneSupportsProxy(d.zone_id) && (
                      <Field label={t('domains.proxied')} htmlFor="domain-proxied">
                        <Select id="domain-proxied" value={editProxied} onChange={(e) => setEditProxied(e.target.value as ProxiedChoice)}>
                          {proxiedChoice(d.proxied) === 'keep' && <option value="keep">{t('domains.proxiedKeep')}</option>}
                          <option value="off">{t('domains.proxiedOff')}</option>
                          <option value="on">{t('domains.proxiedOn')}</option>
                        </Select>
                      </Field>
                    )}
                    {zoneSupportsProxy(d.zone_id) && editProxied === 'on' && <Callout tone="info">{t('domains.proxiedHelp')}</Callout>}
                    {(eligible || editWildcard) && (
                      <span className="flex items-center gap-1.5">
                        {/* Stays editable while set, so an opt-in that no longer fits can be cleared. */}
                        <Checkbox label={t('domains.tlsWildcard')} checked={editWildcard} disabled={!eligible && !editWildcard} onChange={(e) => setEditWildcard(e.target.checked)} />
                        <TextTip label={t('domains.tlsWildcard')} text={eligible ? t('domains.tlsWildcardHint', { zone: getZoneName(d.zone_id) }) : t('domains.tlsWildcardUnavailable')} />
                      </span>
                    )}
                    {editWildcard && editBaseline && !JSON.parse(editBaseline.advanced)[4] && <Callout tone="warning">{t('domains.tlsWildcardWarning')}</Callout>}
                    <Field label={t('domains.maxBodySize')} help="max-body-size" htmlFor="domain-max-body"
                      hint={bodyInvalid ? <span className="text-danger-fg">{t('domains.maxBodyInvalid')}</span> : undefined}>
                      <Input id="domain-max-body" value={editMaxBody} aria-invalid={bodyInvalid} disabled={!supports('reverse_proxy') && !editMaxBody}
                        title={unsupportedHint('reverse_proxy')} onChange={(e) => setEditMaxBody(e.target.value)} placeholder={t('domains.maxBodyPh')} className="sm:w-48" />
                    </Field>
                    {/* An unsupported option stays editable while it is set, so a
                        value saved for another backend can still be reset. */}
                    <div className="grid gap-4 sm:grid-cols-2">
                      <div>
                        <div className="mb-1.5 flex items-center gap-1.5">
                          <label htmlFor="domain-access-log" className="text-sm font-medium text-fg">{t('domains.accessLog')}</label>
                          <TextTip label={t('domains.accessLog')} text={t('domains.accessLogHint')} />
                        </div>
                        <Select id="domain-access-log" value={editAccessLog} disabled={!supports('access_log') && editAccessLog === ''}
                          title={supports('access_log') ? undefined : backendMsg('logUnsupported')} onChange={(e) => setEditAccessLog(e.target.value)}>
                          <option value="">{t('domains.logDefault')}</option>
                          <option value="off">{t('domains.accessLogOff')}</option>
                        </Select>
                      </div>
                      <div>
                        <div className="mb-1.5 flex items-center gap-1.5">
                          <label htmlFor="domain-error-log" className="text-sm font-medium text-fg">{t('domains.errorLogLevel')}</label>
                          <TextTip label={t('domains.errorLogLevel')} text={supports('error_log_level') ? t('domains.errorLogLevelHint') : backendMsg('logUnsupported')} />
                        </div>
                        <Select id="domain-error-log" value={editErrorLogLevel} disabled={!supports('error_log_level') && editErrorLogLevel === ''}
                          title={supports('error_log_level') ? undefined : backendMsg('logUnsupported')} onChange={(e) => setEditErrorLogLevel(e.target.value)}>
                          <option value="">{t('domains.logDefault')}</option>
                          {ERROR_LOG_LEVELS.map((level) => <option key={level} value={level}>{level}</option>)}
                        </Select>
                      </div>
                    </div>
                  </div>
                )}

                {!d.cert_only && (
                  <div className="border-t border-border pt-4">
                    <DomainErrorPagePanel
                      view={errorPageView}
                      loadError={errorPageLoadError}
                      onRetry={() => loadErrorPage(d.id)}
                      value={editErrorPage}
                      onChange={setEditErrorPage}
                      manualConfig={configManual}
                      disabled={editLoading}
                    />
                  </div>
                )}

                {pathRewrite && (
                  <p className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg bg-warning-soft px-3 py-2 text-sm text-warning-fg">
                    <span className="min-w-0 break-words">{t('domains.pathRewrite.set')} <span className="font-mono text-xs">{pathRewrite}</span></span>
                    <button type="button" onClick={() => setRewriteConfirm(true)} className={actionLink}>{t('common.remove')}</button>
                  </p>
                )}

                {/* The proxy config itself is edited on the Config page, which
                    validates it and keeps its history; here only its state. */}
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-t border-border pt-4 text-sm">
                  <span className="text-fg-muted">{t('domains.proxyConfig')}</span>
                  {info.drifted ? (
                    <span title={t('domains.driftChipTitle')} className={cn(chip, 'bg-warning-soft text-warning-fg')}>{t('domains.driftChip')}</span>
                  ) : manualActive ? (
                    <span className={cn(chip, 'bg-info-soft text-info-fg')}>{t('domains.manualChip')}</span>
                  ) : (
                    <span className={cn(chip, 'bg-surface-2 text-fg-muted')}>{t('domains.configGenerated')}</span>
                  )}
                  {manualActive && <TextTip label={t('domains.manualChip')} text={info.live ? t('domains.pinnedLineLive', { target: info.live }) : t('domains.manualLine')} />}
                  <Link to={`${configLink}&edit=1`} className="inline-flex items-center gap-1 font-medium text-accent hover:underline">
                    {t('domains.editInConfig')}
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Link>
                  {manualActive && (
                    <button type="button" onClick={() => setResetConfirm(true)} disabled={editLoading}
                      className="font-medium text-accent hover:underline disabled:opacity-60">{t('domains.resetAuto')}</button>
                  )}
                </div>
              </div>
            )}

            {editTab === 'headers' && (
              <div className="space-y-5">
                {!supports('custom_headers') && (
                  <Callout tone="warning">{unsupportedHint('custom_headers')}</Callout>
                )}
                <section className="space-y-3">
                  <div className="flex items-center gap-1.5">
                    <h3 className="text-sm font-semibold text-fg">{t('domains.requestHeaders')}</h3>
                    <TextTip label={t('domains.requestHeaders')} text={t('domains.requestHeadersTip')} />
                  </div>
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
                  <Button variant="secondary" size="sm" onClick={() => setEditHeaders([...editHeaders, { key: '', value: '' }])}
                    disabled={!supports('custom_headers') || editHeaders.length >= 32}>
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    {t('domains.addHeader')}
                  </Button>
                </section>
                {accessDraft && (
                  <div className="border-t border-border pt-4">
                    <DomainAccessPanel section="response" value={accessDraft} errors={accessShown} disabled={editLoading} caps={caps}
                      onTouch={touchAccess} onChange={changeAccess} />
                  </div>
                )}
              </div>
            )}

            {editTab === 'failover' && (
              <DomainFailoverPanel key={d.id} domain={d} servers={allServers} agents={agents} value={editBackups} onChange={setEditBackups} reloadKey={failoverReload} />
            )}

            {editTab === 'access' && accessDraft && (
              <DomainAccessPanel key={d.id} value={accessDraft} errors={accessShown} disabled={editLoading} caps={caps}
                onTouch={touchAccess} onChange={changeAccess}
                copyOptions={copyOptions} onCopyFrom={copyAccess} />
            )}

            {editTab === 'routes' && (
              <div className="space-y-4">
                {/* Unsupported routes stay removable, so a list saved for
                    another backend can still be cleared. */}
                {!supports('path_routes') && (
                  <Callout tone="warning">{backendMsg('routesUnsupported')}</Callout>
                )}
                <div className="flex items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <p className="text-sm font-medium text-fg">{t('domains.routes')}</p>
                    <TextTip label={t('domains.routes')} text={`${t('domains.routesIntro')} ${t('domains.routesRules')}`} />
                  </div>
                  {editRoutes.length > 0 && (
                    <Button variant="secondary" size="sm" className="flex-shrink-0"
                      onClick={() => setEditRoutes([...editRoutes, { match: 'prefix', path: '', server_id: d.server_id, port: '', upstream_scheme: '', websocket: false, strip_prefix: false }])}
                      disabled={!supports('path_routes') || editRoutes.length >= 32}>
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      {t('domains.addRoute')}
                    </Button>
                  )}
                </div>
                {editRoutes.length === 0 && (
                  <div className="rounded-lg border border-dashed border-border-strong px-4 py-6 text-center">
                    <p className="text-sm text-fg-muted">{t('domains.noRoutes')}</p>
                    <Button variant="secondary" size="sm" className="mt-3"
                      onClick={() => setEditRoutes([{ match: 'prefix', path: '', server_id: d.server_id, port: '', upstream_scheme: '', websocket: false, strip_prefix: false }])}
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
                        <Input aria-label={t('domains.routePath')} value={r.path} onChange={(e) => updateRoute(i, { path: e.target.value })} placeholder="/api"
                          aria-invalid={!!routeProblems[i] && (r.path !== '' || saveAttempted)} className="font-mono placeholder:font-sans" />
                        {routeProblems[i] && (r.path !== '' || saveAttempted) && (
                          <p className="mt-1 text-xs text-danger-fg">{t(`domains.routePathProblem.${routeProblems[i]}`)}</p>
                        )}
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
                        <Input aria-label={t('domains.routePort')} value={r.port} inputMode="numeric" aria-invalid={routePortInvalid[i]} onChange={(e) => updateRoute(i, { port: e.target.value })} placeholder={t('domains.routePort')} />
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

          </div>
          );
        })()}
      </Modal>

      <Modal
        open={rename !== null}
        onClose={() => { if (!renaming) setRename(null); }}
        title={t('domains.renameTitle')}
        footer={
          <div className="ml-auto flex gap-2">
            <Button variant="secondary" onClick={() => setRename(null)} disabled={renaming}>{t('common.cancel')}</Button>
            <Button onClick={handleRename} loading={renaming}
              disabled={!rename || !rename.sub.trim() || !rename.zone || renameUnchanged || !!renameTaken}>{t('domains.renameConfirm')}</Button>
          </div>
        }
      >
        {rename && detailDomain && (
          <div className="space-y-4">
            {renameError && <Callout tone="danger">{renameError}</Callout>}
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={t('domains.subdomain')} htmlFor="rename-subdomain"
                hint={renameTaken ? <span className="text-danger-fg">{t('domains.duplicate', { fqdn: domainFqdn(rename.sub.trim(), getZoneName(rename.zone)) })}</span> : undefined}>
                <Input id="rename-subdomain" value={rename.sub} autoFocus aria-invalid={!!renameTaken}
                  onChange={(e) => setRename({ ...rename, sub: e.target.value })}
                  onKeyDown={(e) => { if (e.key === 'Enter' && !renaming && !renameUnchanged && !renameTaken && rename.sub.trim()) void handleRename(); }} />
              </Field>
              <Field label={t('domains.zone')} htmlFor="rename-zone">
                <Select id="rename-zone" value={rename.zone} onChange={(e) => setRename({ ...rename, zone: e.target.value })}>
                  {zones.map((z) => <option key={z.id} value={z.id}>{z.name}</option>)}
                </Select>
              </Field>
            </div>
            <p className="text-sm text-fg-muted">
              {detailDomain.cert_only
                ? t('domains.renameMsgCertOnly', { from: fqdnOf(detailDomain) })
                : t('domains.renameMsg', { from: fqdnOf(detailDomain) })}
            </p>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={openDupConfirm !== null}
        onClose={() => setOpenDupConfirm(null)}
        onConfirm={() => { const dup = openDupConfirm; setOpenDupConfirm(null); closeCreate(); if (dup) openDetail(dup); }}
        title={t('domains.discardTitle')}
        message={t('domains.discardCreateMsg')}
        confirmLabel={t('domains.duplicateOpenConfirm')}
        danger
      />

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
        open={guard.pending}
        onClose={guard.stay}
        onConfirm={guard.proceed}
        title={t('domains.discardTitle')}
        message={t('domains.discardMsg', { tabs: unsavedLabels.map(tabLabel).join(', ') })}
        confirmLabel={t('domains.discardConfirm')}
        danger
      />

      {proxyLog && (
        <LogTailViewer open agentId={proxyLog.agentId} path={proxyLog.path} initialFilter={proxyLog.host}
          onClose={() => setProxyLog(null)} title={`${t('logtail.proxyLog')} · ${proxyLog.agentName}`} />
      )}

      <ConfirmDialog
        open={rewriteConfirm}
        onClose={() => setRewriteConfirm(false)}
        onConfirm={clearPathRewrite}
        loading={rewriteClearing}
        title={t('domains.pathRewrite.removeTitle')}
        message={t('domains.pathRewrite.removeMsg')}
        confirmLabel={t('common.remove')}
        danger
      />

      {detailDomain && (
        <ResetToSettingsDialog artifactId={`dom-${detailDomain.id}`} open={resetConfirm} onClose={() => setResetConfirm(false)}
          onDone={() => { setResetConfirm(false); setConfigManual(false); fetchData(); void refreshAttention(); }} />
      )}
    </div>
  );
}
