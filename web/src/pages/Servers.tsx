import { useState, useEffect, useCallback, useRef } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { ChevronDown, ChevronRight, History, Pencil, Plus, ScanSearch, Search, Server as ServerIcon, Trash2, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { Agent, Server, Domain, DiscoveredNetwork, DiscoverySource, Zone } from '../lib/types';
import { domainFqdn, formatClock, formatDateTime, formatRelativeTime } from '../lib/utils';
import { usePolling } from '../lib/usePolling';
import { useFollowUp, useLatest } from '../lib/useFollowUp';
import { backendState, domainBackend, domainServing, effectiveDomainStatus, type BackendState } from '../lib/status';
import { cn } from '../lib/cn';
import { refreshAttention } from '../lib/attention';
import { activityLink } from '../lib/activity';
import { cleanPastedAddress, discoveryNotice, nginxNote, parseAddr, serverAddressProblem, serverOrigin, sortNetworks, sourceProblem, type ServerOrigin } from '../lib/discovery';
import StatusBadge from '../components/StatusBadge';
import Modal from '../components/Modal';
import ConfirmDialog from '../components/ConfirmDialog';
import EmptyState from '../components/EmptyState';
import Button from '../components/Button';
import { buttonClass } from '../components/button-styles';
import Callout from '../components/Callout';
import HelpTip from '../components/HelpTip';
import LoadError from '../components/LoadError';
import { Field, Input, Select } from '../components/Field';
import { useToast, errMessage } from '../components/toast-context';
import DiscoverImportModal from '../components/DiscoverImportModal';

// prefillFromNetwork turns a detected subnet into a Server-address prefill (§38).
// For an IPv4 network on an octet boundary it drops the host octets so the
// operator types only the host part (192.168.178.0/24 → "192.168.178."); for
// other prefixes / IPv6 it returns the network base for hand-editing.
function prefillFromNetwork(n: DiscoveredNetwork): string {
  const [base, plenStr] = n.network.split('/');
  const plen = n.prefix_length ?? parseInt(plenStr || '0', 10);
  if (base.includes('.') && plen > 0 && plen < 32 && plen % 8 === 0) {
    return base.split('.').slice(0, plen / 8).join('.') + '.';
  }
  return base;
}

// How many detected networks the add-server form shows before "show more".
const NETS_VISIBLE = 4;
// From this many servers the page offers a search field.
const SEARCH_FROM = 10;
// Refresh interval: domain states on the rows stay current while the page is open.
const POLL_MS = 15000;
const POLL_REMOVING_MS = 4000;

// canonHost normalizes a host so the same backend in a different spelling keys
// the same: it lowercases, strips IPv6 brackets, and unifies the loopback names
// (localhost = 127.0.0.1 = ::1).
function canonHost(host: string): string {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' ? 'localhost' : h;
}

// canonAddr collapses addresses that point at the same backend so a discovered
// upstream is suggested at most once. Loopback names are unified and the scheme's
// default port is filled in (http→80, https→443), so "localhost", "localhost:80"
// and "127.0.0.1:80" all produce the same key.
function canonAddr(host: string, port?: number, scheme?: string): string {
  const h = canonHost(host);
  const p = port && port > 0 ? port : scheme === 'https' ? 443 : scheme === 'http' ? 80 : 0;
  return p ? `${h}:${p}` : h;
}

// subdomainOf turns an nginx server_name into the subdomain a new domain is
// prefilled with: its first label ("grafana.example.com" → "grafana"). A
// wildcard or catch-all name gives nothing.
function subdomainOf(serverName?: string): string | undefined {
  const n = serverName?.trim().toLowerCase();
  if (!n || n === '_' || n.startsWith('*') || n === 'localhost') return undefined;
  const first = n.split('.')[0];
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(first) ? first : undefined;
}

/** A domain that uses a server, named by its full hostname, with the port it proxies to. */
interface DomainRef { id: number; name: string; port?: number }

// What removing a server would touch. in_use can be resolved by moving its
// domains to another server or by deleting them with it (cascade); path_routes
// cannot: the routes live on other domains and have to be changed first.
type RemovalPlan =
  | { kind: 'free' }
  | { kind: 'in_use'; domains: DomainRef[]; backups: DomainRef[] }
  | { kind: 'path_routes'; domains: DomainRef[] };

// planFromConflict reads the 409 the API answers a refused delete with, so a
// list that was stale when the dialog opened is corrected by the server.
function planFromConflict(data: unknown): RemovalPlan | null {
  const d = data as { reason?: string; refs?: DomainRef[]; backup_refs?: DomainRef[]; domains?: string[] } | undefined;
  if (!d) return null;
  const refs = d.refs ?? (d.domains ?? []).map((name, i) => ({ id: -1 - i, name }));
  if (d.reason === 'path_routes') return { kind: 'path_routes', domains: refs };
  return { kind: 'in_use', domains: refs, backups: d.backup_refs ?? [] };
}

/** A suggestion from the agent's nginx config: a new server, or a domain for a server that exists. */
interface Suggestion {
  key: string;
  addr: string;
  host: string;
  port?: number;
  names: string[];
  /** Set when a server with this host exists: the suggestion is a domain on it. */
  server?: Server;
}

/** Another domain's use of a server: a path route or a failover backup. */
interface OtherRef { domain: Domain; kind: 'route' | 'backup'; path?: string }

/** Where the add form came from, carried on to "Create domain". */
interface DomainHint { port?: number; subdomain?: string; zone?: string }

/** The domains of a server that need attention, by effective status. */
interface ServerHealth { total: number; error: number; notServed: number; limited: number }

// Statuses that make a server row red (error) or amber (limited).
function healthOf(statuses: string[]): ServerHealth {
  return {
    total: statuses.length,
    error: statuses.filter((st) => st === 'error').length,
    notServed: statuses.filter((st) => st === 'not_served').length,
    limited: statuses.filter((st) => st === 'degraded').length,
  };
}

export default function Servers() {
  const { t } = useTranslation();
  const toast = useToast();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [serversByAgent, setServersByAgent] = useState<Record<string, Server[]>>({});
  // Agents whose server list failed on the last load. A card with earlier data
  // keeps it (marked not current); one without shows the error, never "no servers".
  const [agentErrors, setAgentErrors] = useState<Record<string, unknown>>({});
  // Set when a refresh failed: the page keeps what it has and says since when.
  const [stale, setStale] = useState(false);
  const [lastOkAt, setLastOkAt] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [domains, setDomains] = useState<Domain[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [loading, setLoading] = useState(true);
  // Set when the first load failed: the page shows an error, not "no servers".
  // A failed refresh keeps the list it has and only toasts.
  const [loadError, setLoadError] = useState<unknown>(null);
  const [loaded, setLoaded] = useState(false);
  const loadedRef = useRef(false);

  // Add / edit form. editing is the server being edited; null means "add".
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<Server | null>(null);
  const [formAgent, setFormAgent] = useState('');
  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  // The server whose discovered address is being taken over right now.
  const [adopting, setAdopting] = useState<string | null>(null);
  const [notes, setNotes] = useState('');
  // What the form was opened with, to tell whether Esc would lose input.
  const [initial, setInitial] = useState({ name: '', address: '', notes: '' });
  // Port (from nginx or a pasted URL) and subdomain, handed on to "Create domain".
  const [hint, setHint] = useState<DomainHint>({});
  const [pastedPort, setPastedPort] = useState<number | undefined>();
  // Set when the add dialog was opened to continue straight into a new domain.
  const [thenDomain, setThenDomain] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  // The API refused the name: another server on the agent has it.
  const [nameTaken, setNameTaken] = useState('');
  // The agent was chosen before the dialog opened (card "Add"): focus starts on the name.
  const [agentPreset, setAgentPreset] = useState(false);
  const [showNets, setShowNets] = useState(false);
  const [showAllNets, setShowAllNets] = useState(false);
  const [discardAsk, setDiscardAsk] = useState(false);

  const [removal, setRemoval] = useState<{ server: Server; plan: RemovalPlan } | null>(null);
  const [deleting, setDeleting] = useState(false);
  // Servers whose cascade delete this tab started, until the next list shows
  // the API's own removing flag (which survives a reload).
  const [removing, setRemoving] = useState<Set<string>>(new Set());

  // Server discovery (#25): configured sources and the agent being imported into.
  const [sources, setSources] = useState<DiscoverySource[]>([]);
  const [discoverAgent, setDiscoverAgent] = useState<Agent | null>(null);

  const eligible = agents.filter((a) => a.status === 'adopted' || a.status === 'offline');
  const allServers = Object.values(serversByAgent).flat();

  const fetchData = useCallback(async () => {
    try {
      const [a, d, z, src] = await Promise.all([
        api.listAgents(), api.listDomains(),
        // Zones only turn domain IDs into names in the remove dialog.
        api.listAllZones().catch(() => [] as Zone[]),
        // Discovery is optional; a failure here must not hide the servers.
        api.listDiscoverySources().catch(() => [] as DiscoverySource[]),
      ]);
      setAgents(a); setDomains(d); setZones(z); setSources(src);
      const managed = a.filter((ag) => ag.status === 'adopted' || ag.status === 'offline');
      const results = await Promise.all(managed.map(async (ag) => {
        try { return { id: ag.id, servers: await api.listServers(ag.id) as Server[] | null, err: null as unknown }; }
        catch (err) { return { id: ag.id, servers: null, err }; }
      }));
      const errs: Record<string, unknown> = {};
      for (const r of results) if (!r.servers) errs[r.id] = r.err;
      setServersByAgent((prev) => {
        const next: Record<string, Server[]> = {};
        for (const r of results) {
          // Keep what a failed agent's card showed before; a blip must not empty it.
          const list = r.servers ?? prev[r.id];
          if (list) next[r.id] = list;
        }
        return next;
      });
      setAgentErrors(errs);
      setLoaded(true);
      loadedRef.current = true;
      setLoadError(null);
      setStale(false);
      setLastOkAt(new Date().toISOString());
    } catch (err) {
      setLoadError(err);
      if (loadedRef.current) setStale(true);
    } finally {
      setLoading(false);
    }
  }, []);

  // A server is being removed when the API says so (a cascade is pending in
  // the reconciler), or when this tab just started one.
  const isRemoving = useCallback((s: Server) => !!s.removing || removing.has(s.id), [removing]);
  const anyRemoving = allServers.some(isRemoving);

  // Poll so the domain states on the rows stay current; faster while a cascade
  // delete runs in the reconciler, until the server is gone.
  usePolling(fetchData, anyRemoving ? POLL_REMOVING_MS : POLL_MS, { topics: ['server', 'domain', 'agent'] });

  // After a change, reload in quick succession until the rows show the
  // result: the server's domains applied, or the server gone.
  const startFollowUp = useFollowUp();
  const latest = useLatest({ servers: allServers, domains });
  const serverGone = (id: string) => () => !latest.current.servers.some((sv) => sv.id === id);
  const serverDomainsApplied = (id: string) => () => !latest.current.domains.some((d) => d.server_id === id && d.status === 'pending');
  useEffect(() => {
    const present = new Set(Object.values(serversByAgent).flat().map((sv) => sv.id));
    setRemoving((prev) => {
      const next = new Set([...prev].filter((id) => present.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [serversByAgent]);

  function openForm(server: Server | null, agentId: string, prefill: { name?: string; address?: string; notes?: string } = {}, domainHint: DomainHint = {}, preset = false) {
    const init = { name: prefill.name ?? '', address: prefill.address ?? '', notes: prefill.notes ?? '' };
    setEditing(server);
    setFormAgent(agentId);
    setAgentPreset(preset);
    setName(init.name); setAddress(init.address); setNotes(init.notes);
    setInitial(init);
    setError('');
    setNameTaken('');
    setShowNets(false);
    setHint(domainHint);
    setPastedPort(undefined);
    setThenDomain(false);
    setShowAllNets(false);
    setShowForm(true);
  }

  function openAdd(agentId?: string, prefill?: { name?: string; address?: string; notes?: string }, domainHint?: DomainHint) {
    openForm(null, agentId ?? eligible[0]?.id ?? '', prefill, domainHint, !!agentId);
  }

  function openEdit(server: Server) {
    openForm(server, server.agent_id, { name: server.name, address: server.address, notes: server.notes ?? '' });
  }

  const dirty = showForm && (name !== initial.name || address !== initial.address || notes !== initial.notes);
  // Closing without saving. When the form was opened from the domain dialog's
  // "+ New server…", the operator goes back there with what they had typed,
  // instead of being left on this page with the domain draft gone.
  function closeForm() {
    setShowForm(false);
    if (!thenDomain) return;
    const back = new URLSearchParams({ new: '1' });
    if (hint.subdomain) back.set('subdomain', hint.subdomain);
    if (hint.zone) back.set('zone', hint.zone);
    if (hint.port) back.set('port', String(hint.port));
    navigate(`/domains?${back.toString()}`);
  }
  function requestCloseForm() {
    if (saving) return;
    if (dirty) setDiscardAsk(true);
    else closeForm();
  }

  // Deep links: ?add=1 opens the add dialog (the setup wizard's "Create first
  // domain" lands here when no server exists yet; &next=domain continues into
  // a new domain), ?edit=<id> opens that server's edit dialog (Ctrl+K). The
  // params are dropped after use so a reload does not reopen the dialog.
  const wantAdd = searchParams.get('add') === '1';
  const wantEdit = searchParams.get('edit');
  useEffect(() => {
    if ((!wantAdd && !wantEdit) || loading) return;
    if (wantEdit) {
      const target = Object.values(serversByAgent).flat().find((sv) => sv.id === wantEdit);
      if (target) openEdit(target);
    } else if (eligible.length > 0) {
      // A domain form that sent the operator here passes on what was typed
      // there, so "Create domain" afterwards starts where they left off.
      const port = Number(searchParams.get('port'));
      openAdd(undefined, undefined, {
        subdomain: searchParams.get('subdomain') || undefined,
        zone: searchParams.get('zone') || undefined,
        port: Number.isInteger(port) && port > 0 && port < 65536 ? port : undefined,
      });
      setThenDomain(searchParams.get('next') === 'domain');
    }
    setSearchParams((prev) => {
      const p = new URLSearchParams(prev);
      ['add', 'next', 'edit', 'subdomain', 'zone', 'port'].forEach((k) => p.delete(k));
      return p;
    }, { replace: true });
    // openAdd/openEdit only read state that is current at this point.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wantAdd, wantEdit, loading]);

  // suggestionsFor turns an agent's discovered nginx upstreams (§52) into
  // suggestions, one per host:port. A host that is not a server yet becomes
  // "add server"; a host that is one becomes "create domain for :port" on that
  // server, unless a domain already sends traffic to that port. The operator
  // confirms each; the orchestrator never creates these on its own.
  const suggestionsFor = (agent: Agent, servers: Server[]): Suggestion[] => {
    const byHost = new Map(servers.map((s) => [canonHost(parseAddr(s.address).host), s]));
    const byKey = new Map<string, Suggestion>();
    for (const u of agent.proxy_detection?.discovered_upstreams ?? []) {
      const server = byHost.get(canonHost(u.host));
      const port = u.port || (u.scheme === 'https' ? 443 : u.scheme === 'http' ? 80 : undefined);
      if (server && domains.some((d) => d.server_id === server.id && d.port === port)) continue;
      const key = canonAddr(u.host, u.port, u.scheme);
      const entry = byKey.get(key);
      if (entry) entry.names.push(...(u.server_names ?? []));
      else byKey.set(key, { key, addr: u.port ? `${u.host}:${u.port}` : u.host, host: u.host, port, names: [...(u.server_names ?? [])], server });
    }
    return [...byKey.values()].map((e) => ({ ...e, names: [...new Set(e.names)] }));
  };

  // The port belongs to the domain; the API refuses an address with one (or a
  // scheme / path), so the form says so before submitting.
  const addressProblem = serverAddressProblem(address);
  const addressInvalid = addressProblem !== null;
  const missingFields = [
    !formAgent && t('servers.agent'),
    !name.trim() && t('common.name'),
    !address.trim() && t('common.address'),
  ].filter(Boolean) as string[];
  const missingRequired = missingFields.length > 0;
  const unchanged = !!editing && name.trim() === editing.name && address.trim() === editing.address && notes === (editing.notes ?? '');
  // Another server on the same agent with the same host: allowed (two names
  // for one box), but usually a slip.
  // A name that is left as it was is not checked: a duplicate from an old
  // import must not block changing this server's address.
  const nameKept = !!editing && name.trim().toLowerCase() === editing.name.trim().toLowerCase();
  const nameClash = name.trim() === '' || nameKept ? undefined
    : (serversByAgent[formAgent] ?? []).find((s) => s.id !== editing?.id && s.name.trim().toLowerCase() === name.trim().toLowerCase());
  const nameError = nameClash ? t('servers.nameTaken', { name: nameClash.name })
    : nameTaken && nameTaken.toLowerCase() === name.trim().toLowerCase() ? t('servers.nameTaken', { name: nameTaken }) : '';
  const duplicate = address.trim() !== '' && !addressInvalid
    ? (serversByAgent[formAgent] ?? []).find((s) => s.id !== editing?.id && canonHost(parseAddr(s.address).host) === canonHost(address))
    : undefined;

  function domainPath(serverId: string, h: DomainHint = {}) {
    const p = new URLSearchParams({ new: '1', server: serverId });
    if (h.port) p.set('port', String(h.port));
    if (h.subdomain) p.set('subdomain', h.subdomain);
    if (h.zone) p.set('zone', h.zone);
    return `/domains?${p.toString()}`;
  }

  // Takes the address the discovery source reports now. The change is a plain
  // update, so undo is the same update back (unlike a delete, nothing is held).
  async function adoptAddress(server: Server, next: string) {
    const previous = server.address;
    const put = async (address: string) => {
      await api.updateServer(server.id, { name: server.name, address, notes: server.notes ?? '' });
      fetchData();
      startFollowUp(`server-${server.id}`, fetchData, { settled: serverDomainsApplied(server.id) });
      void refreshAttention();
    };
    setAdopting(server.id);
    try {
      await put(next);
      toast.push(t('servers.discovery.adopted', { name: server.name, address: next }), 'success', {
        duration: 10000,
        action: {
          label: t('common.undo'),
          onClick: () => { put(previous).catch((err) => toast.error(errMessage(err, t('servers.saveFailed')))); },
        },
      });
    } catch (err) {
      toast.error(errMessage(err, t('servers.saveFailed')));
    } finally {
      setAdopting(null);
    }
  }

  async function handleSave() {
    if (missingRequired || addressInvalid || nameError) return;
    setSaving(true); setError('');
    const domainHint: DomainHint = { ...hint, port: pastedPort ?? hint.port };
    try {
      if (editing) {
        await api.updateServer(editing.id, { name: name.trim(), address: address.trim(), notes });
        toast.success(t('servers.savedNamed', { name: name.trim() }));
        startFollowUp(`server-${editing.id}`, fetchData, { settled: serverDomainsApplied(editing.id) });
      } else {
        const created = await api.createServer(formAgent, { name: name.trim(), address: address.trim(), notes: notes || undefined });
        if (thenDomain) {
          setShowForm(false);
          navigate(domainPath(created.id, domainHint));
          return;
        }
        toast.push(t('servers.addedNamed', { name: created.name }), 'success', {
          action: { label: t('servers.createDomain'), onClick: () => navigate(domainPath(created.id, domainHint)) },
          duration: 10000,
        });
      }
      setShowForm(false);
      fetchData();
      void refreshAttention();
    } catch (err) {
      const reason = err instanceof ApiError && err.status === 409 ? (err.data as { reason?: string } | undefined)?.reason : undefined;
      if (reason === 'name_taken') setNameTaken(name.trim());
      else setError(errMessage(err, editing ? t('servers.saveFailed') : t('servers.addFailed')));
    } finally {
      setSaving(false);
    }
  }

  const zoneName = (id: string) => zones.find((z) => z.id === id)?.name ?? '';
  const fqdn = (d: Domain) => domainFqdn(d.subdomain, zoneName(d.zone_id));
  const ref = (d: Domain): DomainRef => ({ id: d.id, name: fqdn(d), port: d.cert_only ? undefined : d.port });

  // usage lists every domain that refers to a server: as its upstream, through
  // a path route, or as a failover backup.
  const usage = (sid: string) => ({
    own: domains.filter((d) => d.server_id === sid),
    routes: domains.filter((d) => d.server_id !== sid && (d.proxy_config?.routes ?? []).some((r) => r.server_id === sid)),
    backups: domains.filter((d) => d.server_id !== sid && (d.backup_server_ids ?? []).includes(sid)),
  });

  // The status each domain shows on the Domains page (an offline agent or a
  // stopped proxy or an unreachable backend makes it "Not served"), so both
  // pages tell the same story.
  const agentOfServer = (sid: string) => {
    const srv = allServers.find((sv) => sv.id === sid);
    return srv ? agents.find((a) => a.id === srv.agent_id) : undefined;
  };
  const healthFor = (sid: string): ServerHealth =>
    healthOf(domains
      .filter((d) => d.server_id === sid && d.status !== 'deleting')
      .map((d) => effectiveDomainStatus(d, domainServing(d, agentOfServer), domainBackend(d, (id) => allServers.find((sv) => sv.id === id)))));

  // Same backend host on other agents ("also on edge2"): one box, several ways in.
  const alsoOn = (s: Server): string[] => {
    const host = canonHost(parseAddr(s.address).host);
    return [...new Set(allServers
      .filter((o) => o.agent_id !== s.agent_id && canonHost(parseAddr(o.address).host) === host)
      .map((o) => agents.find((a) => a.id === o.agent_id)?.name ?? o.agent_id))];
  };

  const originText = (o: ServerOrigin) => o.kind === 'proxmox'
    ? t(o.guest === 'vm' ? 'servers.originProxmoxVm' : 'servers.originProxmoxCt', { id: o.id, node: o.node })
    : t('servers.originNginx', { names: o.names });

  const otherRefs = (sid: string): OtherRef[] => {
    const u = usage(sid);
    return [
      ...u.routes.flatMap((d) => (d.proxy_config?.routes ?? []).filter((r) => r.server_id === sid).map((r) => ({ domain: d, kind: 'route' as const, path: r.path }))),
      ...u.backups.map((d) => ({ domain: d, kind: 'backup' as const })),
    ];
  };

  // The 409 names domains without their port; add it from the loaded list.
  const withPorts = (plan: RemovalPlan | null): RemovalPlan | null => {
    if (!plan || plan.kind === 'free') return plan;
    const fill = (rs: DomainRef[]) => rs.map((r) => {
      const d = domains.find((x) => x.id === r.id);
      return d ? ref(d) : r;
    });
    return plan.kind === 'in_use'
      ? { ...plan, domains: fill(plan.domains), backups: fill(plan.backups) }
      : { ...plan, domains: fill(plan.domains) };
  };

  function startRemove(server: Server) {
    const u = usage(server.id);
    const own = u.own.filter((d) => d.status !== 'deleting');
    const plan: RemovalPlan = u.routes.length > 0
      ? { kind: 'path_routes', domains: u.routes.map(ref) }
      : own.length > 0 || u.backups.length > 0
        ? { kind: 'in_use', domains: own.map(ref), backups: u.backups.map(ref) }
        : { kind: 'free' };
    setRemoval({ server, plan });
  }

  async function confirmRemove() {
    if (!removal || removal.plan.kind === 'path_routes') return;
    const { server, plan } = removal;
    const cascade = plan.kind === 'in_use';
    setDeleting(true);
    try {
      await api.deleteServer(server.id, cascade);
      if (cascade) {
        setRemoving((prev) => new Set(prev).add(server.id));
        toast.success(t('servers.removeStarted', { name: server.name }));
      } else {
        toast.success(t('servers.removedNamed', { name: server.name }));
      }
      setRemoval(null);
      fetchData();
      startFollowUp(`server-${server.id}`, fetchData, { settled: serverGone(server.id) });
      void refreshAttention();
    } catch (err) {
      // The list was stale: the API names what still uses the server.
      const next = err instanceof ApiError && err.status === 409 ? withPorts(planFromConflict(err.data)) : null;
      if (next && (next.kind !== plan.kind || !cascade)) {
        setRemoval({ server, plan: next });
        fetchData();
      } else {
        toast.error(errMessage(err, t('servers.removeFailed')));
      }
    } finally {
      setDeleting(false);
    }
  }

  // moveAndRemove points every domain of the server at another server, then
  // deletes the server. The domains keep running (same port, same settings);
  // a backup entry on other domains is dropped with the server. A domain that
  // cannot move stops the delete, so nothing is left without an upstream.
  async function moveAndRemove(targetId: string, onProgress: (done: number) => void): Promise<string[]> {
    if (!removal || removal.plan.kind !== 'in_use') return [];
    const { server, plan } = removal;
    const target = allServers.find((s) => s.id === targetId);
    const failed: string[] = [];
    let done = 0;
    for (const d of plan.domains) {
      try {
        await api.updateDomain(d.id, { server_id: targetId });
      } catch (err) {
        failed.push(`${d.name}: ${errMessage(err, t('servers.moveFailedOne'))}`);
      }
      done++;
      onProgress(done);
    }
    if (failed.length > 0) {
      fetchData();
      return failed;
    }
    try {
      // Backups on other domains are dropped by the cascade; without them a
      // plain delete is enough.
      await api.deleteServer(server.id, plan.backups.length > 0);
      toast.success(t('servers.movedAndRemoved', { count: plan.domains.length, target: target?.name ?? '', name: server.name }));
      setRemoval(null);
      startFollowUp(`server-${server.id}`, fetchData, { settled: serverGone(server.id) });
    } catch (err) {
      const next = err instanceof ApiError && err.status === 409 ? withPorts(planFromConflict(err.data)) : null;
      if (next) setRemoval({ server, plan: next });
      else toast.error(errMessage(err, t('servers.removeFailed')));
    }
    fetchData();
    void refreshAttention();
    return [];
  }

  // "Run now" on a failing discovery source, right where the failure is shown.
  const [runningSource, setRunningSource] = useState('');
  async function runSource(src: DiscoverySource) {
    setRunningSource(src.id);
    try {
      const view = await api.runDiscovery(src.id);
      toast.success(t('servers.sourceRunOk', { name: src.name, count: view.candidates.length }));
      void refreshAttention();
    } catch (err) {
      toast.error(errMessage(err, t('discovery.runFailed')));
    } finally {
      setRunningSource('');
      fetchData();
    }
  }

  // One configured type names the button after it ("Discover from Proxmox VE").
  const sourceTypes = [...new Set(sources.map((src) => src.type_name))];
  const discoverLabel = sourceTypes.length === 1 ? t('discovery.discoverFrom', { name: sourceTypes[0] }) : t('discovery.discoverServers');

  // Whether traffic is sent to a server at all: only then is there a port to check.
  const inUse = (sid: string) => {
    const u = usage(sid);
    return u.own.some((d) => d.status !== 'deleting' && !d.cert_only) || u.routes.length > 0 || u.backups.length > 0;
  };
  const backendOf = (s: Server): BackendState => backendState(s, inUse(s.id));

  // ?status=unreachable (the Overview chip and the nav badge link here) keeps
  // only the servers with a port their agent cannot reach.
  const onlyUnreachable = searchParams.get('status') === 'unreachable';
  const clearStatusFilter = () => setSearchParams((prev) => {
    const p = new URLSearchParams(prev);
    p.delete('status');
    return p;
  }, { replace: true });

  const totalServers = allServers.length;
  const needle = query.trim().toLowerCase();
  const matches = (s: Server) =>
    (!needle || [s.name, s.address, s.notes ?? ''].some((v) => v.toLowerCase().includes(needle)))
    && (!onlyUnreachable || backendOf(s) === 'down');
  const filtering = !!needle || onlyUnreachable;
  const shownCount = allServers.filter(matches).length;
  const unreachableCount = allServers.filter((s) => backendOf(s) === 'down').length;
  const failingSources = sources.filter((src) => sourceProblem(src) !== null);
  const totalSuggestions = eligible.reduce((n, a) => n + suggestionsFor(a, serversByAgent[a.id] ?? []).length, 0);

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;
  if (!loaded && loadError) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('servers.title')}</h1>
        <LoadError error={loadError} what={t('servers.title')} onRetry={() => { setLoading(true); fetchData(); }} />
      </div>
    );
  }

  const nets = sortNetworks((() => {
    const all = agents.find((a) => a.id === formAgent)?.proxy_detection?.networks ?? [];
    const seen = new Set<string>();
    return all.filter((n) => !seen.has(n.network) && seen.add(n.network));
  })());
  const visibleNets = showAllNets ? nets : nets.slice(0, NETS_VISIBLE);
  const editingUsedBy = editing ? usage(editing.id) : null;
  const addressMoved = !!editing && address.trim() !== editing.address && !addressInvalid && address.trim() !== '';
  const followCount = editingUsedBy
    ? new Set([...editingUsedBy.own.filter((d) => d.status !== 'deleting'), ...editingUsedBy.routes, ...editingUsedBy.backups].map((d) => d.id)).size
    : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
        <h1 className="flex min-w-0 items-center gap-2 font-display text-3xl font-bold tracking-tight text-fg">
          {t('servers.title')} <HelpTip term="server" />
        </h1>
        {eligible.length > 0 && (
          <div className="flex w-full flex-wrap gap-2 sm:w-auto">
            {sources.length > 0 && (
              <Button variant="secondary" onClick={() => setDiscoverAgent(eligible[0])} className="max-sm:h-10 max-sm:flex-1">
                <ScanSearch className="h-4 w-4" aria-hidden="true" />
                {discoverLabel}
              </Button>
            )}
            <Button onClick={() => openAdd()} className="max-sm:h-10 max-sm:flex-1">
              <Plus className="h-4 w-4" aria-hidden="true" />
              {t('servers.addServer')}
            </Button>
          </div>
        )}
      </div>

      {eligible.length === 0 ? (
        <EmptyState
          icon={<ServerIcon className="h-6 w-6" />}
          title={t('servers.approveFirst')}
          description={t('servers.approveFirstBody')}
          action={<Link to="/agents" className={buttonClass('primary')}>{t('servers.goToAgents')}</Link>}
        />
      ) : totalServers === 0 && totalSuggestions === 0 && sources.length === 0 ? (
        <EmptyState
          icon={<ServerIcon className="h-6 w-6" />}
          title={t('servers.noneYet')}
          description={t('servers.noneYetBody')}
          action={<Button onClick={() => openAdd()}><Plus className="h-4 w-4" aria-hidden="true" />{t('servers.addServer')}</Button>}
        />
      ) : (
        <div className="space-y-6">
          {stale && (
            <p className="flex flex-wrap items-center gap-x-2 text-sm text-warning-fg" role="status">
              {t('servers.stale', { time: lastOkAt ? formatRelativeTime(lastOkAt) : '' })}
              <button type="button" onClick={fetchData} className="font-medium underline underline-offset-2 hover:no-underline">{t('common.retry')}</button>
            </p>
          )}
          {failingSources.map((src) => (
            <Callout key={src.id} tone="warning">
              <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
                <p className="min-w-0 [overflow-wrap:anywhere]">
                  {sourceProblem(src) === 'failed'
                    ? t('servers.sourceFailed', { name: src.name, error: src.last_error })
                    : t('servers.sourceOverdue', { name: src.name, time: formatDateTime(src.last_run_at ?? src.created_at) })}
                </p>
                <span className="flex flex-shrink-0 flex-wrap items-center gap-x-3 gap-y-1">
                  <Button variant="secondary" size="sm" loading={runningSource === src.id} disabled={runningSource !== '' && runningSource !== src.id} onClick={() => runSource(src)}>
                    {t('servers.sourceRun')}
                  </Button>
                  <Link to="/settings#discovery" className="text-sm font-medium underline underline-offset-2 hover:no-underline">{t('servers.sourceSettings')}</Link>
                </span>
              </div>
            </Callout>
          ))}
          {(onlyUnreachable || unreachableCount > 0) && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                aria-pressed={onlyUnreachable}
                onClick={() => (onlyUnreachable ? clearStatusFilter() : setSearchParams((prev) => { const p = new URLSearchParams(prev); p.set('status', 'unreachable'); return p; }, { replace: true }))}
                className={cn(
                  'inline-flex h-10 items-center gap-1.5 rounded-lg border px-3 text-sm font-medium transition-colors sm:h-8',
                  onlyUnreachable ? 'border-accent bg-accent-soft text-fg' : 'border-border bg-surface text-fg-muted hover:bg-surface-2 hover:text-fg',
                )}
              >
                {t('servers.filterUnreachable')}
                <span className={cn('tabular-nums text-xs', onlyUnreachable ? 'text-fg-muted' : 'text-fg-faint')}>{unreachableCount}</span>
                {onlyUnreachable && <X className="h-3.5 w-3.5" aria-hidden="true" />}
              </button>
              {onlyUnreachable && unreachableCount === 0 && (
                <p className="text-sm text-fg-muted">
                  {t('servers.filterUnreachableNone')}{' '}
                  <button type="button" onClick={clearStatusFilter} className="font-medium text-accent underline-offset-2 hover:underline">{t('servers.filterShowAll')}</button>
                </p>
              )}
            </div>
          )}
          {totalServers >= SEARCH_FROM && (
            <div className="relative sm:max-w-xs">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-faint" aria-hidden="true" />
              <Input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t('servers.searchPh')}
                aria-label={t('servers.searchPh')}
                className="pl-9 pr-9 [&::-webkit-search-cancel-button]:appearance-none"
              />
              {query && (
                <button type="button" onClick={() => setQuery('')} aria-label={t('common.clear')} className="absolute right-1 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded text-fg-muted hover:text-fg">
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
              )}
            </div>
          )}
          {needle && shownCount === 0 && (
            <p className="text-sm text-fg-muted">{t('servers.searchNone', { query: query.trim() })}</p>
          )}
          {eligible.map((agent) => {
            const allOnAgent = serversByAgent[agent.id] ?? [];
            const servers = allOnAgent.filter(matches);
            const loadFailed = agent.id in agentErrors;
            const hasData = agent.id in serversByAgent;
            // While searching or filtering, a card without hits is noise.
            if (filtering && servers.length === 0) return null;
            const suggestions = filtering ? [] : suggestionsFor(agent, allOnAgent);
            return (
              <section key={agent.id} aria-label={agent.name} className="rounded-xl border border-border bg-surface shadow-card">
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 rounded-t-xl border-b border-border bg-surface-2/60 py-2 pl-4 pr-2 sm:pl-5">
                  <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                    <h2 className="text-sm font-semibold text-fg">{agent.name}</h2>
                    {agent.fqdn && agent.fqdn !== agent.name && (
                      <span className="min-w-0 truncate font-mono text-xs text-fg-muted">{agent.fqdn}</span>
                    )}
                    {/* Adopted is the normal state on this page; only a deviation gets a badge. */}
                    {agent.status !== 'adopted' && <StatusBadge status={agent.status} />}
                    {hasData && (
                      <span className="whitespace-nowrap text-xs text-fg-muted">
                        · {filtering && servers.length !== allOnAgent.length
                          ? t('servers.shownOf', { shown: servers.length, total: t('counts.servers', { count: allOnAgent.length }) })
                          : t('counts.servers', { count: allOnAgent.length })}
                      </span>
                    )}
                    {loadFailed && hasData && (
                      <span role="status" className="whitespace-nowrap text-xs text-warning-fg">
                        · {t('servers.agentStale')}{' '}
                        <button type="button" onClick={fetchData} className="font-medium underline underline-offset-2 hover:no-underline">{t('common.retry')}</button>
                      </span>
                    )}
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => openAdd(agent.id)}
                    aria-label={t('servers.addToAgent', { agent: agent.name })}
                    title={t('servers.addToAgent', { agent: agent.name })}
                    className="max-sm:h-10"
                  >
                    <Plus className="h-4 w-4" aria-hidden="true" />
                    {t('servers.addShort')}
                  </Button>
                </div>
                {loadFailed && !hasData ? (
                  <p role="alert" className="flex flex-wrap items-center gap-x-2 px-4 py-4 text-sm text-danger-fg sm:px-5">
                    {t('servers.loadFailed')}
                    <button type="button" onClick={fetchData} className="font-medium underline underline-offset-2 hover:no-underline">{t('common.retry')}</button>
                  </p>
                ) : servers.length === 0 ? (
                  <p className="px-4 py-4 text-sm text-fg-muted sm:px-5">{t('servers.onAgentNone')}</p>
                ) : (
                  <ul className="divide-y divide-border">
                    {servers.map((s) => {
                      const u = usage(s.id);
                      const used = u.own.filter((d) => d.status !== 'deleting').length;
                      const others = otherRefs(s.id);
                      const gone = isRemoving(s);
                      const health = healthFor(s.id);
                      const bad = health.error + health.notServed;
                      // Link to the worst kind so the filtered list is not empty.
                      const problemFilter = health.error > 0 ? 'error' : health.notServed > 0 ? 'not_served' : health.limited > 0 ? 'degraded' : '';
                      const problems = [
                        health.error > 0 && t('servers.healthError', { count: health.error }),
                        health.notServed > 0 && t('servers.healthNotServed', { count: health.notServed }),
                        health.limited > 0 && t('servers.healthLimited', { count: health.limited }),
                      ].filter(Boolean).join(' · ');
                      const origin = serverOrigin(s.notes);
                      // "also on" needs every agent's list; with one missing it would be half the answer.
                      const also = Object.keys(agentErrors).length > 0 ? [] : alsoOn(s);
                      // An agent that went offline a moment ago says nothing current about its backends.
                      const backend = agent.status === 'offline' && backendOf(s) === 'ok' ? 'unknown' : backendOf(s);
                      const downPorts = (s.probes ?? []).filter((p) => !p.ok);
                      const source = sources.find((src) => src.id === s.discovery_source_id);
                      const notice = gone ? null : discoveryNotice(s, inUse(s.id));
                      const viewAge = notice?.seenAt
                        ? t('servers.discovery.asOf', { time: notice.stale ? formatRelativeTime(notice.seenAt) : formatClock(notice.seenAt) })
                        : notice ? t('servers.discovery.ageUnknown') : undefined;
                      const guest = /\/lxc\//.test(s.external_id ?? '') ? 'container' : /\/qemu\//.test(s.external_id ?? '') ? 'vm' : 'machine';
                      return (
                        <li
                          key={s.id}
                          className={cn(
                            'flex flex-col gap-x-4 gap-y-1.5 px-4 py-3 sm:flex-row sm:items-center sm:px-5',
                            gone && 'opacity-60',
                            !gone && (bad > 0 || backend === 'down') && 'bg-danger-soft/30 shadow-[inset_3px_0_0_var(--danger)]',
                          )}
                        >
                          <div className="min-w-0 sm:w-48 sm:flex-shrink-0 lg:w-64">
                            <p className="flex min-w-0 items-center gap-2">
                              <span className="truncate text-sm font-medium text-fg">{s.name}</span>
                              {s.external_id && (
                                <span title={s.external_id} className="flex-shrink-0 rounded bg-surface-3 px-1.5 py-0.5 text-xs text-fg-muted">
                                  {source?.name ?? t('discovery.importedBadge')}
                                </span>
                              )}
                              {notice?.notRunning && (
                                <span title={viewAge} className="flex-shrink-0 rounded bg-warning-soft px-1.5 py-0.5 text-xs font-medium text-warning-fg">
                                  {notice.notRunning === 'stopped' ? t(`servers.discovery.stopped.${guest}`) : t(`servers.discovery.state.${guest}`, { status: notice.notRunning })}
                                  {notice.stale && viewAge && <span className="font-normal"> · {viewAge}</span>}
                                </span>
                              )}
                              {s.discovery_missing_since && (
                                <span
                                  title={t('discovery.goneTitle', { when: formatDateTime(s.discovery_missing_since) })}
                                  className="flex-shrink-0 rounded bg-warning-soft px-1.5 py-0.5 text-xs font-medium text-warning-fg"
                                >
                                  {t('discovery.goneBadge')}
                                </span>
                              )}
                            </p>
                            {s.notes && <p className="truncate text-xs text-fg-muted" title={origin ? undefined : s.notes}>{origin ? originText(origin) : s.notes}</p>}
                          </div>
                          <div className="min-w-0 flex-1">
                            <p className="truncate text-sm" title={s.address}>
                              <span className="font-mono text-fg">{s.address}</span>
                              {also.length > 0 && <span className="text-xs text-fg-muted"> · {t('servers.alsoOn', { agents: also.join(', ') })}</span>}
                            </p>
                            {notice?.newAddress && (
                              <p className="flex flex-wrap items-center gap-x-1.5 text-xs text-warning-fg" title={viewAge}>
                                <span>{t('servers.discovery.addressIn', { source: source?.type_name ?? source?.name ?? t('discovery.importedBadge') })} <span className="font-mono">{notice.newAddress}</span></span>
                                {notice.stale && viewAge && <span>· {viewAge}</span>}
                                <span aria-hidden="true">·</span>
                                <button type="button" onClick={() => void adoptAddress(s, notice.newAddress!)} disabled={adopting === s.id}
                                  className="font-medium underline underline-offset-2 hover:no-underline disabled:opacity-60">
                                  {t('servers.discovery.adopt')}
                                </button>
                              </p>
                            )}
                          </div>
                          <div className="flex flex-shrink-0 flex-wrap items-center justify-between gap-2 sm:justify-end">
                            {!gone && <BackendBadge state={backend} server={s} agent={agent} down={downPorts} />}
                            <span className="flex min-w-0 items-center gap-1 text-xs text-fg-muted">
                              {gone ? (
                                <span role="status" className="font-medium text-warning-fg">{t('servers.removing')}</span>
                              ) : used > 0 ? (
                                <>
                                  <Link to={`/domains?server=${encodeURIComponent(s.id)}`} className="truncate underline decoration-border-strong underline-offset-2 hover:text-fg">
                                    {t('servers.domainCount', { count: used })}
                                  </Link>
                                  {problems && (
                                    <>
                                      <span aria-hidden="true">·</span>
                                      <Link
                                        to={`/domains?server=${encodeURIComponent(s.id)}&status=${problemFilter}`}
                                        className={cn('truncate font-medium hover:underline', bad > 0 ? 'text-danger-fg' : 'text-warning-fg')}
                                      >
                                        {problems}
                                      </Link>
                                    </>
                                  )}
                                </>
                              ) : others.length === 0 ? (
                                t('servers.usedBy', { count: 0 })
                              ) : null}
                              {!gone && others.length > 0 && (
                                <>
                                  {used > 0 && <span aria-hidden="true">·</span>}
                                  <RefsPopover refs={others} fqdn={fqdn} />
                                </>
                              )}
                            </span>
                            <div className="flex flex-shrink-0 items-center gap-1">
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => openEdit(s)}
                                disabled={gone}
                                aria-label={t('servers.editNamed', { name: s.name })}
                                title={t('servers.editNamed', { name: s.name })}
                                className="max-sm:h-10"
                              >
                                <Pencil className="h-4 w-4" aria-hidden="true" />
                                {t('servers.edit')}
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => startRemove(s)}
                                disabled={gone}
                                aria-label={t('servers.removeNamed', { name: s.name })}
                                title={t('servers.removeNamed', { name: s.name })}
                                className="hover:text-danger-fg max-sm:h-10"
                              >
                                <Trash2 className="h-4 w-4" aria-hidden="true" />
                                <span className="max-sm:sr-only">{t('common.remove')}</span>
                              </Button>
                            </div>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
                {suggestions.length > 0 && (
                  <div className="rounded-b-xl border-t border-border bg-surface-2/30 px-4 py-3 sm:px-5">
                    <p className="mb-2 text-xs font-medium text-fg-muted">{t('servers.suggestedTitle')}</p>
                    <ul className="space-y-2">
                      {suggestions.map((s) => {
                        const sub = subdomainOf(s.names[0]);
                        return (
                          <li key={s.key} className="flex items-center justify-between gap-4">
                            <div className="min-w-0">
                              {s.server ? (
                                <>
                                  <p className="truncate text-sm text-fg">
                                    {s.names.length > 0 && <span className="font-mono">{s.names.join(', ')} → </span>}
                                    <span className="font-mono">{s.server.name}:{s.port ?? ''}</span>
                                  </p>
                                  <p className="truncate text-xs text-fg-muted">{t('servers.suggestedNoDomain')}</p>
                                </>
                              ) : (
                                <>
                                  <p className="truncate font-mono text-sm text-fg">{s.addr}</p>
                                  {s.names.length > 0 && <p className="truncate text-xs text-fg-muted">{t('servers.suggestedUsedBy', { names: s.names.join(', ') })}</p>}
                                </>
                              )}
                            </div>
                            {s.server ? (
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => navigate(domainPath(s.server!.id, { port: s.port, subdomain: sub }))}
                                aria-label={t('servers.suggestedDomainNamed', { addr: s.addr })}
                                className="flex-shrink-0 max-sm:h-10"
                              >
                                <Plus className="h-4 w-4" aria-hidden="true" />
                                {t('servers.createDomain')}
                              </Button>
                            ) : (
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => openAdd(agent.id, {
                                  name: sub ?? s.host,
                                  address: s.host,
                                  notes: s.names.length > 0 ? nginxNote(s.names) : '',
                                }, { port: s.port, subdomain: sub })}
                                aria-label={t('servers.addSuggestionNamed', { addr: s.addr })}
                                className="flex-shrink-0 max-sm:h-10"
                              >
                                <Plus className="h-4 w-4" aria-hidden="true" />
                                {t('servers.addSuggestion')}
                              </Button>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}

      <Modal
        open={showForm}
        onClose={requestCloseForm}
        title={editing ? t('servers.editServer') : t('servers.addServer')}
        footer={
          <>
            {missingRequired ? <span className="mr-auto text-xs text-fg-muted">{t('domains.stillNeeded', { fields: missingFields.join(', ') })}</span>
              : editing && (
                <Link to={activityLink('server', editing.id)} className="mr-auto inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline">
                  <History className="h-3.5 w-3.5" aria-hidden="true" />
                  {t('servers.history')}
                </Link>
              )}
            <Button variant="secondary" onClick={requestCloseForm}>{t('common.cancel')}</Button>
            <Button onClick={handleSave} loading={saving} disabled={missingRequired || addressInvalid || unchanged || !!nameError}>
              {editing ? t('common.save') : t('servers.addServer')}
            </Button>
          </>
        }
      >
        <form
          className="space-y-4"
          onSubmit={(e) => { e.preventDefault(); handleSave(); }}
        >
          {error && <Callout tone="danger">{error}</Callout>}
          {editing ? (
            eligible.length > 1 && (
              <div>
                <p className="mb-1.5 text-sm font-medium text-fg">{t('servers.agent')}</p>
                <p className="text-sm text-fg-muted">{agents.find((a) => a.id === editing.agent_id)?.name ?? editing.agent_id}</p>
              </div>
            )
          ) : eligible.length > 1 && (
            <Field label={t('servers.agent')} htmlFor="server-agent">
              <Select id="server-agent" value={formAgent} onChange={(e) => { setFormAgent(e.target.value); setShowAllNets(false); setNameTaken(''); }}>
                {eligible.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </Select>
            </Field>
          )}
          <Field label={t('common.name')} htmlFor="server-name">
            <Input
              id="server-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t('servers.namePh')}
              data-autofocus={agentPreset || undefined}
              aria-invalid={nameError ? true : undefined}
              aria-describedby={nameError ? 'server-name-error' : undefined}
            />
            {nameError && <p id="server-name-error" className="mt-1.5 text-xs text-danger-fg">{nameError}</p>}
          </Field>
          <Field label={t('common.address')} htmlFor="server-address">
            <Input
              id="server-address"
              value={address}
              onChange={(e) => { setAddress(e.target.value); setPastedPort(undefined); }}
              onPaste={(e) => {
                // A pasted URL or host:port keeps only the host here; its port
                // goes on to the domain step.
                const cleaned = cleanPastedAddress(e.clipboardData.getData('text'));
                if (!cleaned) return;
                e.preventDefault();
                setAddress(cleaned.host);
                setPastedPort(editing ? undefined : cleaned.port);
              }}
              className="font-mono placeholder:font-sans"
              placeholder={t('servers.addressPh')}
              aria-invalid={addressInvalid || undefined}
              aria-describedby="server-address-hint"
              autoComplete="off"
              spellCheck={false}
            />
            <p
              id="server-address-hint"
              className={cn('mt-1.5 text-xs', addressInvalid ? 'text-danger-fg' : duplicate ? 'text-warning-fg' : 'text-fg-muted')}
            >
              {addressProblem === 'port' ? t('servers.addressNoPort')
                : addressProblem === 'url' ? t('servers.addressNoScheme')
                  : duplicate ? t('servers.addressDuplicate', { name: duplicate.name })
                    : pastedPort ? t('servers.portKept', { port: pastedPort })
                      : addressMoved && followCount > 0 ? t('servers.addressFollow', { count: followCount })
                        : t('servers.addressHint')}
            </p>
            {/* Detected-subnet shortcuts (§38): prefill the network prefix so the
                operator only types the host part. Always still editable. */}
            {nets.length > 0 && (
              <div className="mt-2">
                <button
                  type="button"
                  onClick={() => setShowNets((v) => !v)}
                  aria-expanded={showNets}
                  className="inline-flex min-h-8 items-center gap-1 rounded text-xs font-medium text-fg-muted hover:text-fg"
                >
                  {showNets ? <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" /> : <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />}
                  {t('servers.detectedNetsToggle', { count: nets.length })}
                </button>
                {showNets && <div className="mt-1 flex flex-wrap gap-1.5">
                  {visibleNets.map((n) => (
                    <button
                      key={n.network}
                      type="button"
                      onClick={() => setAddress(prefillFromNetwork(n))}
                      title={t('servers.useNetwork', { network: n.network })}
                      className="inline-flex min-h-8 items-center gap-1.5 rounded-md border border-border-strong bg-surface-2 px-2 text-xs text-fg-muted transition-colors hover:border-accent hover:text-fg"
                    >
                      {n.interface && <span className="font-medium text-fg">{n.interface}</span>}
                      <span className="font-mono">{n.network}</span>
                    </button>
                  ))}
                  {nets.length > NETS_VISIBLE && (
                    <button
                      type="button"
                      onClick={() => setShowAllNets((v) => !v)}
                      className="inline-flex min-h-8 items-center rounded-md px-2 text-xs font-medium text-fg-muted underline underline-offset-2 hover:text-fg"
                    >
                      {showAllNets ? t('servers.netsFewer') : t('servers.netsMore', { count: nets.length - NETS_VISIBLE })}
                    </button>
                  )}
                </div>}
              </div>
            )}
          </Field>
          <Field label={t('servers.notesLabel')} htmlFor="server-notes">
            <Input id="server-notes" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder={t('servers.notesPh')} />
          </Field>
          {/* Lets Enter in a field submit the form; the visible buttons live in the footer. */}
          <button type="submit" hidden />
        </form>
      </Modal>

      <ConfirmDialog
        open={discardAsk}
        onClose={() => setDiscardAsk(false)}
        onConfirm={() => { setDiscardAsk(false); closeForm(); }}
        title={t('servers.discardTitle')}
        message={t('servers.discardMsg')}
        confirmLabel={t('servers.discardConfirm')}
        danger
      />

      {discoverAgent && (
        <DiscoverImportModal
          open
          onClose={() => setDiscoverAgent(null)}
          agent={discoverAgent}
          agents={agents}
          sources={sources}
          onImported={fetchData}
        />
      )}

      {removal && (
        <RemoveServerDialog
          server={removal.server}
          plan={removal.plan}
          targets={allServers.filter((s) => s.id !== removal.server.id && !isRemoving(s))}
          agentName={(id) => agents.find((a) => a.id === id)?.name ?? id}
          loading={deleting}
          onClose={() => setRemoval(null)}
          onConfirm={confirmRemove}
          onMove={moveAndRemove}
        />
      )}
    </div>
  );
}

const BACKEND_TONE: Record<Exclude<BackendState, 'unused'>, { badge: string; dot: string }> = {
  ok: { badge: 'bg-success-soft text-success-fg', dot: 'bg-success' },
  down: { badge: 'bg-danger-soft text-danger-fg', dot: 'bg-danger' },
  unknown: { badge: 'bg-surface-2 text-fg-muted', dot: 'bg-fg-faint' },
};

/**
 * Whether the agent can reach the server's ports in use: green, red with the
 * ports and since when, or grey when nobody knows (and why, on hover). A
 * server nothing sends traffic to has no port to check and gets no badge.
 */
function BackendBadge({ state, server, agent, down }: { state: BackendState; server: Server; agent: Agent; down: NonNullable<Server['probes']> }) {
  const { t } = useTranslation();
  if (state === 'unused') return null;
  const tone = BACKEND_TONE[state];
  let label = t('servers.probeUnknown');
  let title: string;
  if (state === 'down') {
    const since = down.map((p) => p.since).filter(Boolean).sort()[0];
    label = t('servers.probeDown', { ports: down.map((p) => p.port).join(', :') }) + (since ? ` · ${t('banner.since', { time: formatClock(since) })}` : '');
    title = down.map((p) => t('servers.probeDownTitle', { agent: agent.name, address: server.address, port: p.port, error: p.error || '—' })).join('\n');
  } else if (state === 'ok') {
    const checked = (server.probes ?? []).map((p) => p.checked_at).sort()[0];
    label = t('servers.probeOk');
    title = t('servers.probeOkTitle', { agent: agent.name, address: server.address, time: checked ? formatClock(checked) : '' });
  } else {
    title = agent.status === 'offline' ? t('servers.probeUnknownOffline', { agent: agent.name })
      : !agent.features?.includes('backend_probes') ? t('servers.probeUnknownOld', { agent: agent.name })
        : t('servers.probeUnknownPending');
  }
  const badge = cn('inline-flex max-w-full items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium', tone.badge);
  const body = (
    <>
      <span className={cn('h-1.5 w-1.5 flex-shrink-0 rounded-full', tone.dot)} aria-hidden="true" />
      <span className="truncate">{label}</span>
      {title && state !== 'ok' && <span className="sr-only">{title}</span>}
    </>
  );
  // A backend that is down has a story (since when, did it flap): its history is one click away.
  if (state === 'down') {
    return <Link to={activityLink('server', server.id)} title={title} className={cn(badge, 'hover:brightness-105')}>{body}</Link>;
  }
  return <span title={title} className={badge}>{body}</span>;
}

// RefsPopover names the other domains that use a server through a path route
// or as a failover backup. It is a click target (works on touch, unlike a
// title) that opens a short list linking each domain to the right tab.
function RefsPopover({ refs, fqdn }: { refs: OtherRef[]; fqdn: (d: Domain) => string }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const boxRef = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (!boxRef.current?.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => { document.removeEventListener('mousedown', onDown); document.removeEventListener('keydown', onKey); };
  }, [open]);
  const routes = refs.filter((r) => r.kind === 'route').length;
  const backups = refs.length - routes;
  const label = routes > 0 && backups > 0 ? t('servers.refsBoth', { routes, backups })
    : routes > 0 ? t('servers.refsRoutes', { count: routes })
      : t('servers.refsBackups', { count: backups });
  return (
    <span ref={boxRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="inline-flex min-h-8 items-center gap-0.5 whitespace-nowrap rounded text-accent hover:underline"
      >
        {label}
        <ChevronDown className="h-3 w-3" aria-hidden="true" />
      </button>
      {open && (
        <span className="absolute right-0 top-full z-20 mt-1 block w-72 max-w-[calc(100vw-2rem)] rounded-lg border border-border bg-surface p-1.5 text-left shadow-lg">
          {refs.map((r, i) => (
            <Link
              key={`${r.domain.id}-${r.kind}-${i}`}
              to={`/domains?edit=${r.domain.id}&tab=${r.kind === 'route' ? 'routes' : 'failover'}`}
              className="block rounded-md px-2 py-1.5 text-xs hover:bg-surface-2"
            >
              <span className="block truncate font-mono text-fg">{fqdn(r.domain)}</span>
              <span className="block text-fg-muted">
                {r.kind === 'route' ? t('servers.refRoute', { path: r.path ?? '/' }) : t('servers.refBackup')}
              </span>
            </Link>
          ))}
        </span>
      )}
    </span>
  );
}

// RemoveServerDialog is the one dialog for removing a server. A server in use
// offers to move its domains to another server first (they keep running) and
// keeps "delete with its domains" as the second choice. When path routes block
// the delete it names the domains to change instead of offering a delete that
// cannot succeed.
function RemoveServerDialog({ server, plan, targets, agentName, loading, onClose, onConfirm, onMove }: {
  server: Server;
  plan: RemovalPlan;
  /** Servers the domains can move to. */
  targets: Server[];
  agentName: (id: string) => string;
  loading: boolean;
  onClose: () => void;
  onConfirm: () => void;
  onMove: (targetId: string, onProgress: (done: number) => void) => Promise<string[]>;
}) {
  const { t } = useTranslation();
  const blocked = plan.kind === 'path_routes';
  const movable = plan.kind === 'in_use' && plan.domains.length > 0 && targets.length > 0;
  // Same agent first: moving there keeps DNS as it is.
  const sameAgent = targets.filter((s) => s.agent_id === server.agent_id);
  const otherAgents = targets.filter((s) => s.agent_id !== server.agent_id);
  // No preselection: moving production traffic to a server nobody picked is
  // worse than one extra click. A server with the same address on the same
  // agent is offered as the likely target.
  const [target, setTarget] = useState('');
  const host = parseAddr(server.address).host;
  const suggested = sameAgent.find((s) => canonHost(parseAddr(s.address).host) === canonHost(host));
  const [moving, setMoving] = useState<number | null>(null);
  const [failures, setFailures] = useState<string[]>([]);
  const busy = loading || moving !== null;

  const title = blocked ? t('servers.removeBlockedTitle', { name: server.name })
    : plan.kind === 'in_use' && plan.domains.length > 0 ? t('servers.removeUsedTitle', { name: server.name })
      : plan.kind === 'in_use' ? t('servers.removeInUseTitle', { name: server.name })
        : t('servers.removeTitle', { name: server.name });
  const count = plan.kind === 'in_use' ? plan.domains.length : 0;

  async function move() {
    if (!target) return;
    setFailures([]);
    setMoving(0);
    try {
      setFailures(await onMove(target, (n) => setMoving(n)));
    } finally {
      setMoving(null);
    }
  }

  const footer = blocked ? (
    <Button variant="secondary" onClick={onClose}>{t('common.close')}</Button>
  ) : movable ? (
    <>
      <Button variant="secondary" onClick={onClose} disabled={busy}>{t('common.cancel')}</Button>
      <Button onClick={move} loading={moving !== null} disabled={busy || !target}>
        {moving !== null ? t('servers.moving', { done: moving, count }) : t('servers.moveAndRemove', { count })}
      </Button>
    </>
  ) : (
    <>
      <Button variant="secondary" onClick={onClose}>{t('common.cancel')}</Button>
      <Button variant="danger" onClick={onConfirm} loading={loading}>
        {count > 0 ? t('servers.removeWithDomains', { count }) : t('common.remove')}
      </Button>
    </>
  );

  return (
    <Modal open onClose={() => { if (!busy) onClose(); }} title={title} footer={footer}>
      <div className="space-y-4 text-sm leading-relaxed text-fg-muted">
        {plan.kind === 'free' && <p>{t('servers.removeFree')}</p>}
        {plan.kind === 'in_use' && (
          <>
            {plan.domains.length > 0 && <RefList intro={movable ? undefined : t('servers.removeInUseDomains')} refs={plan.domains} />}
            {movable && (
              <Field label={t('servers.moveTo')} htmlFor="move-target">
                <Select id="move-target" value={target} onChange={(e) => setTarget(e.target.value)} disabled={busy}>
                  <option value="" disabled>{t('servers.moveChoose')}</option>
                  {sameAgent.length > 0 && (
                    <optgroup label={agentName(server.agent_id)}>
                      {sameAgent.map((s) => <option key={s.id} value={s.id}>{s.name} · {s.address}</option>)}
                    </optgroup>
                  )}
                  {otherAgents.length > 0 && (
                    <optgroup label={t('servers.otherAgents')}>
                      {otherAgents.map((s) => <option key={s.id} value={s.id}>{s.name} · {s.address} ({agentName(s.agent_id)})</option>)}
                    </optgroup>
                  )}
                </Select>
                {suggested && target !== suggested.id && (
                  <button
                    type="button"
                    onClick={() => setTarget(suggested.id)}
                    disabled={busy}
                    className="mt-1.5 inline-flex min-h-8 items-center text-xs font-medium text-accent hover:underline"
                  >
                    {t('servers.moveSuggest', { name: suggested.name })}
                  </button>
                )}
              </Field>
            )}
            {plan.domains.length > 0 && movable && (
              <div className="flex flex-col items-start gap-2 border-t border-border pt-3 sm:flex-row sm:items-center sm:justify-between">
                <p className="min-w-0 text-xs sm:flex-1">{t('servers.cascadeNote')}</p>
                <Button variant="danger-ghost" size="sm" onClick={onConfirm} loading={loading} disabled={busy}>
                  {t('servers.removeWithDomains', { count })}
                </Button>
              </div>
            )}
            {plan.backups.length > 0 && <RefList intro={t('servers.removeInUseBackups')} refs={plan.backups} />}
            {failures.length > 0 && (
              <Callout tone="danger" title={t('servers.moveFailedTitle')}>
                <ul className="space-y-1">
                  {failures.map((f) => <li key={f} className="[overflow-wrap:anywhere]">{f}</li>)}
                </ul>
              </Callout>
            )}
          </>
        )}
        {plan.kind === 'path_routes' && <RefList intro={t('servers.removeBlockedBody')} refs={plan.domains} link />}
      </div>
    </Modal>
  );
}

function RefList({ intro, refs, link }: { intro?: string; refs: DomainRef[]; link?: boolean }) {
  return (
    <div>
      {intro && <p>{intro}</p>}
      <ul className={cn('space-y-1', intro && 'mt-1.5')}>
        {refs.map((r) => (
          <li key={r.id} className="truncate font-mono text-xs text-fg">
            {link && r.id > 0
              ? <Link to={`/domains?edit=${r.id}&tab=routes`} className="text-accent hover:underline">{r.name}</Link>
              : r.name}
            {r.port ? <span className="text-fg-muted"> → :{r.port}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  );
}
