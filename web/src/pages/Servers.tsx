import { useState, useEffect, useCallback, useRef } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Pencil, Plus, RefreshCw, ScanSearch, Server as ServerIcon, Trash2 } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { Agent, Server, Domain, DiscoveredNetwork, DiscoverySource, Zone } from '../lib/types';
import { domainFqdn } from '../lib/utils';
import { cn } from '../lib/cn';
import StatusBadge from '../components/StatusBadge';
import Modal from '../components/Modal';
import EmptyState from '../components/EmptyState';
import Button from '../components/Button';
import { buttonClass } from '../components/button-styles';
import Callout from '../components/Callout';
import HelpTip from '../components/HelpTip';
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

// sortNetworks lists IPv4 networks before IPv6 ones (a LAN or VPN IPv4 is the
// usual way an agent reaches a backend), keeping the agent's order otherwise.
function sortNetworks(nets: DiscoveredNetwork[]): DiscoveredNetwork[] {
  const v4 = (n: DiscoveredNetwork) => (n.network.includes(':') ? 1 : 0);
  return [...nets].sort((a, b) => v4(a) - v4(b));
}

// How many detected networks the add-server form shows before "show more".
const NETS_VISIBLE = 4;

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

// parseAddr splits a stored Server address ("host", "host:port", "[::1]:port")
// into host + port so it can be canonicalized the same way as a discovered
// upstream.
function parseAddr(addr: string): { host: string; port?: number } {
  const a = addr.trim();
  const m6 = a.match(/^\[(.+)\]:(\d+)$/); // [ipv6]:port
  if (m6) return { host: m6[1], port: Number(m6[2]) };
  const i = a.lastIndexOf(':');
  if (i > 0 && /^\d+$/.test(a.slice(i + 1)) && !a.slice(0, i).includes(':')) {
    return { host: a.slice(0, i), port: Number(a.slice(i + 1)) };
  }
  return { host: a };
}

// addressHasSchemeOrPath catches a pasted URL ("http://10.0.0.5/app"): the
// API wants the bare host, so the form says so before submitting.
function addressHasSchemeOrPath(addr: string): boolean {
  const a = addr.trim();
  return a.includes('://') || /[/?#\s]/.test(a);
}

/** A domain that uses a server, named by its full hostname. */
interface DomainRef { id: number; name: string }

// What removing a server would touch. in_use can be resolved by deleting the
// domains with it (cascade); path_routes cannot: the routes live on other
// domains and have to be changed first.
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

export default function Servers() {
  const { t } = useTranslation();
  const toast = useToast();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [serversByAgent, setServersByAgent] = useState<Record<string, Server[]>>({});
  const [domains, setDomains] = useState<Domain[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [loading, setLoading] = useState(true);
  // Set when the first load failed: the page shows an error, not "no servers".
  // A failed refresh keeps the list it has and only toasts.
  const [loadError, setLoadError] = useState('');
  const [loaded, setLoaded] = useState(false);
  const loadedRef = useRef(false);

  // Add / edit form. editing is the server being edited; null means "add".
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<Server | null>(null);
  const [formAgent, setFormAgent] = useState('');
  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [notes, setNotes] = useState('');
  // Port of a discovered nginx upstream, handed on to "Create domain".
  const [suggestedPort, setSuggestedPort] = useState<number | undefined>();
  // Set when the add dialog was opened to continue straight into a new domain.
  const [thenDomain, setThenDomain] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [showAllNets, setShowAllNets] = useState(false);

  const [removal, setRemoval] = useState<{ server: Server; plan: RemovalPlan } | null>(null);
  const [deleting, setDeleting] = useState(false);
  // Servers whose cascade delete was started; shown as "Removing…" until gone.
  const [removing, setRemoving] = useState<Set<string>>(new Set());

  // Server discovery (#25): configured sources and the agent being imported into.
  const [sources, setSources] = useState<DiscoverySource[]>([]);
  const [discoverAgent, setDiscoverAgent] = useState<Agent | null>(null);

  const eligible = agents.filter((a) => a.status === 'adopted' || a.status === 'offline');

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
      const entries = await Promise.all(managed.map(async (ag) => {
        try { return [ag.id, await api.listServers(ag.id)] as const; }
        catch { return [ag.id, [] as Server[]] as const; }
      }));
      setServersByAgent(Object.fromEntries(entries));
      setLoaded(true);
      loadedRef.current = true;
      setLoadError('');
    } catch (err) {
      // A network failure has no useful text of its own ("Failed to fetch").
      const msg = err instanceof ApiError ? errMessage(err, t('servers.loadFailed')) : t('auth.cantReachBody');
      setLoadError(msg);
      if (loadedRef.current) toast.error(msg);
    } finally {
      setLoading(false);
    }
  }, [toast, t]);

  useEffect(() => { fetchData(); }, [fetchData]);

  // A cascade delete finishes in the reconciler; poll until the server is gone.
  const removingCount = removing.size;
  useEffect(() => {
    if (removingCount === 0) return;
    const id = setInterval(fetchData, 4000);
    return () => clearInterval(id);
  }, [removingCount, fetchData]);
  useEffect(() => {
    const present = new Set(Object.values(serversByAgent).flat().map((sv) => sv.id));
    setRemoving((prev) => {
      const next = new Set([...prev].filter((id) => present.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [serversByAgent]);

  function openAdd(agentId?: string, prefill?: { name?: string; address?: string; notes?: string; port?: number }) {
    setEditing(null);
    setFormAgent(agentId ?? eligible[0]?.id ?? '');
    setName(prefill?.name ?? ''); setAddress(prefill?.address ?? ''); setNotes(prefill?.notes ?? ''); setError('');
    setSuggestedPort(prefill?.port);
    setThenDomain(false);
    setShowAllNets(false);
    setShowForm(true);
  }

  function openEdit(server: Server) {
    setEditing(server);
    setFormAgent(server.agent_id);
    setName(server.name); setAddress(server.address); setNotes(server.notes ?? ''); setError('');
    setSuggestedPort(undefined);
    setThenDomain(false);
    setShowAllNets(false);
    setShowForm(true);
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
      openAdd();
      setThenDomain(searchParams.get('next') === 'domain');
    }
    setSearchParams((prev) => {
      const p = new URLSearchParams(prev);
      p.delete('add'); p.delete('next'); p.delete('edit');
      return p;
    }, { replace: true });
    // openAdd/openEdit only read state that is current at this point.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wantAdd, wantEdit, loading]);

  // suggestionsFor turns an agent's discovered nginx upstreams (§52) into Server
  // suggestions: collapse by address, merge the vhost names, and drop any host
  // that is already a Server. A Server is identified by its host (the port lives
  // on the domain, not the server), so a registered host suppresses every
  // discovered upstream on it — re-suggesting :2412 on a box already added as a
  // Server is pure noise. The operator confirms each with a name/notes — the
  // orchestrator never creates these on its own.
  const suggestionsFor = (agent: Agent, servers: Server[]) => {
    const existingHosts = new Set(servers.map((s) => canonHost(parseAddr(s.address).host)));
    const byKey = new Map<string, { addr: string; host: string; port?: number; names: string[] }>();
    for (const u of agent.proxy_detection?.discovered_upstreams ?? []) {
      if (existingHosts.has(canonHost(u.host))) continue;
      const key = canonAddr(u.host, u.port, u.scheme);
      const entry = byKey.get(key);
      if (entry) entry.names.push(...(u.server_names ?? []));
      else byKey.set(key, { addr: u.port ? `${u.host}:${u.port}` : u.host, host: u.host, port: u.port || undefined, names: [...(u.server_names ?? [])] });
    }
    return [...byKey.values()].map((e) => ({ ...e, names: [...new Set(e.names)] }));
  };

  // The port belongs to the domain; the API refuses an address with one (or a
  // scheme / path), so the form says so before submitting.
  const addressHasPort = parseAddr(address).port !== undefined;
  const addressIsUrl = !addressHasPort && addressHasSchemeOrPath(address);
  const addressInvalid = addressHasPort || addressIsUrl;
  const missingRequired = !formAgent || !name.trim() || !address.trim();
  const unchanged = !!editing && name.trim() === editing.name && address.trim() === editing.address && notes === (editing.notes ?? '');

  function domainPath(serverId: string, port?: number) {
    return `/domains?new=1&server=${encodeURIComponent(serverId)}${port ? `&port=${port}` : ''}`;
  }

  async function handleSave() {
    if (missingRequired || addressInvalid) return;
    setSaving(true); setError('');
    try {
      if (editing) {
        await api.updateServer(editing.id, { name: name.trim(), address: address.trim(), notes });
        toast.success(t('servers.saved'));
      } else {
        const created = await api.createServer(formAgent, { name: name.trim(), address: address.trim(), notes: notes || undefined });
        if (thenDomain) {
          setShowForm(false);
          navigate(domainPath(created.id, suggestedPort));
          return;
        }
        toast.push(t('servers.added'), 'success', {
          action: { label: t('servers.createDomain'), onClick: () => navigate(domainPath(created.id, suggestedPort)) },
          duration: 10000,
        });
      }
      setShowForm(false);
      fetchData();
    } catch (err) {
      setError(errMessage(err, editing ? t('servers.saveFailed') : t('servers.addFailed')));
    } finally {
      setSaving(false);
    }
  }

  const zoneName = (id: string) => zones.find((z) => z.id === id)?.name ?? '';
  const ref = (d: Domain): DomainRef => ({ id: d.id, name: domainFqdn(d.subdomain, zoneName(d.zone_id)) });

  // usage lists every domain that refers to a server: as its upstream, through
  // a path route, or as a failover backup.
  const usage = (sid: string) => ({
    own: domains.filter((d) => d.server_id === sid),
    routes: domains.filter((d) => d.server_id !== sid && (d.proxy_config?.routes ?? []).some((r) => r.server_id === sid)),
    backups: domains.filter((d) => d.server_id !== sid && (d.backup_server_ids ?? []).includes(sid)),
  });

  function startRemove(server: Server) {
    const u = usage(server.id);
    const plan: RemovalPlan = u.routes.length > 0
      ? { kind: 'path_routes', domains: u.routes.map(ref) }
      : u.own.length > 0 || u.backups.length > 0
        ? { kind: 'in_use', domains: u.own.map(ref), backups: u.backups.map(ref) }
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
        toast.success(t('servers.removed'));
      }
      setRemoval(null);
      fetchData();
    } catch (err) {
      // The list was stale: the API names what still uses the server.
      const next = err instanceof ApiError && err.status === 409 ? planFromConflict(err.data) : null;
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

  // One configured type names the button after it ("Discover from Proxmox VE").
  const sourceTypes = [...new Set(sources.map((src) => src.type_name))];
  const discoverLabel = sourceTypes.length === 1 ? t('discovery.discoverFrom', { name: sourceTypes[0] }) : t('discovery.discoverServers');

  const totalServers = Object.values(serversByAgent).reduce((n, s) => n + s.length, 0);
  const totalSuggestions = eligible.reduce((n, a) => n + suggestionsFor(a, serversByAgent[a.id] ?? []).length, 0);

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;
  if (!loaded && loadError) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('servers.title')}</h1>
        <Callout tone="danger" title={t('auth.cantReachTitle')}>
          <p>{loadError}</p>
          <Button className="mt-3" variant="secondary" size="sm" onClick={() => { setLoading(true); fetchData(); }}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> {t('common.retry')}
          </Button>
        </Callout>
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
  const followCount = editingUsedBy ? new Set([...editingUsedBy.own, ...editingUsedBy.routes, ...editingUsedBy.backups].map((d) => d.id)).size : 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-3">
        <div className="min-w-0">
          <h1 className="flex items-center gap-2 font-display text-3xl font-bold tracking-tight text-fg">
            {t('servers.title')} <HelpTip term="server" />
          </h1>
          <p className="mt-1 text-sm text-fg-muted">{t('servers.subtitle')}</p>
        </div>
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
          {eligible.map((agent) => {
            const servers = serversByAgent[agent.id] ?? [];
            const suggestions = suggestionsFor(agent, servers);
            return (
              <section key={agent.id} aria-label={agent.name} className="overflow-hidden rounded-xl border border-border bg-surface shadow-card">
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-border bg-surface-2/60 py-2 pl-4 pr-2 sm:pl-5">
                  <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                    <h2 className="text-sm font-semibold text-fg">{agent.name}</h2>
                    {agent.fqdn && agent.fqdn !== agent.name && (
                      <span className="min-w-0 truncate font-mono text-xs text-fg-muted">{agent.fqdn}</span>
                    )}
                    {/* Adopted is the normal state on this page; only a deviation gets a badge. */}
                    {agent.status !== 'adopted' && <StatusBadge status={agent.status} />}
                    <span className="whitespace-nowrap text-xs text-fg-muted">· {t('counts.servers', { count: servers.length })}</span>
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
                {servers.length === 0 ? (
                  <p className="px-4 py-4 text-sm text-fg-muted sm:px-5">{t('servers.onAgentNone')}</p>
                ) : (
                  <ul className="divide-y divide-border">
                    {servers.map((s) => {
                      const u = usage(s.id);
                      const used = u.own.filter((d) => d.status !== 'deleting').length;
                      const others = [...u.routes, ...u.backups];
                      const isRemoving = removing.has(s.id);
                      return (
                        <li key={s.id} className={cn('flex flex-col gap-x-4 gap-y-1.5 px-4 py-3 sm:flex-row sm:items-center sm:px-5', isRemoving && 'opacity-60')}>
                          <div className="min-w-0 sm:w-48 sm:flex-shrink-0 lg:w-64">
                            <p className="flex min-w-0 items-center gap-2">
                              <span className="truncate text-sm font-medium text-fg">{s.name}</span>
                              {s.external_id && (
                                <span title={s.external_id} className="flex-shrink-0 rounded bg-surface-3 px-1.5 py-0.5 text-xs text-fg-muted">
                                  {sources.find((src) => src.id === s.discovery_source_id)?.name ?? t('discovery.importedBadge')}
                                </span>
                              )}
                              {s.discovery_missing_since && (
                                <span
                                  title={t('discovery.goneTitle', { when: new Date(s.discovery_missing_since).toLocaleString() })}
                                  className="flex-shrink-0 rounded bg-warning-soft px-1.5 py-0.5 text-xs font-medium text-warning-fg"
                                >
                                  {t('discovery.goneBadge')}
                                </span>
                              )}
                            </p>
                            {s.notes && <p className="truncate text-xs text-fg-muted">{s.notes}</p>}
                          </div>
                          <p className="min-w-0 flex-1 truncate font-mono text-sm text-fg" title={s.address}>{s.address}</p>
                          <div className="flex flex-shrink-0 items-center justify-between gap-2 sm:justify-end">
                            <span className="min-w-0 truncate text-xs text-fg-muted">
                              {isRemoving ? (
                                <span role="status" className="font-medium text-warning-fg">{t('servers.removing')}</span>
                              ) : used > 0 ? (
                                <Link to={`/domains?server=${encodeURIComponent(s.id)}`} className="text-accent hover:underline">
                                  {t('servers.usedBy', { count: used })}
                                </Link>
                              ) : others.length === 0 ? (
                                t('servers.usedBy', { count: 0 })
                              ) : null}
                              {!isRemoving && others.length > 0 && (
                                <span title={others.map((d) => ref(d).name).join(', ')}>
                                  {used > 0 ? ' · ' : ''}{t('servers.alsoRef', { count: new Set(others.map((d) => d.id)).size })}
                                </span>
                              )}
                            </span>
                            <div className="flex flex-shrink-0 items-center gap-1.5">
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => openEdit(s)}
                                disabled={isRemoving}
                                aria-label={t('servers.editNamed', { name: s.name })}
                                title={t('servers.editNamed', { name: s.name })}
                                className="max-sm:h-10"
                              >
                                <Pencil className="h-4 w-4" aria-hidden="true" />
                                {t('servers.edit')}
                              </Button>
                              <Button
                                variant="danger-ghost"
                                size="sm"
                                onClick={() => startRemove(s)}
                                disabled={isRemoving}
                                aria-label={t('servers.removeNamed', { name: s.name })}
                                className="max-sm:h-10"
                              >
                                <Trash2 className="h-4 w-4" aria-hidden="true" />
                                {t('common.remove')}
                              </Button>
                            </div>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
                {suggestions.length > 0 && (
                  <div className="border-t border-border bg-surface-2/30 px-4 py-3 sm:px-5">
                    <p className="mb-2 text-xs font-medium text-fg-muted">{t('servers.suggestedTitle')}</p>
                    <ul className="space-y-2">
                      {suggestions.map((s) => (
                        <li key={s.addr} className="flex items-center justify-between gap-4">
                          <div className="min-w-0">
                            <p className="truncate font-mono text-sm text-fg">{s.addr}</p>
                            {s.names.length > 0 && (
                              <p className="truncate text-xs text-fg-muted">{t('servers.suggestedUsedBy', { names: s.names.join(', ') })}</p>
                            )}
                          </div>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => openAdd(agent.id, {
                              name: s.names[0] ?? s.host,
                              address: s.host,
                              notes: s.names.length > 0 ? t('servers.suggestedNote', { names: s.names.join(', ') }) : '',
                              port: s.port,
                            })}
                            aria-label={t('servers.addSuggestionNamed', { addr: s.addr })}
                            className="flex-shrink-0 max-sm:h-10"
                          >
                            <Plus className="h-4 w-4" aria-hidden="true" />
                            {t('servers.addSuggestion')}
                          </Button>
                        </li>
                      ))}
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
        onClose={() => setShowForm(false)}
        title={editing ? t('servers.editServer') : t('servers.addServer')}
        footer={
          <>
            {missingRequired && <span className="mr-auto text-xs text-fg-muted">{t('servers.fillRequired')}</span>}
            <Button variant="secondary" onClick={() => setShowForm(false)}>{t('common.cancel')}</Button>
            <Button onClick={handleSave} loading={saving} disabled={missingRequired || addressInvalid || unchanged}>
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
            <Field label={t('servers.agent')} htmlFor="server-agent" hint={t('servers.agentHint')}>
              <Select id="server-agent" value={formAgent} onChange={(e) => { setFormAgent(e.target.value); setShowAllNets(false); }}>
                {eligible.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </Select>
            </Field>
          )}
          <Field label={t('common.name')} htmlFor="server-name">
            <Input id="server-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={t('servers.namePh')} />
          </Field>
          <Field label={t('common.address')} htmlFor="server-address">
            <Input
              id="server-address"
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              className="font-mono placeholder:font-sans"
              placeholder={t('servers.addressPh')}
              aria-invalid={addressInvalid || undefined}
              aria-describedby="server-address-hint"
              autoComplete="off"
              spellCheck={false}
            />
            <p id="server-address-hint" className={`mt-1.5 text-xs ${addressInvalid ? 'text-danger-fg' : 'text-fg-muted'}`}>
              {addressHasPort ? t('servers.addressNoPort')
                : addressIsUrl ? t('servers.addressNoScheme')
                  : addressMoved && followCount > 0 ? t('servers.addressFollow', { count: followCount })
                    : t('servers.addressHint')}
            </p>
            {/* Detected-subnet shortcuts (§38): prefill the network prefix so the
                operator only types the host part. Always still editable. */}
            {nets.length > 0 && (
              <div className="mt-2.5">
                <p className="mb-1.5 text-xs text-fg-muted">{t('servers.detectedNets')}</p>
                <div className="flex flex-wrap gap-1.5">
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
                </div>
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
          loading={deleting}
          onClose={() => setRemoval(null)}
          onConfirm={confirmRemove}
        />
      )}
    </div>
  );
}

// RemoveServerDialog is the one dialog for removing a server: it says up front
// what goes with it, and when path routes block the delete it names the
// domains to change instead of offering a delete that cannot succeed.
function RemoveServerDialog({ server, plan, loading, onClose, onConfirm }: {
  server: Server;
  plan: RemovalPlan;
  loading: boolean;
  onClose: () => void;
  onConfirm: () => void;
}) {
  const { t } = useTranslation();
  const blocked = plan.kind === 'path_routes';
  const title = blocked ? t('servers.removeBlockedTitle', { name: server.name })
    : plan.kind === 'in_use' ? t('servers.removeInUseTitle', { name: server.name })
      : t('servers.removeTitle', { name: server.name });
  const confirmLabel = plan.kind === 'in_use' && plan.domains.length > 0
    ? t('servers.removeWithDomains', { count: plan.domains.length })
    : t('common.remove');

  return (
    <Modal
      open
      onClose={onClose}
      title={title}
      footer={blocked ? (
        <Button variant="secondary" onClick={onClose}>{t('common.close')}</Button>
      ) : (
        <>
          <Button variant="secondary" onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="danger" onClick={onConfirm} loading={loading}>{confirmLabel}</Button>
        </>
      )}
    >
      <div className="space-y-3 text-sm leading-relaxed text-fg-muted">
        {plan.kind === 'free' && <p>{t('servers.removeFree')}</p>}
        {plan.kind === 'in_use' && (
          <>
            {plan.domains.length > 0 && <RefList intro={t('servers.removeInUseDomains')} refs={plan.domains} />}
            {plan.backups.length > 0 && <RefList intro={t('servers.removeInUseBackups')} refs={plan.backups} />}
          </>
        )}
        {plan.kind === 'path_routes' && <RefList intro={t('servers.removeBlockedBody')} refs={plan.domains} link />}
      </div>
    </Modal>
  );
}

function RefList({ intro, refs, link }: { intro: string; refs: DomainRef[]; link?: boolean }) {
  return (
    <div>
      <p>{intro}</p>
      <ul className="mt-1.5 space-y-1">
        {refs.map((r) => (
          <li key={r.id} className="truncate font-mono text-xs text-fg">
            {link && r.id > 0
              ? <Link to={`/domains?edit=${r.id}`} className="text-accent hover:underline">{r.name}</Link>
              : r.name}
          </li>
        ))}
      </ul>
    </div>
  );
}
