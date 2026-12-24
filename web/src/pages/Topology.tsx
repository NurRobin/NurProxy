import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { useNavigate } from 'react-router-dom';
import { Search, ChevronDown, X, Globe, Server as ServerGlyph } from 'lucide-react';
import { api } from '../lib/api';
import type { Agent, Server, Domain, Zone } from '../lib/types';
import { formatRelativeTime, domainFqdn } from '../lib/utils';
import { usePolling } from '../lib/usePolling';
import { statusMeta, agentHealth, healthMeta, domainBackend, domainServing, effectiveDomainStatus } from '../lib/status';
import { cn } from '../lib/cn';
import { dnsModeKey } from '../lib/tunnel';
import { Input } from '../components/Field';
import { HealthSummary } from './Overview';
import StatusBadge, { AgentHealthBadge } from '../components/StatusBadge';
import EmptyState from '../components/EmptyState';
import LoadError from '../components/LoadError';
import Button from '../components/Button';
import { buttonClass } from '../components/button-styles';
import ConfirmDialog from '../components/ConfirmDialog';
import ContextMenu, { type MenuState } from '../components/ContextMenu';
import { useToast, errMessage } from '../components/toast-context';
import { useUndoableDelete } from '../lib/undo';

type NodeKind = 'internet' | 'agent' | 'server' | 'domain';
interface Selection { kind: NodeKind; id: string }
interface Edge { from: string; to: string; active: boolean }

const seen = (t: TFunction, d?: string) => (d ? formatRelativeTime(d) : t('time.neverLower'));

/**
 * host:port for a domain's upstream. Server addresses may already carry a port
 * ("10.0.0.5:8080"); then the domain's port is not appended a second time.
 * Bare IPv6 addresses get brackets.
 */
function formatTarget(address: string | undefined, port: number) {
  if (!address) return `:${port}`;
  const colons = (address.match(/:/g) ?? []).length;
  const hasPort = address.startsWith('[') ? address.includes(']:') : colons === 1;
  if (hasPort) return address;
  return colons > 1 && !address.startsWith('[') ? `[${address}]:${port}` : `${address}:${port}`;
}

export default function Topology() {
  const { t } = useTranslation();
  const toast = useToast();
  const undoableDelete = useUndoableDelete();
  const navigate = useNavigate();

  const [agents, setAgents] = useState<Agent[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [serversByAgent, setServersByAgent] = useState<Record<string, Server[]>>({});
  const [loading, setLoading] = useState(true);
  const [stale, setStale] = useState(false);
  const [loadError, setLoadError] = useState<unknown>(null);
  const loadedOnce = useRef(false);

  const [selected, setSelected] = useState<Selection | null>(null);
  const [menu, setMenu] = useState<MenuState | null>(null);
  const [del, setDel] = useState<{ title: string; message: string; run: () => Promise<void>; confirmText?: string } | null>(null);
  const [filter, setFilter] = useState('');
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());

  const fetchData = useCallback(async () => {
    try {
      const [a, z, d] = await Promise.all([api.listAgents(), api.listAllZones(), api.listDomains()]);
      setAgents(a); setZones(z); setDomains(d);
      const managed = a.filter((ag) => ag.status === 'adopted' || ag.status === 'offline');
      const entries = await Promise.all(managed.map(async (ag) => {
        try { return [ag.id, await api.listServers(ag.id)] as const; }
        catch { return [ag.id, [] as Server[]] as const; }
      }));
      setServersByAgent(Object.fromEntries(entries));
      setStale(false);
      setLoadError(null);
      loadedOnce.current = true;
    } catch (err) {
      // No toast per failed poll: the error card (nothing loaded yet) or the
      // summary above says what is wrong; an older graph is shown dimmed.
      setLoadError(err);
      setStale(loadedOnce.current);
    } finally {
      setLoading(false);
    }
  }, []);

  usePolling(fetchData, 30000, { topics: ['domain', 'agent', 'server'] });

  const allServers = useMemo(() => Object.values(serversByAgent).flat(), [serversByAgent]);
  const zoneName = (id: string) => zones.find((z) => z.id === id)?.name ?? '';
  const fqdn = (d: Domain) => domainFqdn(d.subdomain, zoneName(d.zone_id));
  const agentOfServer = (sid: string) => { const sv = allServers.find((x) => x.id === sid); return sv ? agents.find((a) => a.id === sv.agent_id) : undefined; };
  // A domain on an agent that cannot serve it shows "not served", whatever its own status says.
  const shownStatus = (d: Domain) => effectiveDomainStatus(d, domainServing(d, agentOfServer), domainBackend(d, (sid) => allServers.find((x) => x.id === sid)));

  // Ordered columns (grouped so connectors cross as little as possible).
  const orderedServers = useMemo(() => agents.flatMap((a) => serversByAgent[a.id] ?? []), [agents, serversByAgent]);
  const orderedDomains = useMemo(() => {
    const byServer = new Map<string, Domain[]>();
    const orphans: Domain[] = [];
    for (const d of domains) {
      if (allServers.some((s) => s.id === d.server_id)) {
        byServer.set(d.server_id, [...(byServer.get(d.server_id) ?? []), d]);
      } else orphans.push(d);
    }
    return [...orderedServers.flatMap((s) => byServer.get(s.id) ?? []), ...orphans];
  }, [domains, orderedServers, allServers]);

  const edges = useMemo<Edge[]>(() => {
    const e: Edge[] = [];
    for (const a of agents) e.push({ from: 'internet', to: `agent:${a.id}`, active: agentHealth(a) === 'online' || agentHealth(a) === 'degraded' });
    for (const a of agents) for (const s of serversByAgent[a.id] ?? []) e.push({ from: `agent:${a.id}`, to: `server:${s.id}`, active: agentHealth(a) === 'online' || agentHealth(a) === 'degraded' });
    for (const d of domains) { if (allServers.some((s) => s.id === d.server_id)) e.push({ from: `server:${d.server_id}`, to: `domain:${d.id}`, active: shownStatus(d) === 'active' }); }
    return e;
    // shownStatus only reads agents/allServers, which are listed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agents, serversByAgent, domains, allServers]);

  // ---- connector geometry ----
  const containerRef = useRef<HTMLDivElement>(null);
  const nodeRefs = useRef<Map<string, HTMLElement>>(new Map());
  const setNodeRef = (id: string) => (el: HTMLElement | null) => { if (el) nodeRefs.current.set(id, el); else nodeRefs.current.delete(id); };
  const [paths, setPaths] = useState<{ id: string; d: string; active: boolean }[]>([]);
  const [size, setSize] = useState({ w: 0, h: 0 });

  const measure = useCallback(() => {
    const c = containerRef.current; if (!c) return;
    const cr = c.getBoundingClientRect();
    const next: { id: string; d: string; active: boolean }[] = [];
    for (const e of edges) {
      const f = nodeRefs.current.get(e.from); const t = nodeRefs.current.get(e.to);
      if (!f || !t) continue;
      const fr = f.getBoundingClientRect(); const tr = t.getBoundingClientRect();
      const x1 = fr.right - cr.left + c.scrollLeft; const y1 = fr.top - cr.top + c.scrollTop + fr.height / 2;
      const x2 = tr.left - cr.left + c.scrollLeft; const y2 = tr.top - cr.top + c.scrollTop + tr.height / 2;
      const mx = x1 + (x2 - x1) / 2;
      next.push({ id: `${e.from}->${e.to}`, d: `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`, active: e.active });
    }
    setPaths(next);
    setSize({ w: c.scrollWidth, h: c.scrollHeight });
  }, [edges]);

  useLayoutEffect(() => { measure(); }, [measure, agents, orderedServers, orderedDomains, collapsed, filter]);
  useEffect(() => {
    const c = containerRef.current; if (!c) return;
    const ro = new ResizeObserver(() => measure());
    ro.observe(c);
    window.addEventListener('resize', measure);
    const t = setTimeout(measure, 60); // catch late layout/fonts
    return () => { ro.disconnect(); window.removeEventListener('resize', measure); clearTimeout(t); };
  }, [measure]);

  // ---- actions ----
  async function rejectAgent(id: string) {
    try { await api.rejectAgent(id); toast.success(t('agents.rejected')); fetchData(); }
    catch (err) { toast.error(errMessage(err, t('agents.rejectFailed'))); }
  }
  function confirmDelete(title: string, message: string, run: () => Promise<void>, confirmText?: string) { setDel({ title, message, run, confirmText }); }

  function openMenu(e: React.MouseEvent, sel: Selection) {
    e.preventDefault();
    setSelected(sel);
    const items: MenuState['items'] = [{ label: t('topology.inspect'), onSelect: () => setSelected(sel), icon: <Dot /> }];
    if (sel.kind === 'agent') {
      const a = agents.find((x) => x.id === sel.id);
      items.push({ label: t('topology.openInAgents'), onSelect: () => navigate('/agents') });
      if (a?.status === 'adopted' || a?.status === 'offline') {
        items.push({ label: t('topology.addServer'), onSelect: () => navigate('/servers') });
      }
      if (a?.status === 'pending') {
        items.push({ label: t('topology.approveDots'), onSelect: () => navigate('/agents') });
        items.push({ label: t('agents.reject'), danger: true, onSelect: () => rejectAgent(sel.id) });
      } else {
        items.push({ label: t('topology.deleteAgentMenu'), danger: true, onSelect: () => confirmDelete(t('topology.deleteAgentMenu'), t('topology.deleteAgentMsg', { name: a?.name }), async () => { await api.deleteAgent(sel.id); }, a?.name) });
      }
    } else if (sel.kind === 'server') {
      const s = allServers.find((x) => x.id === sel.id);
      items.push({ label: t('topology.addDomainHere'), onSelect: () => navigate('/domains') });
      items.push({ label: t('topology.removeServer'), danger: true, onSelect: () => confirmDelete(t('topology.removeServer'), t('topology.removeServerMsg', { name: s?.name }), async () => { await api.deleteServer(sel.id); }) });
    } else if (sel.kind === 'domain') {
      const d = domains.find((x) => String(x.id) === sel.id);
      items.push({ label: t('topology.editInDomains'), onSelect: () => navigate('/domains') });
      if (d) items.push({ label: t('topology.deleteDomainMenu'), danger: true, onSelect: () => {
        setDomains((prev) => prev.filter((x) => x.id !== d.id));
        if (selected?.kind === 'domain' && selected.id === String(d.id)) setSelected(null);
        undoableDelete({
          message: t('domains.deleted', { fqdn: fqdn(d) }),
          doDelete: async () => { await api.deleteDomain(d.id); },
          onUndo: () => setDomains((prev) => (prev.some((x) => x.id === d.id) ? prev : [...prev, d])),
          failMessage: t('domains.deleteFailed'),
        });
      } });
    }
    setMenu({ x: e.clientX, y: e.clientY, title: labelFor(sel), items });
  }

  function labelFor(sel: Selection): string {
    if (sel.kind === 'internet') return t('topology.colInternet');
    if (sel.kind === 'agent') return agents.find((a) => a.id === sel.id)?.name ?? t('topology.fbAgent');
    if (sel.kind === 'server') return allServers.find((s) => s.id === sel.id)?.name ?? t('topology.fbServer');
    const d = domains.find((x) => String(x.id) === sel.id);
    return d ? fqdn(d) : t('topology.fbDomain');
  }

  // --- collapse + filter keep large topologies legible ---
  function toggleCollapse(id: string) {
    setCollapsed((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  }
  const q = filter.trim().toLowerCase();
  const mAgent = (a: Agent) => !q || a.name.toLowerCase().includes(q) || a.fqdn.toLowerCase().includes(q);
  const mServer = (s: Server) => !q || s.name.toLowerCase().includes(q) || s.address.toLowerCase().includes(q);
  const mDomain = (d: Domain) => !q || fqdn(d).toLowerCase().includes(q);
  const agentOf = (s: Server) => agents.find((a) => a.id === s.agent_id);
  const serversOf = (id: string) => serversByAgent[id] ?? [];
  const domainsOfServer = (sid: string) => domains.filter((d) => d.server_id === sid);

  const visibleAgents = agents.filter((a) => mAgent(a) || serversOf(a.id).some((s) => mServer(s) || domainsOfServer(s.id).some(mDomain)));
  const visibleAgentIds = new Set(visibleAgents.map((a) => a.id));
  const visibleServers = orderedServers.filter((s) => {
    const a = agentOf(s);
    if (!a || !visibleAgentIds.has(a.id) || collapsed.has(a.id)) return false;
    return !q || mServer(s) || mAgent(a) || domainsOfServer(s.id).some(mDomain);
  });
  const visibleServerIds = new Set(visibleServers.map((s) => s.id));
  const visibleDomains = orderedDomains.filter((d) => {
    const s = allServers.find((x) => x.id === d.server_id);
    if (s && !visibleServerIds.has(s.id)) return false;
    if (!q) return true;
    const a = s ? agentOf(s) : undefined;
    return mDomain(d) || (!!s && mServer(s)) || (!!a && mAgent(a));
  });

  // Accessible names (the connector SVG is decorative, so relationships live here).
  const agentLabel = (a: Agent) => t('topology.agentAria', { name: a.name, status: t(`status.${a.status}`), count: serversOf(a.id).length });
  const serverLabel = (s: Server) => { const a = agentOf(s); return t('topology.serverAria', { name: s.name, address: s.address, agent: a ? t('topology.onAgent', { name: a.name }) : '', count: domainsOfServer(s.id).length }); };
  const domainLabel = (d: Domain) => { const s = allServers.find((x) => x.id === d.server_id); const a = s ? agentOf(s) : undefined; return t('topology.domainAria', { fqdn: fqdn(d), status: t(`status.${shownStatus(d)}`), target: d.cert_only ? t('domains.modeCertOnly') : s ? formatTarget(s.address, d.port) : t('topology.portOnly', { port: d.port }), agent: a ? t('topology.onAgent', { name: a.name }) : '' }); };

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted">{t('topology.loading')}</div>;
  // Nothing ever loaded: an empty graph would read as "nothing set up".
  if (loadError != null && !loadedOnce.current) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('overview.title')}</h1>
        <LoadError error={loadError} onRetry={() => void fetchData()} what={t('topology.what')} />
      </div>
    );
  }

  const hasAnything = agents.length > 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('overview.title')}</h1>
        <button onClick={() => navigate('/domains')} className={buttonClass('primary')}>{t('topology.newDomain')}</button>
      </div>

      <HealthSummary hideWhenEmpty />

      {!hasAnything ? (
        <EmptyState
          title={t('topology.nothing')}
          description={t('topology.nothingBody')}
          action={<button onClick={() => navigate('/agents?add=1')} className={buttonClass('primary')}>{t('topology.connectAgent')}</button>}
        />
      ) : (
        <div className="flex gap-4">
          <div className="min-w-0 flex-1 space-y-3">
            {/* Aggregate health + filter */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              {/* Counts, problems and a failed refresh live in the summary above. */}
              <span />
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-muted" />
                <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t('topology.filter')} aria-label={t('topology.filterAria')}
                  className="w-52 pl-9" />
              </div>
            </div>

            {/* Screen-reader list of the routes; the connector lines are decorative. */}
            <div className="sr-only">
              <ul>{domains.map((d) => <li key={d.id}>{domainLabel(d)}</li>)}</ul>
            </div>

            <div ref={containerRef} className={cn('relative overflow-x-auto rounded-xl border border-border bg-surface-2/40 p-5', stale && 'opacity-60')}>
              <svg aria-hidden="true" width={size.w} height={size.h} className="pointer-events-none absolute left-0 top-0" style={{ overflow: 'visible' }}>
                {paths.map((p) => (
                  <path key={p.id} d={p.d} fill="none" strokeWidth={1.5} stroke={p.active ? 'var(--accent)' : 'var(--fg-faint)'} strokeDasharray={p.active ? undefined : '4 4'} />
                ))}
              </svg>

              <div className="relative z-10 grid min-w-[44rem] grid-cols-4 items-start gap-10">
                {/* The node says "Internet"; a column heading would only repeat it. */}
                <Column title="">
                  <NodeCard innerRef={setNodeRef('internet')} ariaLabel={t('topology.internetAria')} selected={selected?.kind === 'internet'}
                    onClick={() => setSelected({ kind: 'internet', id: 'internet' })}
                    onContextMenu={(e) => openMenu(e, { kind: 'internet', id: 'internet' })}
                    icon={<GlobeIcon />} title={t('topology.colInternet')} />
                </Column>

                <Column title={t('topology.colAgents')}>
                  {visibleAgents.length === 0 ? <Hint>{t('topology.noMatches')}</Hint> : visibleAgents.map((a) => {
                    const hasChildren = serversOf(a.id).length > 0;
                    const isCollapsed = collapsed.has(a.id);
                    return (
                      <div key={a.id} className="relative">
                        <NodeCard innerRef={setNodeRef(`agent:${a.id}`)} ariaLabel={agentLabel(a)} selected={selected?.kind === 'agent' && selected.id === a.id}
                          onClick={() => setSelected({ kind: 'agent', id: a.id })}
                          onContextMenu={(e) => openMenu(e, { kind: 'agent', id: a.id })}
                          dotClass={cn(healthMeta(agentHealth(a)).dot, healthMeta(agentHealth(a)).pulse && 'animate-pulse')} title={a.name} sub={a.fqdn} hasToggle={hasChildren} />
                        {hasChildren && (
                          <button onClick={(e) => { e.stopPropagation(); toggleCollapse(a.id); }}
                            aria-label={isCollapsed ? t('topology.expand', { name: a.name }) : t('topology.collapse', { name: a.name })}
                            className="absolute right-1 top-1/2 flex h-6 w-6 -translate-y-1/2 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg">
                            <ChevronDown className={`h-3.5 w-3.5 transition-transform ${isCollapsed ? '-rotate-90' : ''}`} />
                          </button>
                        )}
                      </div>
                    );
                  })}
                </Column>

                <Column title={t('nav.servers')}>
                  {visibleServers.length === 0 ? <Hint>{q ? t('topology.noMatches') : t('topology.noServers')}</Hint> : visibleServers.map((s) => (
                    <NodeCard key={s.id} innerRef={setNodeRef(`server:${s.id}`)} ariaLabel={serverLabel(s)} selected={selected?.kind === 'server' && selected.id === s.id}
                      onClick={() => setSelected({ kind: 'server', id: s.id })}
                      onContextMenu={(e) => openMenu(e, { kind: 'server', id: s.id })}
                      icon={<ServerIcon />} title={s.name} sub={s.address} />
                  ))}
                </Column>

                <Column title={t('topology.colDomains')}>
                  {visibleDomains.length === 0 ? <Hint>{q ? t('topology.noMatches') : t('topology.noDomains')}</Hint> : visibleDomains.map((d) => (
                    <NodeCard key={d.id} innerRef={setNodeRef(`domain:${d.id}`)} ariaLabel={domainLabel(d)} selected={selected?.kind === 'domain' && selected.id === String(d.id)}
                      onClick={() => setSelected({ kind: 'domain', id: String(d.id) })}
                      onContextMenu={(e) => openMenu(e, { kind: 'domain', id: String(d.id) })}
                      status={shownStatus(d)} title={fqdn(d)} sub={d.cert_only ? t('domains.modeCertOnly') : `→ ${formatTarget(allServers.find((x) => x.id === d.server_id)?.address, d.port)}`} />
                  ))}
                </Column>
              </div>
            </div>
          </div>

          {selected && (
            <Inspector
              onClose={() => setSelected(null)}
              title={labelFor(selected)}
              body={renderInspector(selected, { agents, allServers, domains, serversByAgent, zoneName, fqdn, shownStatus, t })}
              onManage={() => navigate(selected.kind === 'domain' ? '/domains' : selected.kind === 'server' ? '/domains' : '/agents')}
              manageLabel={selected.kind === 'internet' ? undefined : selected.kind === 'domain' ? t('topology.editInDomains') : selected.kind === 'server' ? t('topology.manageInDomains') : t('topology.manageInAgents')}
            />
          )}
        </div>
      )}

      <ContextMenu menu={menu} onClose={() => setMenu(null)} />

      <ConfirmDialog
        open={del !== null}
        onClose={() => setDel(null)}
        onConfirm={async () => { if (!del) return; try { await del.run(); toast.success(t('topology.done')); setSelected(null); fetchData(); } catch (err) { toast.error(errMessage(err)); } finally { setDel(null); } }}
        title={del?.title ?? ''}
        message={del?.message ?? ''}
        confirmLabel={t('common.delete')}
        danger
        confirmText={del?.confirmText}
      />
    </div>
  );
}

// ---- inspector content ----
interface InspectorCtx {
  agents: Agent[]; allServers: Server[]; domains: Domain[];
  serversByAgent: Record<string, Server[]>;
  zoneName: (id: string) => string; fqdn: (d: Domain) => string;
  shownStatus: (d: Domain) => string;
  t: TFunction;
}

function renderInspector(sel: Selection, ctx: InspectorCtx) {
  const { t } = ctx;
  if (sel.kind === 'internet') {
    return <Rows rows={[[t('topology.role'), t('topology.entryPoint')], [t('nav.agents'), String(ctx.agents.length)]]} note={t('topology.inspectorInternet')} />;
  }
  if (sel.kind === 'agent') {
    const a = ctx.agents.find((x) => x.id === sel.id); if (!a) return null;
    const servers = ctx.serversByAgent[a.id] ?? [];
    return (
      <div className="space-y-3">
        <AgentHealthBadge agent={a} />
        <Rows rows={[
          [t('topology.rowFqdn'), a.fqdn], [t('agents.dnsMode'), t(dnsModeKey(a.dns_mode))], [t('agents.ip'), a.public_ip || '—'],
          [t('agents.version'), a.version || '—'], [t('agents.lastSeen'), seen(t, a.last_seen)], [t('nav.servers'), String(servers.length)],
        ]} />
      </div>
    );
  }
  if (sel.kind === 'server') {
    const s = ctx.allServers.find((x) => x.id === sel.id); if (!s) return null;
    const agent = ctx.agents.find((a) => a.id === s.agent_id);
    const doms = ctx.domains.filter((d) => d.server_id === s.id);
    return (
      <div className="space-y-3">
        <Rows rows={[[t('common.address'), s.address], [t('servers.agent'), agent?.name ?? '—'], [t('nav.domains'), String(doms.length)], ...(s.notes ? [[t('common.notesOptional'), s.notes] as [string, string]] : [])]} />
      </div>
    );
  }
  const d = ctx.domains.find((x) => String(x.id) === sel.id); if (!d) return null;
  const srv = ctx.allServers.find((s) => s.id === d.server_id);
  return (
    <div className="space-y-3">
      <StatusBadge status={ctx.shownStatus(d)} />
      {d.error_msg && <div className="rounded-lg border border-danger/40 bg-danger-soft px-3 py-2 text-sm text-danger-fg">{d.error_msg}</div>}
      <Rows rows={[
        [t('topology.target'), d.cert_only ? t('domains.modeCertOnly') : formatTarget(srv?.address, d.port)], [t('domains.zone'), ctx.zoneName(d.zone_id) || '—'],
        [t('domains.forceHttps'), d.force_https ? t('topology.on') : t('topology.off')], [t('domains.websocket'), d.websocket ? t('topology.on') : t('topology.off')], [t('topology.lastSyncedRow'), seen(t, d.last_synced)],
      ]} />
    </div>
  );
}

// ---- presentational bits ----
function Column({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-3">
      {/* An empty title keeps the row height, so the nodes of all columns line up. */}
      <span className="min-h-4 text-xs font-semibold uppercase tracking-wider text-fg-muted" aria-hidden={!title || undefined}>{title}</span>
      {children}
    </div>
  );
}

function NodeCard({ innerRef, title, sub, subMono = true, icon, status, dotClass, hasToggle, selected, ariaLabel, onClick, onContextMenu }: {
  innerRef: (el: HTMLElement | null) => void;
  title: string; sub?: string; subMono?: boolean; icon?: React.ReactNode; ariaLabel?: string;
  /** entity status for the leading dot; `dotClass` overrides it (agents show health) */
  status?: string; dotClass?: string;
  /** reserve room on the right for the collapse toggle laid over the card */
  hasToggle?: boolean;
  selected?: boolean; onClick: () => void; onContextMenu: (e: React.MouseEvent) => void;
}) {
  const dot = dotClass ? <span className={cn('h-2.5 w-2.5 rounded-full', dotClass)} /> : status ? statusDot(status) : null;
  return (
    <button
      ref={innerRef as (el: HTMLButtonElement | null) => void}
      onClick={onClick}
      onContextMenu={onContextMenu}
      aria-label={ariaLabel}
      aria-pressed={selected}
      className={cn(
        'group flex w-full items-center gap-2.5 rounded-lg border bg-surface px-3 py-2.5 text-left shadow-card transition-colors',
        hasToggle && 'pr-9',
        selected ? 'border-accent ring-2 ring-accent/30' : 'border-border hover:border-border-strong',
      )}
    >
      {/* Fixed 16px leading slot, so titles line up whether a card leads with a dot or an icon. */}
      <span aria-hidden="true" className="flex h-4 w-4 flex-shrink-0 items-center justify-center text-fg-muted">{dot ?? icon}</span>
      <span className="min-w-0">
        <span className="block truncate text-sm font-medium text-fg">{title}</span>
        {sub && <span className={cn('block truncate text-xs text-fg-muted', subMono && 'font-mono')}>{sub}</span>}
      </span>
    </button>
  );
}

function statusDot(status: string) {
  const m = statusMeta(status);
  return <span className={cn('h-2.5 w-2.5 flex-shrink-0 rounded-full', m.dot, m.pulse && 'animate-pulse')} />;
}

function Hint({ children }: { children: React.ReactNode }) {
  return <span className="px-1 text-sm text-fg-faint">{children}</span>;
}

function Rows({ rows, note }: { rows: [string, string][]; note?: string }) {
  return (
    <div>
      <dl className="space-y-2 text-sm">
        {rows.map(([k, v]) => (
          <div key={k} className="flex justify-between gap-4">
            <dt className="text-fg-muted">{k}</dt>
            <dd className="min-w-0 truncate text-right text-fg">{v}</dd>
          </div>
        ))}
      </dl>
      {note && <p className="mt-3 text-xs leading-relaxed text-fg-faint">{note}</p>}
    </div>
  );
}

function Inspector({ title, body, onClose, onManage, manageLabel }: {
  title: string; body: React.ReactNode; onClose: () => void; onManage: () => void; manageLabel?: string;
}) {
  const { t } = useTranslation();
  return (
    <div className="animate-pop-in flex flex-col border-border bg-surface fixed inset-y-0 right-0 z-40 w-full max-w-sm border-l shadow-pop lg:sticky lg:inset-auto lg:top-6 lg:z-auto lg:w-80 lg:max-w-none lg:shrink-0 lg:self-start lg:max-h-[calc(100dvh-var(--banner-h)-3rem)] lg:rounded-xl lg:border lg:shadow-card">
      <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-4">
        <h2 className="truncate font-display text-lg font-semibold text-fg">{title}</h2>
        <button onClick={onClose} aria-label={t('topology.closeAria')} className="rounded-lg p-1.5 text-fg-faint hover:bg-surface-2 hover:text-fg">
          <X className="h-5 w-5" />
        </button>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-5 py-5">{body}</div>
      {manageLabel && (
        <div className="border-t border-border px-5 py-4">
          <Button variant="secondary" onClick={onManage} className="w-full justify-center">{manageLabel}</Button>
        </div>
      )}
    </div>
  );
}

function Dot() { return <span className="h-2 w-2 rounded-full bg-fg-faint" />; }
function GlobeIcon() { return <Globe className="h-4 w-4" />; }
function ServerIcon() { return <ServerGlyph className="h-4 w-4" />; }
