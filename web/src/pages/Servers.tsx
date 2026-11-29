import { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Plus, ScanSearch, Server as ServerIcon, Trash2 } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { Agent, Server, Domain, DiscoveredNetwork, DiscoverySource } from '../lib/types';
import StatusBadge from '../components/StatusBadge';
import Modal from '../components/Modal';
import ConfirmDialog from '../components/ConfirmDialog';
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

export default function Servers() {
  const { t } = useTranslation();
  const toast = useToast();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [serversByAgent, setServersByAgent] = useState<Record<string, Server[]>>({});
  const [domains, setDomains] = useState<Domain[]>([]);
  const [loading, setLoading] = useState(true);

  // Add server form
  const [showAdd, setShowAdd] = useState(false);
  const [formAgent, setFormAgent] = useState('');
  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [showAllNets, setShowAllNets] = useState(false);

  const [deleteId, setDeleteId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [cascadeDomains, setCascadeDomains] = useState<string[] | null>(null);

  // Server discovery (#25): configured sources and the agent being imported into.
  const [sources, setSources] = useState<DiscoverySource[]>([]);
  const [discoverAgent, setDiscoverAgent] = useState<Agent | null>(null);

  const eligible = agents.filter((a) => a.status === 'adopted' || a.status === 'offline');

  const fetchData = useCallback(async () => {
    try {
      const [a, d, src] = await Promise.all([
        api.listAgents(), api.listDomains(),
        // Discovery is optional; a failure here must not hide the servers.
        api.listDiscoverySources().catch(() => [] as DiscoverySource[]),
      ]);
      setAgents(a); setDomains(d); setSources(src);
      const managed = a.filter((ag) => ag.status === 'adopted' || ag.status === 'offline');
      const entries = await Promise.all(managed.map(async (ag) => {
        try { return [ag.id, await api.listServers(ag.id)] as const; }
        catch { return [ag.id, [] as Server[]] as const; }
      }));
      setServersByAgent(Object.fromEntries(entries));
    } catch (err) {
      toast.error(errMessage(err, t('servers.loadFailed')));
    } finally {
      setLoading(false);
    }
  }, [toast, t]);

  useEffect(() => { fetchData(); }, [fetchData]);

  function openAdd(agentId?: string, prefill?: { name?: string; address?: string; notes?: string }) {
    setFormAgent(agentId ?? eligible[0]?.id ?? '');
    setName(prefill?.name ?? ''); setAddress(prefill?.address ?? ''); setNotes(prefill?.notes ?? ''); setError('');
    setShowAllNets(false);
    setShowAdd(true);
  }

  // suggestionsFor turns an agent's discovered nginx upstreams (§52) into Server
  // suggestions: collapse by address, merge the vhost names, and drop any host
  // that is already a Server. A Server is identified by its host (the port lives
  // on the domain, not the server), so a registered host suppresses every
  // discovered upstream on it — re-suggesting :2412 on a box already added as a
  // Server is pure noise. The operator confirms each with a name/notes — the
  // orchestrator never creates these on its own.
  const suggestionsFor = (agent: Agent, servers: Server[]) => {
    const existingHosts = new Set(servers.map((s) => canonHost(parseAddr(s.address).host)));
    const byKey = new Map<string, { addr: string; host: string; names: string[] }>();
    for (const u of agent.proxy_detection?.discovered_upstreams ?? []) {
      if (existingHosts.has(canonHost(u.host))) continue;
      const key = canonAddr(u.host, u.port, u.scheme);
      const entry = byKey.get(key);
      if (entry) entry.names.push(...(u.server_names ?? []));
      else byKey.set(key, { addr: u.port ? `${u.host}:${u.port}` : u.host, host: u.host, names: [...(u.server_names ?? [])] });
    }
    return [...byKey.values()].map(({ addr, host, names }) => ({ addr, host, names: [...new Set(names)] }));
  };

  // The port belongs to the domain; the API refuses an address with one, so the
  // form says so before submitting.
  const addressHasPort = parseAddr(address).port !== undefined;
  const missingRequired = !formAgent || !name.trim() || !address.trim();

  async function handleCreate() {
    if (missingRequired || addressHasPort) return;
    setSaving(true); setError('');
    try {
      await api.createServer(formAgent, { name: name.trim(), address: address.trim(), notes: notes || undefined });
      toast.success(t('servers.added'));
      setShowAdd(false);
      fetchData();
    } catch (err) {
      setError(errMessage(err, t('servers.addFailed')));
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete() {
    if (!deleteId) return;
    setDeleting(true);
    try { await api.deleteServer(deleteId); toast.success(t('servers.removed')); setDeleteId(null); fetchData(); }
    catch (err) {
      // 409 = domains still reference the server: offer the opt-in cascade
      // (#104) — the domains are torn down through the reconciler, then the
      // server is removed.
      if (err instanceof ApiError && err.status === 409) {
        const data = err.data as { domains?: string[] } | undefined;
        setCascadeDomains(data?.domains ?? []);
      } else {
        toast.error(errMessage(err, t('servers.removeFailed')));
      }
    }
    finally { setDeleting(false); }
  }

  async function handleCascadeDelete() {
    if (!deleteId) return;
    setDeleting(true);
    try {
      await api.deleteServer(deleteId, true);
      toast.success(t('common.cascadeScheduled'));
      setCascadeDomains(null); setDeleteId(null); fetchData();
    } catch (err) { toast.error(errMessage(err, t('servers.removeFailed'))); }
    finally { setDeleting(false); }
  }

  // One configured type names the button after it ("Discover from Proxmox VE").
  const sourceTypes = [...new Set(sources.map((src) => src.type_name))];
  const discoverLabel = sourceTypes.length === 1 ? t('discovery.discoverFrom', { name: sourceTypes[0] }) : t('discovery.discoverServers');

  const domainsForServer = (sid: string) => domains.filter((d) => d.server_id === sid && d.status !== 'deleting').length;
  const totalServers = Object.values(serversByAgent).reduce((n, s) => n + s.length, 0);
  const totalSuggestions = eligible.reduce((n, a) => n + suggestionsFor(a, serversByAgent[a.id] ?? []).length, 0);

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;

  const nets = sortNetworks((() => {
    const all = agents.find((a) => a.id === formAgent)?.proxy_detection?.networks ?? [];
    const seen = new Set<string>();
    return all.filter((n) => !seen.has(n.network) && seen.add(n.network));
  })());
  const visibleNets = showAllNets ? nets : nets.slice(0, NETS_VISIBLE);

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
                      const used = domainsForServer(s.id);
                      return (
                        <li key={s.id} className="flex flex-col gap-x-4 gap-y-1.5 px-4 py-3 sm:flex-row sm:items-center sm:px-5">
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
                          <div className="flex flex-shrink-0 items-center justify-between gap-3 sm:justify-end">
                            <span className="whitespace-nowrap text-xs text-fg-muted">{t('servers.usedBy', { count: used })}</span>
                            <Button
                              variant="danger-ghost"
                              size="sm"
                              onClick={() => setDeleteId(s.id)}
                              aria-label={t('servers.removeNamed', { name: s.name })}
                              className="max-sm:h-10"
                            >
                              <Trash2 className="h-4 w-4" aria-hidden="true" />
                              {t('common.remove')}
                            </Button>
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
        open={showAdd}
        onClose={() => setShowAdd(false)}
        title={t('servers.addServer')}
        description={t('servers.addModalSub')}
        footer={
          <>
            {missingRequired && <span className="mr-auto text-xs text-fg-muted">{t('servers.fillRequired')}</span>}
            <Button variant="secondary" onClick={() => setShowAdd(false)}>{t('common.cancel')}</Button>
            <Button onClick={handleCreate} loading={saving} disabled={missingRequired || addressHasPort}>{t('servers.addServer')}</Button>
          </>
        }
      >
        <form
          className="space-y-4"
          onSubmit={(e) => { e.preventDefault(); handleCreate(); }}
        >
          {error && <Callout tone="danger">{error}</Callout>}
          {eligible.length > 1 && (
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
              aria-invalid={addressHasPort || undefined}
              aria-describedby="server-address-hint"
              autoComplete="off"
              spellCheck={false}
            />
            <p id="server-address-hint" className={`mt-1.5 text-xs ${addressHasPort ? 'text-danger-fg' : 'text-fg-muted'}`}>
              {addressHasPort ? t('servers.addressNoPort') : t('servers.addressHint')}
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

      <ConfirmDialog
        open={deleteId !== null && cascadeDomains === null}
        onClose={() => setDeleteId(null)}
        onConfirm={handleDelete}
        title={t('servers.removeNamed', { name: Object.values(serversByAgent).flat().find((sv) => sv.id === deleteId)?.name ?? '' })}
        message={t('servers.removeConfirm')}
        confirmLabel={t('common.remove')}
        danger
        loading={deleting}
      />

      <ConfirmDialog
        open={cascadeDomains !== null}
        onClose={() => { setCascadeDomains(null); setDeleteId(null); }}
        onConfirm={handleCascadeDelete}
        title={t('common.cascadeTitle')}
        message={`${t('common.cascadeMessage')} ${(cascadeDomains ?? []).join(', ')}`}
        confirmLabel={t('common.cascadeConfirm')}
        danger
        loading={deleting}
      />
    </div>
  );
}
