import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronLeft, ChevronDown, ChevronRight, FileCode, RotateCcw, History, LayoutGrid, Code, Save, X, Search, Pencil, Copy, MousePointerClick } from 'lucide-react';
import { api } from '../lib/api';
import type { Agent, ConfigArtifact, ConfigArtifactVersion, ArtifactMask, Domain, Server, Zone } from '../lib/types';
import { formatRelativeTime, domainFqdn } from '../lib/utils';
import { usePolling } from '../lib/usePolling';
import { copyText } from '../lib/clipboard';
import { cn } from '../lib/cn';
import ArtifactStatusBadge from '../components/ArtifactStatusBadge';
import DiffView, { CodeView } from '../components/DiffView';
import Modal from '../components/Modal';
import EmptyState from '../components/EmptyState';
import Button from '../components/Button';
import Callout from '../components/Callout';
import HelpTip from '../components/HelpTip';
import { Input, Checkbox } from '../components/Field';
import { useToast, errMessage } from '../components/toast-context';

// Config (Phase 3): the central versioned config store surfaced for operators.
// Per-artifact view (content + status + last_error), version history with a diff
// between any two versions, rollback-to-version, and the drift-review flow
// (diff + Accept/Reject). When more than three artifacts drift at once a bulk
// review banner offers accept-all / reject-all (§11). Every action routes through
// the audited orchestrator endpoints; the dashboard never touches a host directly.

const BULK_THRESHOLD = 3;

// The detail pane and the list sit side by side from this width on; below it
// the page shows either the list or one artifact.
const SPLIT_QUERY = '(min-width: 768px)';

const eyebrow = 'font-sans text-xs font-semibold uppercase tracking-wide text-fg-muted';

/** How an artifact is named in the list, the detail header and dialogs. */
interface ArtifactLabel {
  /** The part that tells artifacts apart: the domain for a Caddy route, the file name otherwise. */
  title: string;
  /** Whether the title is a file name (set in mono) rather than a host name. */
  mono: boolean;
  /** Where the route sends traffic, when it can be read from the content. */
  upstream?: string;
  /** The directory of a file target, shortened. */
  dir?: string;
}

export default function Config() {
  const { t } = useTranslation();
  const toast = useToast();
  const [artifacts, setArtifacts] = useState<ConfigArtifact[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [serversById, setServersById] = useState<Record<string, Server>>({});
  const [loading, setLoading] = useState(true);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  // The first load preselects an artifact on wide screens, so the detail pane
  // shows content instead of an empty placeholder. Later polls never do.
  const preselected = useRef(false);

  // Scale controls (§53): a free-text filter and a drifted-only toggle keep the
  // list usable at 100+ artifacts, and agent/server groups collapse.
  const [query, setQuery] = useState('');
  const [driftedOnly, setDriftedOnly] = useState(false);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());

  const fetchData = useCallback(async () => {
    try {
      const [arts, ags, doms] = await Promise.all([api.listArtifacts(), api.listAgents(), api.listDomains()]);
      setArtifacts(arts);
      setAgents(ags);
      setDomains(doms);
      if (!preselected.current) {
        preselected.current = true;
        if (arts.length > 0 && window.matchMedia(SPLIT_QUERY).matches) {
          // Drift is what needs attention, so a drifted artifact wins; otherwise
          // the first one in list order (agents sorted by name).
          const name = (id: string) => ags.find((a) => a.id === id)?.name ?? id;
          const ordered = [...arts].sort((x, y) => name(x.agent_id).localeCompare(name(y.agent_id)));
          const pick = ordered.find((a) => a.drifted) ?? ordered[0];
          setSelectedId((prev) => prev ?? pick.id);
        }
      }
      // Zones only serve to spell a linked domain's full name; best-effort.
      api.listAllZones().then(setZones).catch(() => {});
      // Servers are per-agent; load them so an artifact can be grouped under the
      // server it ultimately proxies to (artifact → domain → server). Best-effort:
      // an agent whose servers fail to load just yields no server grouping.
      const managed = ags.filter((a) => a.status === 'adopted' || a.status === 'offline');
      const lists = await Promise.all(managed.map(async (a) => {
        try { return await api.listServers(a.id); } catch { return [] as Server[]; }
      }));
      const map: Record<string, Server> = {};
      for (const list of lists) for (const s of list) map[s.id] = s;
      setServersById(map);
    } catch (err) {
      toast.error(errMessage(err, t('config.loadFailed')));
    } finally {
      setLoading(false);
    }
  }, [toast, t]);

  // Poll so drift flagged on the next agent heartbeat surfaces without a reload.
  usePolling(fetchData, 15000);

  const agentName = useCallback(
    (id: string) => agents.find((a) => a.id === id)?.name ?? id,
    [agents],
  );

  const drifted = useMemo(() => artifacts.filter((a) => a.drifted), [artifacts]);
  const selected = artifacts.find((a) => a.id === selectedId) ?? null;

  const domainById = useMemo(() => {
    const m = new Map<number, Domain>();
    for (const d of domains) m.set(d.id, d);
    return m;
  }, [domains]);

  const labelFor = useCallback((a: ConfigArtifact): ArtifactLabel => {
    const dom = a.domain_id != null ? domainById.get(a.domain_id) : undefined;
    const zone = dom ? zones.find((z) => z.id === dom.zone_id)?.name ?? '' : '';
    return artifactLabel(a, dom && zone ? domainFqdn(dom.subdomain, zone) : undefined);
  }, [domainById, zones]);

  // serverGroupFor resolves the server an artifact ultimately proxies to, via its
  // domain link. Hand-written / adopted artifacts have no domain, so they fall
  // into one "other" bucket — the common case for an externally-managed nginx.
  const serverGroupFor = useCallback((a: ConfigArtifact): { key: string; label: string } => {
    const dom = a.domain_id != null ? domainById.get(a.domain_id) : undefined;
    const srv = dom ? serversById[dom.server_id] : undefined;
    return srv ? { key: srv.id, label: srv.name } : { key: '__other__', label: t('config.otherGroup') };
  }, [domainById, serversById, t]);

  // Group filtered artifacts by agent, then by server. Search matches across the
  // path, backend, source, the linked domain, the agent and the server name; the
  // drifted-only toggle narrows to what needs review.
  const { agentGroups, shown } = useMemo(() => {
    const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
    const haystack = (a: ConfigArtifact) => {
      const dom = a.domain_id != null ? domainById.get(a.domain_id) : undefined;
      const l = labelFor(a);
      return [a.target.path, l.title, l.upstream ?? '', a.backend, a.source, dom?.subdomain ?? '', agentName(a.agent_id), serverGroupFor(a).label]
        .join(' ').toLowerCase();
    };
    const filtered = artifacts.filter((a) => {
      if (driftedOnly && !a.drifted) return false;
      if (tokens.length === 0) return true;
      const hay = haystack(a);
      return tokens.every((tok) => hay.includes(tok));
    });

    const byAgent = new Map<string, ConfigArtifact[]>();
    for (const a of filtered) {
      byAgent.set(a.agent_id, [...(byAgent.get(a.agent_id) ?? []), a]);
    }
    const groups = [...byAgent.entries()]
      .sort((x, y) => agentName(x[0]).localeCompare(agentName(y[0])))
      .map(([agentId, list]) => {
        const bySrv = new Map<string, { label: string; items: ConfigArtifact[] }>();
        for (const a of list) {
          const g = serverGroupFor(a);
          const e = bySrv.get(g.key) ?? { label: g.label, items: [] };
          e.items.push(a);
          bySrv.set(g.key, e);
        }
        // "other" sorts last; named servers alphabetically.
        const servers = [...bySrv.entries()].sort((x, y) => {
          if (x[0] === '__other__') return 1;
          if (y[0] === '__other__') return -1;
          return x[1].label.localeCompare(y[1].label);
        }).map(([key, v]) => ({ key, label: v.label, items: v.items }));
        return { agentId, name: agentName(agentId), items: list, servers, driftCount: list.filter((a) => a.drifted).length };
      });
    return { agentGroups: groups, shown: filtered.length };
  }, [artifacts, query, driftedOnly, domainById, serverGroupFor, agentName, labelFor]);

  const toggleCollapse = (key: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key); else next.add(key);
      return next;
    });

  async function handleBulk(action: 'accept' | 'reject') {
    setBulkBusy(true);
    try {
      const res = await api.bulkArtifacts(action);
      toast.success(t('config.bulkDone', { resolved: res.resolved, total: res.total }));
      setBulkOpen(false);
      fetchData();
    } catch (err) {
      toast.error(errMessage(err, t('config.bulkFailed')));
    } finally {
      setBulkBusy(false);
    }
  }

  if (loading) return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 font-display text-3xl font-bold tracking-tight text-fg">
          {t('config.title')} <HelpTip term="config-artifact" />
        </h1>
        <p className="mt-1.5 max-w-prose text-sm text-fg-muted">{t('config.subtitle')}</p>
      </div>

      {/* Bulk-review banner: >3 drift at once (e.g. after an OS package update). */}
      {drifted.length > BULK_THRESHOLD && (
        <Callout tone="warning" title={t('config.bulkBannerTitle', { count: drifted.length })}>
          <p>{t('config.bulkBannerBody')}</p>
          <div className="mt-2">
            <Button size="sm" variant="secondary" onClick={() => setBulkOpen(true)}>
              {t('config.bulkReview')}
            </Button>
          </div>
        </Callout>
      )}

      {artifacts.length === 0 ? (
        <EmptyState
          icon={<FileCode className="h-6 w-6" />}
          title={t('config.none')}
          description={t('config.noneBody')}
        />
      ) : (
        <div className="grid gap-6 md:grid-cols-[20rem_1fr] lg:grid-cols-[24rem_1fr]">
          {/* Master list, grouped by agent → server, searchable */}
          <div className={`min-w-0 ${selected ? 'hidden md:block' : 'block'}`}>
            {/* Filter bar: free-text + drifted-only, for 100+ artifacts (§53). */}
            <div className="mb-4 space-y-1.5">
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-faint" />
                <Input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={t('config.searchPlaceholder')}
                  aria-label={t('config.searchPlaceholder')}
                  className="h-10 pl-9 pr-10 sm:h-[38px] [&::-webkit-search-cancel-button]:hidden"
                />
                {query && (
                  <button
                    onClick={() => setQuery('')}
                    className="absolute right-1 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg"
                    aria-label={t('common.clear')}
                  >
                    <X className="h-4 w-4" />
                  </button>
                )}
              </div>
              <div className="flex items-center justify-between gap-3">
                <Checkbox
                  checked={driftedOnly}
                  onChange={(e) => setDriftedOnly(e.target.checked)}
                  label={<span className="text-fg-muted">{t('config.driftedOnly')}{drifted.length > 0 && ` (${drifted.length})`}</span>}
                />
                <span className="shrink-0 text-xs tabular-nums text-fg-muted">{t('config.shownOfTotal', { shown, total: artifacts.length })}</span>
              </div>
            </div>

            {shown === 0 ? (
              <p className="rounded-lg border border-border bg-surface px-4 py-8 text-center text-sm text-fg-muted">{t('config.noMatches')}</p>
            ) : (
              <div className="space-y-4">
                {agentGroups.map((ag) => {
                  const agentCollapsed = collapsed.has(ag.agentId);
                  // A server sub-header only earns its row when it separates
                  // something: with one server the name moves into each row's
                  // subline instead.
                  const splitByServer = ag.servers.length > 1;
                  return (
                    <section key={ag.agentId}>
                      <button
                        onClick={() => toggleCollapse(ag.agentId)}
                        aria-expanded={!agentCollapsed}
                        className="flex min-h-9 w-full items-center gap-1.5 rounded-md text-left text-sm font-medium text-fg-muted hover:text-fg"
                      >
                        {agentCollapsed ? <ChevronRight className="h-3.5 w-3.5 shrink-0" /> : <ChevronDown className="h-3.5 w-3.5 shrink-0" />}
                        <span className="truncate font-mono">{ag.name}</span>
                        {ag.driftCount > 0 && (
                          <span className="shrink-0 rounded-full bg-warning-soft px-2 py-0.5 text-xs font-medium text-warning-fg">
                            {t('config.driftCount', { count: ag.driftCount })}
                          </span>
                        )}
                        <span className="ml-auto shrink-0 rounded-full bg-surface-2 px-2 py-0.5 text-xs tabular-nums text-fg-muted">{ag.items.length}</span>
                      </button>
                      {!agentCollapsed && (
                        <div className="mt-1.5 space-y-3">
                          {ag.servers.map((sg) => (
                            <div key={sg.key}>
                              {splitByServer && (
                                <p className="mb-1.5 flex items-center gap-1.5 pl-5 text-xs font-medium text-fg-muted">
                                  <span className="truncate">{sg.label}</span>
                                  <span className="tabular-nums">· {sg.items.length}</span>
                                </p>
                              )}
                              <div className="space-y-2">
                                {sg.items.map((a) => (
                                  <ArtifactRow
                                    key={a.id}
                                    active={selectedId === a.id}
                                    artifact={a}
                                    label={labelFor(a)}
                                    server={!splitByServer && sg.key !== '__other__' ? sg.label : undefined}
                                    onClick={() => setSelectedId(a.id)}
                                  />
                                ))}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </section>
                  );
                })}
              </div>
            )}
          </div>

          {/* Detail. Sticky on wide screens, so the selected artifact stays in
              view while the list scrolls; long content scrolls inside it. */}
          <div className={`min-w-0 md:sticky md:top-20 md:max-h-[calc(100dvh-6rem)] md:self-start md:overflow-y-auto md:rounded-xl ${selected ? 'block' : 'hidden md:block'}`}>
            {!selected ? (
              <div className="flex h-56 flex-col items-center justify-center gap-3 rounded-xl border border-border bg-surface px-6 text-center text-sm text-fg-muted">
                <MousePointerClick className="h-6 w-6 text-fg-faint" aria-hidden="true" />
                {t('config.select')}
              </div>
            ) : (
              <ArtifactDetail
                artifact={selected}
                label={labelFor(selected)}
                agentName={agentName(selected.agent_id)}
                agentNameById={agentName}
                onBack={() => setSelectedId(null)}
                onChanged={fetchData}
              />
            )}
          </div>
        </div>
      )}

      {/* Bulk review modal: combined accept-all / reject-all over all drifted. */}
      <Modal
        open={bulkOpen}
        onClose={() => setBulkOpen(false)}
        title={t('config.bulkReview')}
        description={t('config.bulkModalDesc', { count: drifted.length })}
        wide
        footer={
          <>
            <Button variant="danger-ghost" className="mr-auto" onClick={() => handleBulk('reject')} loading={bulkBusy}>{t('config.rejectAll')}</Button>
            <Button variant="secondary" onClick={() => setBulkOpen(false)}>{t('common.cancel')}</Button>
            <Button onClick={() => handleBulk('accept')} loading={bulkBusy}>{t('config.acceptAll')}</Button>
          </>
        }
      >
        <div className="space-y-4">
          <Callout tone="warning">{t('config.bulkModalWarn')}</Callout>
          <div className="space-y-3">
            {drifted.map((a) => {
              const l = labelFor(a);
              return (
                <div key={a.id} className="rounded-lg border border-border">
                  <div className="flex items-center justify-between gap-2 border-b border-border bg-surface-2 px-3 py-1.5 text-xs">
                    <span className={cn('truncate text-fg', l.mono && 'font-mono')} title={a.target.path}>{l.title}</span>
                    <span className="shrink-0 font-mono text-fg-muted">{agentName(a.agent_id)}</span>
                  </div>
                  <div className="p-2">
                    <CodeView content={a.content} empty={t('config.empty')} className="max-h-40" />
                    <p className="mt-1 px-1 text-xs text-fg-muted">{t('config.bulkRowNote')}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </Modal>
    </div>
  );
}

function ArtifactRow({
  artifact,
  label,
  server,
  active,
  onClick,
}: {
  artifact: ConfigArtifact;
  label: ArtifactLabel;
  /** Server name, shown in the subline when there is no server sub-header. */
  server?: string;
  active: boolean;
  onClick: () => void;
}) {
  const { t } = useTranslation();
  // Only states that need attention get a badge; a healthy, enabled artifact is
  // the normal case and stays quiet so drift stands out in a long list.
  const flagged = artifact.apply_state !== 'live' || !artifact.enabled;
  const meta = [
    label.upstream ? `→ ${label.upstream}` : undefined,
    label.dir,
    server,
    t(`config.source.${artifact.source}`),
  ].filter(Boolean).join(' · ');
  return (
    <button
      onClick={onClick}
      aria-current={active ? 'true' : undefined}
      title={artifact.target.path}
      className={cn(
        'flex w-full items-center justify-between gap-3 rounded-lg border px-4 py-3 text-left transition-colors',
        active
          ? 'border-accent bg-surface-2 shadow-[inset_3px_0_0_var(--accent)]'
          : artifact.drifted
            ? 'border-warning-border bg-warning-soft/40 hover:border-warning'
            : 'border-border-strong bg-surface hover:bg-surface-2',
      )}
    >
      <div className="min-w-0">
        <p className={cn('truncate text-sm font-medium text-fg', label.mono && 'font-mono')}>{label.title}</p>
        <p className="truncate text-xs text-fg-muted">{meta}</p>
      </div>
      {flagged && <ArtifactStatusBadge state={artifact.apply_state} enabled={artifact.enabled} />}
    </button>
  );
}

function ArtifactDetail({
  artifact,
  label,
  agentName,
  agentNameById,
  onBack,
  onChanged,
}: {
  artifact: ConfigArtifact;
  label: ArtifactLabel;
  agentName: string;
  agentNameById: (id: string) => string;
  onBack: () => void;
  onChanged: () => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const [versions, setVersions] = useState<ConfigArtifactVersion[]>([]);
  const [loadingVersions, setLoadingVersions] = useState(true);
  const [busy, setBusy] = useState(false);
  const [rollingBack, setRollingBack] = useState<number | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);

  // §6 mask: toggle between the structured Form view and the Raw text. The mask
  // is fetched lazily on first switch to Form; raw is always available and is the
  // substrate / source of truth.
  const [view, setView] = useState<'form' | 'raw'>('raw');
  const [mask, setMask] = useState<ArtifactMask | null>(null);
  const [maskLoading, setMaskLoading] = useState(false);
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');

  const loadVersions = useCallback(async () => {
    setLoadingVersions(true);
    try {
      setVersions(await api.listArtifactVersions(artifact.id));
    } catch (err) {
      toast.error(errMessage(err, t('config.versionsFailed')));
    } finally {
      setLoadingVersions(false);
    }
  }, [artifact.id, toast, t]);

  useEffect(() => { loadVersions(); }, [loadVersions]);

  // Reset the view state whenever a different artifact is selected.
  useEffect(() => {
    setView('raw');
    setMask(null);
    setEditing(false);
  }, [artifact.id]);

  const loadMask = useCallback(async () => {
    setMaskLoading(true);
    try {
      setMask(await api.artifactMask(artifact.id));
    } catch (err) {
      toast.error(errMessage(err, t('config.maskFailed')));
    } finally {
      setMaskLoading(false);
    }
  }, [artifact.id, toast, t]);

  async function switchToForm() {
    setView('form');
    if (!mask) await loadMask();
  }

  function startEditing() {
    setDraft(artifact.content);
    setEditing(true);
    setView('raw');
  }

  async function handleSaveRaw() {
    setBusy(true);
    try {
      await api.editArtifactContent(artifact.id, draft);
      toast.success(t('config.saved'));
      setEditing(false);
      onChanged();
      loadVersions();
      setMask(null);
    } catch (err) {
      toast.error(errMessage(err, t('config.saveFailed')));
    } finally {
      setBusy(false);
    }
  }

  async function handleResetToModel() {
    if (!window.confirm(t('config.resetToModelConfirm'))) return;
    setBusy(true);
    try {
      await api.resetArtifactToModel(artifact.id);
      toast.success(t('config.resetDone'));
      onChanged();
      loadVersions();
      setMask(null);
    } catch (err) {
      toast.error(errMessage(err, t('config.resetFailed')));
    } finally {
      setBusy(false);
    }
  }

  async function handleAccept() {
    setBusy(true);
    try {
      await api.acceptArtifact(artifact.id);
      toast.success(t('config.accepted'));
      onChanged();
      loadVersions();
    } catch (err) {
      toast.error(errMessage(err, t('config.acceptFailed')));
    } finally {
      setBusy(false);
    }
  }

  async function handleReject() {
    setBusy(true);
    try {
      await api.rejectArtifact(artifact.id);
      toast.success(t('config.rejected'));
      onChanged();
      loadVersions();
    } catch (err) {
      toast.error(errMessage(err, t('config.rejectFailed')));
    } finally {
      setBusy(false);
    }
  }

  async function handleRollback(version: number) {
    setRollingBack(version);
    try {
      await api.rollbackArtifact(artifact.id, version);
      toast.success(t('config.rolledBack', { version }));
      setHistoryOpen(false);
      onChanged();
      loadVersions();
    } catch (err) {
      toast.error(errMessage(err, t('config.rollbackFailed')));
    } finally {
      setRollingBack(null);
    }
  }

  async function handleCopyChecksum() {
    if (await copyText(artifact.checksum)) toast.success(t('config.checksumCopied'));
    else toast.error(t('config.copyFailed'));
  }

  // The accepted (live) version's content, for the drift diff baseline.
  const liveVersion = versions.find((v) => v.version === artifact.live_version);
  const liveContent = liveVersion?.content ?? artifact.content;
  // While drifted, the heartbeat ships the operator's on-disk bytes in drift_content
  // (the accepted content stays in `content`). So we can show a real accepted-vs-on-disk
  // diff and Accept persists drift_content. A file-less backend (admin-API Caddy) reports
  // a checksum only, leaving drift_content empty.
  const onDiskContent = artifact.drift_content ?? '';
  const onDiskCaptured = onDiskContent !== '';
  const updated = new Date(artifact.updated_at);
  const segment = (on: boolean) =>
    cn(
      'inline-flex h-full items-center gap-1.5 rounded-md px-3 text-sm font-medium transition-colors',
      on ? 'bg-surface text-fg shadow-sm' : 'text-fg-muted hover:text-fg',
    );

  return (
    <div className="rounded-xl border border-border bg-surface p-4 shadow-card sm:p-6">
      <button onClick={onBack} className="-ml-2 mb-3 inline-flex h-10 items-center gap-1 rounded-md px-2 text-sm text-fg-muted hover:text-fg md:hidden">
        <ChevronLeft className="h-4 w-4" />
        {t('common.back')}
      </button>

      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <h2 className={cn('min-w-0 text-lg font-semibold tracking-normal text-fg [overflow-wrap:anywhere]', label.mono && 'font-mono')}>{label.title}</h2>
            <ArtifactStatusBadge state={artifact.apply_state} enabled={artifact.enabled} />
          </div>
          {label.title !== artifact.target.path && (
            <p className="mt-0.5 font-mono text-xs text-fg-muted [overflow-wrap:anywhere]" title={t('config.fullName')}>{artifact.target.path}</p>
          )}
          <p className="mt-1 text-sm text-fg-muted">
            <span className="font-mono">{agentName}</span> · {artifact.backend} · {t(`config.source.${artifact.source}`)} · {t('config.versionN', { n: artifact.live_version })}
          </p>
        </div>
        <Button variant="secondary" size="sm" onClick={() => setHistoryOpen(true)}>
          <History className="h-4 w-4" />
          {t('config.history')}
        </Button>
      </div>

      {/* apply_failed → surface the last error prominently (§15 cross-cutting). */}
      {artifact.apply_state === 'apply_failed' && artifact.last_error && (
        <div className="mt-4">
          <Callout tone="danger" title={t('config.applyFailed')}>{artifact.last_error}</Callout>
        </div>
      )}

      {/* Drift-review flow: on-disk ≠ accepted ⇒ diff + Accept / Reject (§11). */}
      {artifact.drifted ? (
        <div className="mt-5 space-y-3">
          <Callout tone="warning" title={t('config.driftedTitle')}>{t('config.driftedBody')}</Callout>
          <div>
            <h3 className={cn('mb-2', eyebrow)}>{t('config.driftDiff')}</h3>
            {onDiskCaptured ? (
              <DiffView
                before={liveContent}
                after={onDiskContent}
                beforeLabel={t('config.accepted')}
                afterLabel={t('config.onDisk')}
              />
            ) : (
              <Callout tone="neutral">{t('config.driftChecksumOnly')}</Callout>
            )}
          </div>
          <div className="flex flex-wrap justify-end gap-3">
            <Button variant="danger-ghost" onClick={handleReject} loading={busy}>{t('config.reject')}</Button>
            <Button onClick={handleAccept} loading={busy}>{t('config.accept')}</Button>
          </div>
        </div>
      ) : (
        <div className="mt-5">
          {/* §6 mask: Form ⇄ Raw toggle. Raw is the substrate; the form is a view. */}
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div role="group" aria-label={t('config.content')} className="inline-flex h-8 rounded-lg border border-border bg-surface-2 p-0.5">
              <button
                onClick={() => { setEditing(false); switchToForm(); }}
                aria-pressed={view === 'form'}
                className={segment(view === 'form')}
              >
                <LayoutGrid className="h-3.5 w-3.5" />
                {t('config.viewForm')}
              </button>
              <button onClick={() => setView('raw')} aria-pressed={view === 'raw'} className={segment(view === 'raw')}>
                <Code className="h-3.5 w-3.5" />
                {t('config.viewRaw')}
              </button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {artifact.source === 'manual' && artifact.domain_id != null && (
                <Button variant="secondary" size="sm" onClick={handleResetToModel} loading={busy}>
                  <RotateCcw className="h-3.5 w-3.5" />
                  {t('config.resetToModel')}
                </Button>
              )}
              {!editing && view === 'raw' && (
                <Button variant="secondary" size="sm" onClick={startEditing}>
                  <Pencil className="h-3.5 w-3.5" />
                  {t('config.editRaw')}
                </Button>
              )}
            </div>
          </div>

          {view === 'form' ? (
            <MaskForm mask={mask} loading={maskLoading} />
          ) : editing ? (
            <div className="space-y-2">
              {artifact.source === 'generated' && (
                <Callout tone="warning">{t('config.editFlipsManual')}</Callout>
              )}
              <textarea
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                spellCheck={false}
                aria-label={t('config.editRaw')}
                className="h-[28rem] w-full resize-y rounded-lg border border-border-input bg-bg p-3 font-mono text-xs leading-relaxed text-fg focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/30"
              />
              <div className="flex justify-end gap-2">
                <Button variant="secondary" size="sm" onClick={() => setEditing(false)}>
                  <X className="h-3.5 w-3.5" />
                  {t('common.cancel')}
                </Button>
                <Button size="sm" onClick={handleSaveRaw} loading={busy}>
                  <Save className="h-3.5 w-3.5" />
                  {t('config.saveRaw')}
                </Button>
              </div>
            </div>
          ) : (
            <CodeView content={artifact.content} empty={t('config.empty')} className="max-h-[28rem]" />
          )}
        </div>
      )}

      <dl className="mt-5 grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-6 gap-y-2 border-t border-border pt-4 text-sm">
        <dt className="text-fg-muted">{t('config.target')}</dt>
        <dd className="text-fg">{t(`config.kind.${artifact.target.kind}`, { defaultValue: artifact.target.kind })}</dd>
        <dt className="text-fg-muted">{t('config.checksum')}</dt>
        <dd className="flex min-w-0 items-center gap-1">
          <span className="truncate font-mono text-xs text-fg" title={artifact.checksum}>{artifact.checksum.slice(0, 16)}</span>
          <button
            onClick={handleCopyChecksum}
            title={t('config.copyChecksum')}
            aria-label={t('config.copyChecksum')}
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg"
          >
            <Copy className="h-3.5 w-3.5" />
          </button>
        </dd>
        <dt className="text-fg-muted">{t('config.updated')}</dt>
        <dd className="text-fg">
          <time dateTime={artifact.updated_at} title={updated.toLocaleString()}>{formatRelativeTime(artifact.updated_at)}</time>
        </dd>
      </dl>

      <Modal
        open={historyOpen}
        onClose={() => setHistoryOpen(false)}
        title={t('config.history')}
        description={`${label.title} · ${agentName}`}
        wide={versions.length > 1}
      >
        <VersionHistory
          versions={versions}
          loading={loadingVersions}
          liveVersion={artifact.live_version}
          rollingBack={rollingBack}
          agentNameById={agentNameById}
          onRollback={handleRollback}
        />
      </Modal>
    </div>
  );
}

// actorLabel turns a recorded actor into something a person recognises: an
// "agent:<id>" actor becomes the agent's name. The raw value stays available
// as a tooltip.
function actorLabel(actor: string | undefined, agentNameById: (id: string) => string, fallback: string): string {
  if (!actor) return fallback;
  if (actor.startsWith('agent:')) return agentNameById(actor.slice('agent:'.length));
  return actor;
}

// VersionHistory lists the append-only history newest-first, lets the operator
// pick any two versions to diff, and rolls back to any prior version (§11).
function VersionHistory({
  versions,
  loading,
  liveVersion,
  rollingBack,
  agentNameById,
  onRollback,
}: {
  versions: ConfigArtifactVersion[];
  loading: boolean;
  liveVersion: number;
  /** The version a rollback is running for, if any. */
  rollingBack: number | null;
  agentNameById: (id: string) => string;
  onRollback: (version: number) => void;
}) {
  const { t } = useTranslation();
  // Default the diff to the two most recent versions.
  const [base, setBase] = useState<number | null>(null);
  const [compare, setCompare] = useState<number | null>(null);

  useEffect(() => {
    if (versions.length >= 2) {
      setCompare(versions[0].version);
      setBase(versions[1].version);
    }
  }, [versions]);

  if (loading) return <p className="py-8 text-center text-sm text-fg-muted">{t('common.loading')}</p>;
  if (versions.length === 0) return <p className="py-8 text-center text-sm text-fg-muted">{t('config.noVersions')}</p>;

  // With a single version there is nothing to compare: no picker, no diff.
  const comparable = versions.length > 1;
  const baseVer = versions.find((v) => v.version === base);
  const compareVer = versions.find((v) => v.version === compare);
  const pick = (on: boolean) =>
    cn(
      'inline-flex h-full items-center rounded-md px-2.5 text-xs font-medium transition-colors',
      on ? 'bg-surface text-fg shadow-sm' : 'text-fg-muted hover:text-fg',
    );

  return (
    <div className="space-y-4">
      {comparable && <p className="text-sm text-fg-muted">{t('config.compareHint')}</p>}
      <ul className={cn('space-y-2', comparable && 'max-h-64 overflow-y-auto')}>
        {versions.map((v) => {
          const who = actorLabel(v.actor, agentNameById, t('config.unknownActor'));
          const what = v.note || t(`config.source.${v.source}`);
          const isLive = v.version === liveVersion;
          return (
            <li key={v.id} className="flex flex-col gap-2 rounded-lg border border-border px-3 py-2 sm:flex-row sm:items-center sm:justify-between sm:gap-3">
              <div className="min-w-0 flex-1">
                <p className="flex items-center gap-2 text-sm font-medium text-fg">
                  {t('config.versionN', { n: v.version })}
                  {isLive && <ArtifactStatusBadge state="live" />}
                  <time dateTime={v.created_at} title={new Date(v.created_at).toLocaleString()} className="ml-auto shrink-0 text-xs font-normal text-fg-muted sm:ml-0">
                    {formatRelativeTime(v.created_at)}
                  </time>
                </p>
                <p className="truncate text-xs text-fg-muted" title={`${v.actor ?? who} · ${what}`}>
                  <span className="font-mono">{who}</span> · {what}
                </p>
              </div>
              {comparable && (
                <div className="flex shrink-0 items-center gap-2">
                  <div role="group" aria-label={t('config.versionN', { n: v.version })} className="inline-flex h-8 rounded-lg border border-border bg-surface-2 p-0.5">
                    <button onClick={() => setBase(v.version)} aria-pressed={base === v.version} className={pick(base === v.version)}>
                      {t('config.diffBase')}
                    </button>
                    <button onClick={() => setCompare(v.version)} aria-pressed={compare === v.version} className={pick(compare === v.version)}>
                      {t('config.diffCompare')}
                    </button>
                  </div>
                  {isLive ? (
                    // Holds the column so the pickers line up across rows.
                    <span aria-hidden="true" className="invisible hidden sm:inline-flex">
                      <Button variant="secondary" size="sm" tabIndex={-1}>
                        <RotateCcw className="h-3.5 w-3.5" />
                        {t('config.rollback')}
                      </Button>
                    </span>
                  ) : (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => onRollback(v.version)}
                      loading={rollingBack === v.version}
                      disabled={rollingBack !== null && rollingBack !== v.version}
                    >
                      {rollingBack !== v.version && <RotateCcw className="h-3.5 w-3.5" />}
                      {t('config.rollback')}
                    </Button>
                  )}
                </div>
              )}
            </li>
          );
        })}
      </ul>

      {!comparable ? (
        <p className="rounded-lg border border-border bg-surface-2 px-3 py-3 text-sm text-fg-muted">{t('config.firstVersionOnly')}</p>
      ) : baseVer && compareVer && (
        <div>
          <h3 className={cn('mb-2', eyebrow)}>{t('config.versionDiff')}</h3>
          <DiffView
            before={baseVer.content}
            after={compareVer.content}
            beforeLabel={t('config.versionN', { n: baseVer.version })}
            afterLabel={t('config.versionN', { n: compareVer.version })}
            capHeight={false}
          />
        </div>
      )}
    </div>
  );
}

// MaskForm renders the structured "mask" view of an artifact (§6). It is a
// read-only, best-effort projection of the config: when the parse is not clean
// (mask.ok === false) it shows an advisory banner and preserves the unparsed
// bytes verbatim, so nothing is hidden or lost. Editing happens in the raw view.
function MaskForm({ mask, loading }: { mask: ArtifactMask | null; loading: boolean }) {
  const { t } = useTranslation();
  if (loading) return <p className="py-8 text-center text-sm text-fg-muted">{t('common.loading')}</p>;
  if (!mask) return <p className="py-8 text-center text-sm text-fg-muted">{t('config.maskFailed')}</p>;

  // No structured view for this backend yet (e.g. caddy): point to raw.
  if (mask.backend !== 'nginx' && !mask.ok && (!mask.route || !mask.route.Host)) {
    return <Callout tone="neutral">{t('config.maskBackendRawOnly')}</Callout>;
  }

  const r = mask.route ?? {};
  const headerList = (h?: Record<string, string>) =>
    h && Object.keys(h).length > 0
      ? Object.entries(h).map(([k, v]) => `${k}: ${v}`).join(', ')
      : t('config.form.none');

  const rows: Array<[string, React.ReactNode]> = [
    [t('config.form.host'), r.Host || t('config.form.none')],
    [
      t('config.form.upstream'),
      r.Upstream?.Addr
        ? `${r.Upstream.Scheme || 'http'}://${r.Upstream.Addr}:${r.Upstream.Port ?? ''}`
        : t('config.form.none'),
    ],
    [t('config.form.tls'), r.TLS?.Policy || t('config.form.none')],
    [t('config.form.websocket'), r.WebSocket ? t('config.form.enabled') : t('config.form.none')],
    [t('config.form.forceHttps'), r.ForceHTTPS ? t('config.form.enabled') : t('config.form.none')],
    [t('config.form.maxBodySize'), r.MaxBodySize || t('config.form.none')],
    [t('config.form.accessLog'), r.AccessLog === 'off' ? t('config.form.off') : t('config.form.none')],
    [t('config.form.errorLogLevel'), r.ErrorLogLevel || t('config.form.none')],
    [
      t('config.form.pathRoutes'),
      r.PathRoutes?.length
        ? r.PathRoutes.map((p) =>
            `${p.Match === 'exact' ? '= ' : ''}${p.Path} → ${p.Upstream?.Scheme || 'http'}://${p.Upstream?.Addr ?? ''}:${p.Upstream?.Port ?? ''}${p.StripPrefix ? ' (strip)' : ''}${p.WebSocket ? ' (ws)' : ''}`,
          ).join('\n')
        : t('config.form.none'),
    ],
    [t('config.form.stripPrefix'), r.Path?.StripPrefix || t('config.form.none')],
    [t('config.form.rewrite'), r.Path?.Rewrite || t('config.form.none')],
    [t('config.form.requestHeaders'), headerList(r.RequestHeaders)],
    [t('config.form.responseHeaders'), headerList(r.ResponseHeaders)],
    [t('config.form.ipAllow'), r.IPAllowlist?.length ? r.IPAllowlist.join(', ') : t('config.form.none')],
    [t('config.form.ipBlock'), r.IPBlocklist?.length ? r.IPBlocklist.join(', ') : t('config.form.none')],
    [t('config.form.basicAuth'), r.BasicAuth ? t('config.form.enabled') : t('config.form.none')],
    [
      t('config.form.rateLimit'),
      r.RateLimit?.RequestsPerSecond ? `${r.RateLimit.RequestsPerSecond}/s` : t('config.form.none'),
    ],
    [
      t('config.form.timeouts'),
      r.Timeouts && (r.Timeouts.Read || r.Timeouts.Write)
        ? `r=${r.Timeouts.Read ?? 0}s w=${r.Timeouts.Write ?? 0}s`
        : t('config.form.none'),
    ],
  ];

  return (
    <div className="space-y-3">
      {!mask.ok && <Callout tone="warning">{t('config.maskAdvisory')}</Callout>}
      {/* Notes name what the form could not carry over, e.g. a location that
          did not become a path route; they must stay visible. */}
      {mask.notes && mask.notes.length > 0 && (
        <Callout tone="warning" title={t('config.maskNotes')}>
          <ul className="list-disc space-y-1 pl-4">
            {mask.notes.map((n, i) => <li key={i}>{n}</li>)}
          </ul>
        </Callout>
      )}
      <dl className="divide-y divide-border rounded-lg border border-border">
        {rows.map(([label, value]) => (
          <div key={String(label)} className="flex justify-between gap-4 px-3 py-2 text-sm">
            <dt className="text-fg-muted">{label}</dt>
            <dd className="min-w-0 whitespace-pre-line break-words text-right font-mono text-xs text-fg">{value}</dd>
          </div>
        ))}
      </dl>
      {mask.unparsed && mask.unparsed.length > 0 && (
        <div>
          <h4 className={cn('mb-1', eyebrow)}>{t('config.maskUnparsed')}</h4>
          <pre className="max-h-48 overflow-auto rounded-lg border border-warning/40 bg-warning-soft/30 p-3 font-mono text-xs leading-relaxed text-fg-muted">
            {mask.unparsed.join('\n\n')}
          </pre>
        </div>
      )}
    </div>
  );
}

// artifactLabel names an artifact by what tells it apart. Caddy route handles
// ("caddy:route:domain-app1-example-com") all share a long prefix, so a route
// is titled by its host: the linked domain's full name when known, else the
// host matched in the route JSON, else the handle without "caddy:route:".
// File targets keep their file name, with the directory as context.
function artifactLabel(a: ConfigArtifact, fqdn?: string): ArtifactLabel {
  if (a.target.kind === 'caddy-route') {
    const summary = caddyRouteSummary(a.content);
    const handle = a.target.path.replace(/^caddy:route:/, '');
    return { title: fqdn || summary.host || handle, mono: !fqdn && !summary.host, upstream: summary.upstream };
  }
  const dir = parentDir(a.target.path);
  return { title: fileName(a.target.path), mono: true, dir: dir || undefined };
}

// caddyRouteSummary reads the matched host and the first upstream dial address
// out of a Caddy route's JSON. Anything it cannot find stays undefined.
function caddyRouteSummary(content: string): { host?: string; upstream?: string } {
  let route: unknown;
  try {
    route = JSON.parse(content);
  } catch {
    return {};
  }
  let host: string | undefined;
  const match = (route as { match?: Array<{ host?: string[] }> })?.match;
  if (Array.isArray(match)) host = match.find((m) => Array.isArray(m?.host) && m.host.length > 0)?.host?.[0];

  let upstream: string | undefined;
  const walk = (node: unknown, depth: number) => {
    if (upstream || depth > 12 || node === null || typeof node !== 'object') return;
    if (Array.isArray(node)) { for (const n of node) walk(n, depth + 1); return; }
    const dial = (node as { dial?: unknown }).dial;
    if (typeof dial === 'string') { upstream = dial; return; }
    for (const v of Object.values(node)) walk(v, depth + 1);
  };
  walk(route, 0);
  return { host, upstream };
}

// shortPath trims a long path to its tail for the compact list row.
function shortPath(p: string): string {
  if (p.length <= 32) return p;
  const parts = p.split('/');
  return '…/' + parts.slice(-2).join('/');
}

// fileName returns just the basename of a host path.
function fileName(p: string): string {
  const i = p.lastIndexOf('/');
  return i >= 0 ? p.slice(i + 1) : p;
}

// parentDir returns the directory portion of a host path (everything before the
// basename), shortened, or "" when there is none.
function parentDir(p: string): string {
  const i = p.lastIndexOf('/');
  return i > 0 ? shortPath(p.slice(0, i)) : '';
}
