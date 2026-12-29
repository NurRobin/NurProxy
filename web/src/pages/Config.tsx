import { useState, useEffect, useCallback, useMemo, useRef, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router-dom';
import { ChevronLeft, ChevronDown, ChevronRight, FileCode, RotateCcw, History, LayoutGrid, Code, Save, X, Search, Pencil, Copy, MousePointerClick, Pin } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { TFunction } from 'i18next';
import type { Agent, ConfigArtifact, ConfigArtifactVersion, ArtifactMask, Domain, Server, Zone } from '../lib/types';
import { formatDateTime, formatRelativeTime, domainFqdn } from '../lib/utils';
import { refreshAttention } from '../lib/attention';
import { usePolling } from '../lib/usePolling';
import { useUnsavedGuard } from '../lib/useUnsavedGuard';
import { copyText } from '../lib/clipboard';
import { cn } from '../lib/cn';
import { describeConfigChange, diffLines, diffStats, errorLine, prettyContent, sameConfig } from '../lib/diff';
import { changeText, outcomeReported, toastOutcome, waitForApply } from '../lib/artifact-apply';
import ArtifactStatusBadge from '../components/ArtifactStatusBadge';
import DiffView, { CodeEditor, CodeView } from '../components/DiffView';
import { ResetToSettingsDialog } from '../components/ResetToSettingsDialog';
import Modal from '../components/Modal';
import EmptyState from '../components/EmptyState';
import Button, { Spinner } from '../components/Button';
import Callout from '../components/Callout';
import ConfirmDialog from '../components/ConfirmDialog';
import LoadError from '../components/LoadError';
import HelpTip from '../components/HelpTip';
import { Input, Checkbox } from '../components/Field';
import { useToast, errMessage } from '../components/toast-context';

// Config (Phase 3): the central versioned config store surfaced for operators.
// Per-artifact view (content + status + last_error), version history with a diff
// between any two versions, restore-a-version, and the drift-review flow. Every
// change goes through one confirm dialog that shows what will change on the
// host before it happens. The selection lives in the URL (?artifact=, ?drift=1)
// so it survives a reload and can be linked from elsewhere.

const BULK_THRESHOLD = 3;

// Poll faster while a change waits for the agent's confirmation, so "Applying…"
// turns into the real outcome within seconds.
const POLL_MS = 15000;
const POLL_APPLYING_MS = 3000;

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

/** A change waiting for the operator's confirmation in ConfirmChange. */
interface PendingChange {
  title: string;
  confirmLabel: string;
  danger?: boolean;
  /** Short consequence lines, shown above the diff. */
  notes: ReactNode[];
  diff?: { before: string; after: string; beforeLabel: string; afterLabel: string };
  run: () => Promise<void>;
}

/** isPinned: a manual artifact that belongs to a domain overrides that domain's settings. */
function isPinned(a: ConfigArtifact): boolean {
  return a.source === 'manual' && a.domain_id != null;
}

/** isNoDomain: the API refused a change because the file belongs to no domain. */
function isNoDomain(err: unknown): boolean {
  return err instanceof ApiError && err.status === 409 && (err.data as { reason?: string } | undefined)?.reason === 'no_domain';
}

function sourceLabelKey(a: ConfigArtifact): string {
  return isPinned(a) ? 'config.source.pinned' : `config.source.${a.source}`;
}

/** The source of an artifact in words; "Manual" explains itself in a tooltip. */
function SourceLabel({ artifact }: { artifact: ConfigArtifact }) {
  const { t } = useTranslation();
  const manual = artifact.source !== 'generated';
  return <span title={manual ? t('config.manualTip') : undefined}>{t(sourceLabelKey(artifact))}</span>;
}

/**
 * Why a domain's route is manual, from the newest version at or below the live
 * one that made it so: a raw edit, a restored version, a kept host change.
 */
function pinSource(versions: ConfigArtifactVersion[], live: number, t: TFunction): string {
  for (const v of [...versions].sort((a, b) => b.version - a.version)) {
    if (v.version > live) continue;
    const { code, params } = parseNote(v.note);
    if (code === 'raw_edit' || code === 'accept_drift' || code === 'bulk_accept_drift' || code === 'adopted') return t(`config.pinnedSource.${code}`);
    if (code === 'rollback') return t('config.pinnedSource.rollback', { version: params.get('version') ?? '' });
  }
  return t('config.source.pinned');
}

export default function Config() {
  const { t } = useTranslation();
  const toast = useToast();
  const [params, setParams] = useSearchParams();
  const [artifacts, setArtifacts] = useState<ConfigArtifact[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [serversById, setServersById] = useState<Record<string, Server>>({});
  const [loading, setLoading] = useState(true);
  // loadError: the first load failed (nothing to show). staleSince: a later
  // refresh failed, the list stays but is marked as old.
  const [loadError, setLoadError] = useState<unknown>(null);
  const [staleSince, setStaleSince] = useState<string | null>(null);
  const lastOk = useRef<string | null>(null);
  const [bulkOpen, setBulkOpen] = useState(false);
  // The first load preselects an artifact on wide screens, so the detail pane
  // shows content instead of an empty placeholder. Later polls never do.
  const preselected = useRef(false);
  // Previous apply state per artifact, to tell the operator when a pending
  // change was confirmed or failed on the host.
  const prevStates = useRef<Map<string, string> | null>(null);

  const selectedId = params.get('artifact');
  const driftedOnly = params.get('drift') === '1';
  // ?edit=1 (the domain dialog's "Edit in Config") opens the raw editor once;
  // the parameter is dropped right after, so a reload does not reopen it.
  const wantEdit = params.get('edit') === '1';

  const updateParams = useCallback((patch: Record<string, string | null>) => {
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      for (const [k, v] of Object.entries(patch)) {
        if (v == null) next.delete(k); else next.set(k, v);
      }
      return next;
    }, { replace: true });
  }, [setParams]);
  const select = useCallback((id: string | null) => updateParams({ artifact: id }), [updateParams]);

  // An unsaved raw edit is not dropped silently: switching to another artifact
  // asks here; leaving the page (links, back, the command palette, closing the
  // tab) is held by the app-wide guard.
  const [rawDirty, setRawDirty] = useState(false);
  const [leaveTo, setLeaveTo] = useState<{ artifact: string | null } | null>(null);
  const guard = useUnsavedGuard(rawDirty);
  const requestSelect = useCallback((id: string | null) => {
    if (rawDirty && id !== selectedId) setLeaveTo({ artifact: id });
    else select(id);
  }, [rawDirty, selectedId, select]);
  function confirmLeave() {
    setRawDirty(false);
    if (guard.pending) {
      guard.proceed();
      return;
    }
    const to = leaveTo;
    setLeaveTo(null);
    if (to) select(to.artifact);
  }
  function cancelLeave() {
    setLeaveTo(null);
    if (guard.pending) guard.stay();
  }

  // Scale controls (§53): a free-text filter and a drifted-only toggle keep the
  // list usable at 100+ artifacts, and agent/server groups collapse.
  const [query, setQuery] = useState('');
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());

  const agentsRef = useRef<Agent[]>([]);
  const fetchData = useCallback(async () => {
    try {
      const [arts, ags, doms] = await Promise.all([api.listArtifacts(), api.listAgents(), api.listDomains()]);
      agentsRef.current = ags;
      const name = (id: string) => ags.find((a) => a.id === id)?.name ?? id;

      // Report pending changes that reached their outcome since the last poll.
      const prev = prevStates.current;
      if (prev) {
        for (const a of arts) {
          if (prev.get(a.id) !== 'applying' || outcomeReported(a.id, a.live_version)) continue;
          if (a.apply_state === 'live') toast.success(t('config.appliedToast', { agent: name(a.agent_id) }));
          else if (a.apply_state === 'apply_failed') toast.error(t('config.applyFailedToast', { agent: name(a.agent_id) }));
        }
      }
      prevStates.current = new Map(arts.map((a) => [a.id, a.apply_state]));

      setArtifacts(arts);
      setAgents(ags);
      setDomains(doms);
      setLoadError(null);
      setStaleSince(null);
      lastOk.current = new Date().toISOString();
      if (!preselected.current) {
        preselected.current = true;
        if (arts.length > 0 && window.matchMedia(SPLIT_QUERY).matches) {
          // Drift is what needs attention, so a drifted artifact wins; otherwise
          // the first one in list order (agents sorted by name).
          const ordered = [...arts].sort((x, y) => name(x.agent_id).localeCompare(name(y.agent_id)));
          const pick = ordered.find((a) => a.drifted) ?? ordered[0];
          setParams((p) => {
            if (p.get('artifact')) return p;
            const next = new URLSearchParams(p);
            next.set('artifact', pick.id);
            return next;
          }, { replace: true });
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
      if (lastOk.current) setStaleSince(lastOk.current);
      else setLoadError(err);
    } finally {
      setLoading(false);
    }
  }, [toast, t, setParams]);

  const anyApplying = artifacts.some((a) => a.apply_state === 'applying');
  // Poll so drift flagged on the next agent heartbeat surfaces without a reload.
  usePolling(fetchData, anyApplying ? POLL_APPLYING_MS : POLL_MS, { topics: ['artifact', 'domain', 'agent'] });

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

  if (loading) {
    return (
      <div className="flex items-center justify-center gap-2 py-12 text-sm text-fg-muted">
        <Spinner /> {t('common.loading')}
      </div>
    );
  }

  const header = (
    <div>
      <h1 className="flex items-center gap-2 font-display text-3xl font-bold tracking-tight text-fg">
        {t('config.title')} <HelpTip term="config-artifact" />
      </h1>
      {staleSince && (
        <p className="mt-1.5 text-sm text-warning-fg" role="status">
          {t('config.stale', { time: formatRelativeTime(staleSince) })}
        </p>
      )}
    </div>
  );

  // Initial load failed: an error card, never the "no artifacts yet" state.
  if (loadError) {
    return (
      <div className="space-y-6">
        {header}
        <LoadError error={loadError} what={t('config.title')} onRetry={() => { setLoading(true); fetchData(); }} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {header}

      {/* Bulk review: >3 drift at once (e.g. after an OS package update). */}
      {drifted.length > BULK_THRESHOLD && (
        <Callout tone="warning" title={t('config.bulkBannerTitle', { count: drifted.length })}>
          <div className="mt-1">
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
                  onChange={(e) => updateParams({ drift: e.target.checked ? '1' : null })}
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
                        // One row layout for every agent: the server is named in
                        // each row's subline; rows are ordered by server.
                        <div className="mt-1.5 space-y-2">
                          {ag.servers.flatMap((sg) => sg.items.map((a) => (
                            <ArtifactRow
                              key={a.id}
                              active={selectedId === a.id}
                              artifact={a}
                              label={labelFor(a)}
                              server={sg.key !== '__other__' ? sg.label : undefined}
                              onClick={() => requestSelect(a.id)}
                            />
                          )))}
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
          <div className={`min-w-0 md:sticky md:top-20 md:max-h-[calc(100dvh-6rem)] md:self-start md:overflow-y-auto md:rounded-xl ${selected || selectedId ? 'block' : 'hidden md:block'}`}>
            {!selected ? (
              <div className="flex h-56 flex-col items-center justify-center gap-3 rounded-xl border border-border bg-surface px-6 text-center text-sm text-fg-muted">
                <MousePointerClick className="h-6 w-6 text-fg-faint" aria-hidden="true" />
                {selectedId ? t('config.notFound') : t('config.select')}
                {selectedId && (
                  <Button size="sm" variant="secondary" onClick={() => select(null)}>{t('common.back')}</Button>
                )}
              </div>
            ) : (
              <ArtifactDetail
                // Per artifact: history, draft and open dialogs never carry over to the next one.
                key={selected.id}
                artifact={selected}
                label={labelFor(selected)}
                agent={agents.find((a) => a.id === selected.agent_id)}
                agentName={agentName(selected.agent_id)}
                agentNameById={agentName}
                onBack={() => requestSelect(null)}
                onChanged={fetchData}
                onDirtyChange={setRawDirty}
                startEditing={wantEdit}
                onEditStarted={() => updateParams({ edit: null })}
              />
            )}
          </div>
        </div>
      )}

      <ConfirmDialog
        open={leaveTo !== null || guard.pending}
        onClose={cancelLeave}
        onConfirm={confirmLeave}
        title={t('config.discardTitle')}
        message={t('config.discardMsg')}
        confirmLabel={t('config.discardConfirm')}
        danger
      />

      <BulkReview
        open={bulkOpen}
        onClose={() => setBulkOpen(false)}
        drifted={drifted}
        labelFor={labelFor}
        agentName={agentName}
        onDone={fetchData}
      />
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
  /** Server name, shown in the subline. */
  server?: string;
  active: boolean;
  onClick: () => void;
}) {
  // Only states that need attention get a badge; a healthy, enabled artifact is
  // the normal case and stays quiet so drift stands out in a long list.
  const flagged = artifact.apply_state !== 'live' || !artifact.enabled;
  // "Generated" is the normal case and goes unsaid; only a hand-made or pinned
  // artifact is marked, and drift is marked by the row and its badge.
  const meta = [
    label.upstream ? `→ ${label.upstream}` : undefined,
    label.dir,
    server,
  ].filter(Boolean).join(' · ');
  const manual = artifact.source !== 'generated';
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
        <p className="truncate text-xs text-fg-muted">
          {meta}
          {manual && <>{meta && ' · '}<SourceLabel artifact={artifact} /></>}
        </p>
      </div>
      {flagged && <ArtifactStatusBadge state={artifact.apply_state} enabled={artifact.enabled} />}
    </button>
  );
}

// ConfirmChange is the one confirm step before anything is sent to a host:
// what happens (one or two lines) and, where it is known, the diff from what
// the host runs now to what it will run.
function ConfirmChange({ change, onClose }: { change: PendingChange | null; onClose: () => void }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (!change) setBusy(false); }, [change]);
  async function confirm() {
    if (!change) return;
    setBusy(true);
    try {
      await change.run();
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal
      open={change !== null}
      onClose={onClose}
      title={change?.title ?? ''}
      wide={!!change?.diff}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant={change?.danger ? 'danger' : 'primary'} onClick={confirm} loading={busy} data-autofocus>
            {change?.confirmLabel}
          </Button>
        </>
      }
    >
      {change && (
        <div className="space-y-3">
          {change.notes.map((n, i) => (
            <p key={i} className="text-sm leading-relaxed text-fg-muted">{n}</p>
          ))}
          {change.diff && (
            <DiffView
              before={change.diff.before}
              after={change.diff.after}
              beforeLabel={change.diff.beforeLabel}
              afterLabel={change.diff.afterLabel}
              capHeight={false}
            />
          )}
        </div>
      )}
    </Modal>
  );
}

// editorError returns why the draft cannot be saved, or null. Built-in Caddy
// routes are JSON, checked here at once; the server checks every backend again.
function editorError(backend: string, draft: string, t: (k: string, o?: Record<string, unknown>) => string): string | null {
  if (draft.trim() === '') return t('config.editorEmpty');
  if (backend !== 'caddy') return null;
  try {
    const v: unknown = JSON.parse(draft);
    if (v === null || typeof v !== 'object' || Array.isArray(v)) return t('config.editorNotObject');
  } catch (e) {
    return t('config.invalidJson', { msg: e instanceof Error ? e.message : String(e) });
  }
  return null;
}

/** sameContent compares two config texts the way the store does for JSON: by meaning, not by layout. */
function sameContent(a: string, b: string): boolean {
  return prettyContent(a) === prettyContent(b);
}

function ArtifactDetail({
  artifact,
  label,
  agent,
  agentName,
  agentNameById,
  onBack,
  onChanged,
  onDirtyChange,
  startEditing: startInEditor = false,
  onEditStarted,
}: {
  artifact: ConfigArtifact;
  label: ArtifactLabel;
  agent?: Agent;
  agentName: string;
  agentNameById: (id: string) => string;
  onBack: () => void;
  onChanged: () => void;
  /** Reports whether the raw editor holds unsaved changes. */
  onDirtyChange: (dirty: boolean) => void;
  /** Open the raw editor right away (the "Edit in Config" link). */
  startEditing?: boolean;
  /** Called once the editor was opened for startEditing. */
  onEditStarted?: () => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const [versions, setVersions] = useState<ConfigArtifactVersion[]>([]);
  const [loadingVersions, setLoadingVersions] = useState(true);
  const [busy, setBusy] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [pending, setPending] = useState<PendingChange | null>(null);
  const [resetOpen, setResetOpen] = useState(false);

  // §6 mask: toggle between the structured Form view and the Raw text. Only
  // nginx has a structured view; the toggle is hidden for other backends.
  const hasForm = artifact.backend === 'nginx';
  // A file without a domain is never pushed to the host: NurProxy can only
  // keep what the host runs, so edit, overwrite and restore are not offered
  // (the API refuses them with 409 "no_domain").
  const hostOnly = artifact.domain_id == null;
  const [view, setView] = useState<'form' | 'raw'>('raw');
  const [mask, setMask] = useState<ArtifactMask | null>(null);
  const [maskLoading, setMaskLoading] = useState(false);
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState('');
  const [saveError, setSaveError] = useState<string | null>(null);

  // Only the newest request may write: an older answer would put a stale history under the restore buttons.
  const versionsRequest = useRef(0);
  const loadVersions = useCallback(async () => {
    const request = ++versionsRequest.current;
    setLoadingVersions(true);
    try {
      const list = await api.listArtifactVersions(artifact.id);
      if (request === versionsRequest.current) setVersions(list);
    } catch (err) {
      if (request === versionsRequest.current) toast.error(errMessage(err, t('config.versionsFailed')));
    } finally {
      if (request === versionsRequest.current) setLoadingVersions(false);
    }
  }, [artifact.id, toast, t]);

  // Reload the history when the live version moves (a poll picked up an apply).
  useEffect(() => { loadVersions(); }, [loadVersions, artifact.live_version]);

  // Reset the view state whenever a different artifact is selected.
  useEffect(() => {
    setView('raw');
    setMask(null);
    setEditing(false);
    setSaveError(null);
    setPending(null);
    setResetOpen(false);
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
    // Open the editor on the same indented text the viewer shows. The store
    // compares JSON by meaning, so the layout change alone is not a new version.
    setDraft(prettyContent(artifact.content));
    setSaveError(null);
    setEditing(true);
    setView('raw');
  }

  // Declared after the reset above, so a link that asks for the editor wins.
  useEffect(() => {
    if (!startInEditor) return;
    if (!artifact.drifted && !hostOnly) startEditing();
    onEditStarted?.();
    // Only when the link asks for it, not on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [startInEditor, artifact.id]);

  const draftError = editing ? editorError(artifact.backend, draft, t) : null;
  const draftUnchanged = editing && sameContent(draft, artifact.content);
  // The line an error points at: marked in the editor gutter; a server-side
  // structure error also moves the cursor there once.
  const editorLine = editing && (saveError || draftError) ? errorLine(draft, saveError ?? draftError ?? '') : null;
  const saveErrorLine = editing && saveError ? editorLine : null;
  // Text typed into the editor counts as unsaved even while it does not parse.
  const dirty = editing && draft !== prettyContent(artifact.content) && !draftUnchanged;
  useEffect(() => { onDirtyChange(dirty); }, [dirty, onDirtyChange]);
  useEffect(() => () => onDirtyChange(false), [onDirtyChange]);
  const [cancelAsk, setCancelAsk] = useState(false);
  const cancelEditing = useCallback(() => { if (dirty) setCancelAsk(true); else setEditing(false); }, [dirty]);
  // Esc cancels the edit from anywhere on the page, not only inside the
  // textarea (which handles it itself), unless a dialog is open.
  const dialogOpen = cancelAsk || historyOpen || pending !== null || resetOpen;
  useEffect(() => {
    if (!editing || dialogOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return;
      e.preventDefault();
      // After this key is handled, so the discard prompt it may open does not
      // see the same Escape.
      setTimeout(cancelEditing, 0);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [editing, dialogOpen, cancelEditing]);

  // One toast per change: it waits for the agent's confirmation in the
  // background (the header shows "Applying…" meanwhile) and then says how it
  // ended, "Version 3 saved · live on edge1".
  const reportApply = (version: number, what: string) => {
    void waitForApply(artifact.id, version, { agentOffline: agent?.status === 'offline' })
      .then((outcome) => { toastOutcome(toast, t, what, agentName, outcome); onChanged(); });
  };

  async function handleSaveRaw() {
    if (draftError || draftUnchanged || busy) return;
    setBusy(true);
    setSaveError(null);
    try {
      const ver = await api.editArtifactContent(artifact.id, draft);
      reportApply(ver.version, t('config.done.saved', { v: ver.version }));
      setEditing(false);
      onChanged();
      void refreshAttention();
      setMask(null);
    } catch (err) {
      // A 400 is the server's syntax check: show it at the editor, where it
      // can be fixed, not in a toast that disappears.
      if (err instanceof ApiError && err.status === 400) setSaveError(errMessage(err, t('config.saveFailed')));
      else toast.error(isNoDomain(err) ? t('config.hostOnly') : errMessage(err, t('config.saveFailed')));
    } finally {
      setBusy(false);
    }
  }

  const pinNote = (a: ConfigArtifact) =>
    a.domain_id != null && a.source === 'generated' ? t('config.pinWarning', { domain: label.title }) : null;

  // The accepted (live) version's content, for the drift diff baseline.
  const liveVersion = versions.find((v) => v.version === artifact.live_version);
  const liveContent = liveVersion?.content ?? artifact.content;
  // While drifted, the heartbeat ships the operator's on-disk bytes in drift_content
  // (the accepted content stays in `content`). A file-less backend (admin-API Caddy)
  // reports a checksum only, leaving drift_content empty: then there is nothing
  // to keep, only the accepted version to put back.
  const onDiskContent = artifact.drift_content ?? '';
  const onDiskCaptured = onDiskContent !== '';
  const curLabel = t('config.versionN', { n: artifact.live_version });

  function askRestore(v: ConfigArtifactVersion) {
    if (sameConfig(v.content, artifact.content)) {
      toast.push(t('config.restoreSame'), 'info');
      return;
    }
    const notes: ReactNode[] = [t('config.restoreBody', { agent: agentName, n: v.version })];
    const pin = artifact.domain_id != null ? t('config.pinWarning', { domain: label.title }) : null;
    if (pin && !isPinned(artifact)) notes.push(<strong className="font-medium text-warning-fg">{pin}</strong>);
    setPending({
      title: t('config.restoreTitle', { n: v.version }),
      confirmLabel: t('config.restoreVersion'),
      notes,
      diff: { before: artifact.content, after: v.content, beforeLabel: curLabel, afterLabel: t('config.versionN', { n: v.version }) },
      run: async () => {
        try {
          const ver = await api.rollbackArtifact(artifact.id, v.version);
          reportApply(ver.version, t('config.done.restored', { n: v.version, v: ver.version }));
          setPending(null);
          setHistoryOpen(false);
          onChanged();
          void refreshAttention();
        } catch (err) {
          const same = err instanceof ApiError && (err.data as { reason?: string } | undefined)?.reason === 'already_current';
          toast.error(same ? t('config.restoreSame') : isNoDomain(err) ? t('config.hostOnly') : errMessage(err, t('config.rollbackFailed')));
        }
      },
    });
  }

  function askKeep() {
    const notes: ReactNode[] = [t('config.keepBody', { agent: agentName })];
    const pin = pinNote(artifact);
    if (pin) notes.push(<strong className="font-medium text-warning-fg">{pin}</strong>);
    setPending({
      title: t('config.keepTitle'),
      confirmLabel: t('config.keepHostChange'),
      notes,
      diff: { before: liveContent, after: onDiskContent, beforeLabel: curLabel, afterLabel: t('config.onHost') },
      run: async () => {
        try {
          // Exactly what the dialog showed, also when the host file changed again meanwhile.
          const ver = await api.acceptArtifact(artifact.id, onDiskCaptured ? onDiskContent : undefined);
          toast.success(t('config.kept', { v: ver.version }));
          // Keeping what the host runs needs no apply.
          waitForApply(artifact.id, ver.version, { timeoutMs: 0 }).catch(() => {});
          setPending(null);
          onChanged();
          void refreshAttention();
        } catch (err) {
          toast.error(errMessage(err, t('config.acceptFailed')));
        }
      },
    });
  }

  function askOverwrite() {
    setPending({
      title: t('config.overwriteTitle'),
      confirmLabel: t('config.overwriteHostChange'),
      danger: true,
      notes: [t('config.overwriteBody', { agent: agentName, n: artifact.live_version })],
      diff: onDiskCaptured
        ? { before: onDiskContent, after: liveContent, beforeLabel: t('config.onHost'), afterLabel: curLabel }
        : undefined,
      run: async () => {
        try {
          const res = await api.rejectArtifact(artifact.id);
          reportApply(res.live_version, t('config.done.overwritten'));
          setPending(null);
          onChanged();
          void refreshAttention();
        } catch (err) {
          toast.error(isNoDomain(err) ? t('config.hostOnly') : errMessage(err, t('config.rejectFailed')));
        }
      },
    });
  }

  // The reset shows what it would put on the host before it happens, in the
  // same dialog the domain dialog uses.
  const askReset = () => setResetOpen(true);

  async function handleCopyChecksum() {
    if (await copyText(artifact.checksum)) toast.success(t('config.checksumCopied'));
    else toast.error(t('config.copyFailed'));
  }

  // After a failed apply the host still runs the version before; offer it.
  const previous = artifact.apply_state === 'apply_failed'
    ? versions.find((v) => v.version === artifact.live_version - 1)
    : undefined;
  const agentOffline = agent?.status === 'offline';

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
            <h2 className={cn('min-w-0 text-lg font-semibold tracking-normal text-fg [overflow-wrap:anywhere]', label.mono && 'font-mono')} title={artifact.target.path}>
              {artifact.domain_id != null ? (
                <Link to={`/domains?edit=${artifact.domain_id}`} className="hover:text-accent hover:underline" title={t('config.openDomain')}>
                  {label.title}
                </Link>
              ) : label.title}
            </h2>
            <ArtifactStatusBadge state={artifact.apply_state} enabled={artifact.enabled} />
          </div>
          {artifact.target.kind !== 'caddy-route' && label.title !== artifact.target.path && (
            <p className="mt-0.5 font-mono text-xs text-fg-muted [overflow-wrap:anywhere]" title={t('config.fullName')}>{artifact.target.path}</p>
          )}
          <p className="mt-1 text-sm text-fg-muted">
            <span className="font-mono">{agentName}</span> · <SourceLabel artifact={artifact} /> · {t('config.versionN', { n: artifact.live_version })}
          </p>
          {artifact.apply_state === 'applying' && (
            <p className="mt-1 flex items-center gap-1.5 text-sm text-info-fg" role="status">
              {!agentOffline && <Spinner className="h-3.5 w-3.5" />}
              {agentOffline ? t('config.applyingOffline', { agent: agentName }) : t('config.applyingOn', { agent: agentName })}
            </p>
          )}
        </div>
        <Button variant="secondary" size="sm" onClick={() => setHistoryOpen(true)}>
          <History className="h-4 w-4" />
          {t('config.history')}
        </Button>
      </div>

      {/* Pinned: the domain's settings do not reach this route. */}
      {isPinned(artifact) && !artifact.drifted && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warning-border bg-warning-soft px-3 py-2 text-sm text-warning-fg">
          <span className="flex min-w-0 items-center gap-2">
            <Pin className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span><strong className="font-semibold" title={t('config.manualTip')}>{pinSource(versions, artifact.live_version, t)}</strong>: {t('config.pinnedBody', { domain: label.title })}</span>
          </span>
          <Button variant="secondary" size="sm" onClick={askReset} disabled={busy}>
            <RotateCcw className="h-3.5 w-3.5" />
            {t('config.resetToModel')}
          </Button>
        </div>
      )}

      {hostOnly && (
        <div className="mt-4">
          <Callout tone="neutral">{t('config.hostOnly')}</Callout>
        </div>
      )}

      {/* apply_failed → surface the last error prominently (§15 cross-cutting). */}
      {artifact.apply_state === 'apply_failed' && (
        <div className="mt-4">
          <Callout tone="danger" title={t('config.applyFailed')}>
            {artifact.last_error && <p className="[overflow-wrap:anywhere]">{artifact.last_error}</p>}
            {previous && !hostOnly && (
              <div className="mt-2">
                <Button size="sm" variant="secondary" onClick={() => askRestore(previous)}>
                  <RotateCcw className="h-3.5 w-3.5" />
                  {t('config.restoreVersionN', { n: previous.version })}
                </Button>
              </div>
            )}
          </Callout>
        </div>
      )}

      {/* Drift-review flow: host ≠ accepted ⇒ diff + Keep / Overwrite (§11). */}
      {artifact.drifted ? (
        <div className="mt-5 space-y-3">
          <Callout tone="warning" title={t('config.driftedTitle')}>{t('config.driftedBody', { agent: agentName })}</Callout>
          {onDiskCaptured ? (
            <div>
              <h3 className={cn('mb-2', eyebrow)}>{t('config.driftDiff')}</h3>
              <DiffView
                before={liveContent}
                after={onDiskContent}
                beforeLabel={curLabel}
                afterLabel={t('config.onHost')}
              />
            </div>
          ) : (
            <Callout tone="neutral">{hostOnly ? t('config.driftChecksumOnlyHostOnly', { agent: agentName }) : t('config.driftChecksumOnly', { agent: agentName, n: artifact.live_version })}</Callout>
          )}
          <div className="flex flex-wrap justify-end gap-3">
            {!hostOnly && <Button variant="danger-ghost" onClick={askOverwrite}>{t('config.overwriteHostChange')}</Button>}
            <Button
              onClick={askKeep}
              disabled={!onDiskCaptured}
              title={onDiskCaptured ? undefined : t('config.keepNeedsContent')}
            >
              {t('config.keepHostChange')}
            </Button>
          </div>
        </div>
      ) : (
        <div className="mt-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            {hasForm ? (
              <div role="group" aria-label={t('config.content')} className="inline-flex h-8 rounded-lg border border-border bg-surface-2 p-0.5">
                <button
                  onClick={() => { if (dirty) { setCancelAsk(true); return; } setEditing(false); switchToForm(); }}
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
            ) : (
              <h3 className={eyebrow}>{t('config.content')}</h3>
            )}
            {!editing && view === 'raw' && !hostOnly && (
              <Button variant="secondary" size="sm" onClick={startEditing}>
                <Pencil className="h-3.5 w-3.5" />
                {t('config.editRaw')}
              </Button>
            )}
          </div>

          {view === 'form' ? (
            <MaskForm mask={mask} loading={maskLoading} />
          ) : editing ? (
            <div className="space-y-2">
              {artifact.source === 'generated' && (
                <Callout tone="warning">
                  {artifact.domain_id != null ? t('config.editPinsDomain', { domain: label.title }) : t('config.editFlipsManual')}
                </Callout>
              )}
              <CodeEditor
                value={draft}
                markLine={editorLine}
                jumpTo={saveErrorLine}
                invalid={!!(draftError || saveError)}
                onChange={(e) => { setDraft(e.target.value); setSaveError(null); }}
                onKeyDown={(e) => {
                  const saveKey = (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's';
                  // While a dialog is open over the editor the keys belong to
                  // it: Escape closes the dialog (it listens on the document),
                  // and Ctrl+S must not save behind an open question.
                  if (dialogOpen) {
                    if (saveKey) e.preventDefault();
                    return;
                  }
                  if (saveKey) { e.preventDefault(); handleSaveRaw(); }
                  else if (e.key === 'Escape') {
                    // Stop here: the discard prompt this opens listens for
                    // Escape on the document and would close on this same key.
                    e.preventDefault();
                    e.stopPropagation();
                    cancelEditing();
                  }
                }}
                spellCheck={false}
                autoFocus
                aria-label={t('config.editRaw')}
                aria-invalid={!!(draftError || saveError)}
                aria-describedby="config-editor-error"
              />
              {(saveError || draftError) && (
                <p id="config-editor-error" className="text-sm text-danger-fg [overflow-wrap:anywhere]" role="alert">
                  {editorLine && <span className="font-semibold">{t('config.errorLine', { line: editorLine })} · </span>}
                  {saveError ?? draftError}
                </p>
              )}
              <div className="flex justify-end gap-2">
                <Button variant="secondary" size="sm" onClick={cancelEditing}>
                  <X className="h-3.5 w-3.5" />
                  {t('common.cancel')}
                </Button>
                <Button size="sm" onClick={handleSaveRaw} loading={busy} disabled={!!draftError || draftUnchanged} title={t('config.saveShortcut')}>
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
        <dd className="text-fg">
          {t(`config.kind.${artifact.target.kind}`, { defaultValue: artifact.target.kind })}
          {artifact.target.kind !== 'caddy-route' && ` · ${artifact.backend}`}
        </dd>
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
          <time dateTime={artifact.updated_at} title={formatDateTime(artifact.updated_at)}>{formatRelativeTime(artifact.updated_at)}</time>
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
          liveContent={artifact.content}
          agentNameById={agentNameById}
          onRestore={hostOnly ? undefined : askRestore}
        />
      </Modal>

      <ConfirmChange change={pending} onClose={() => setPending(null)} />
      <ResetToSettingsDialog
        artifactId={artifact.id}
        open={resetOpen}
        onClose={() => setResetOpen(false)}
        onDone={() => { setResetOpen(false); onChanged(); setMask(null); void refreshAttention(); }}
      />
      <ConfirmDialog
        open={cancelAsk}
        onClose={() => setCancelAsk(false)}
        onConfirm={() => { setCancelAsk(false); setEditing(false); }}
        title={t('config.discardTitle')}
        message={t('config.discardMsg')}
        confirmLabel={t('config.discardConfirm')}
        danger
      />
    </div>
  );
}

// BulkReview resolves several drifted artifacts at once, grouped by agent so
// a package update on one host can be handled as one block. Each row shows its
// diff (collapsed to +/- counts) and a checkbox; nothing is ticked at first,
// and the operator keeps or overwrites only what they ticked. Both actions that
// cost something take a second step in the same dialog: overwriting throws away
// the hosts' edits (it names the hosts), keeping a change on a generated route
// pins its domain (it names the domains). Rows whose host content has not
// arrived can only be overwritten.
function BulkReview({
  open,
  onClose,
  drifted,
  labelFor,
  agentName,
  onDone,
}: {
  open: boolean;
  onClose: () => void;
  drifted: ConfigArtifact[];
  labelFor: (a: ConfigArtifact) => ArtifactLabel;
  agentName: (id: string) => string;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState<'accept' | 'reject' | null>(null);
  // The second step shown instead of the list, if any.
  const [step, setStep] = useState<'overwrite' | 'keep' | null>(null);

  // Nothing is selected when the dialog opens: every action is a choice.
  useEffect(() => {
    if (open) {
      setPicked(new Set());
      setExpanded(new Set());
      setStep(null);
    }
    // Only on open: a poll while the dialog is up must not reset the choice.
  }, [open]);

  const chosen = drifted.filter((a) => picked.has(a.id));
  // Only a domain's config can be overwritten: a file without a domain is never
  // pushed to the host, so the API skips it (skipped_no_domain).
  const overwritable = chosen.filter((a) => a.domain_id != null);
  const hostOnlyCount = chosen.length - overwritable.length;
  const keepable = chosen.filter((a) => (a.drift_content ?? '') !== '');
  // Generated routes of a domain: keeping the host's version pins the domain.
  const pinning = keepable.filter((a) => a.source === 'generated' && a.domain_id != null);
  const allPicked = drifted.length > 0 && chosen.length === drifted.length;

  const groups = useMemo(() => {
    const by = new Map<string, ConfigArtifact[]>();
    for (const a of drifted) by.set(a.agent_id, [...(by.get(a.agent_id) ?? []), a]);
    return [...by.entries()]
      .map(([agentId, items]) => ({ agentId, name: agentName(agentId), items }))
      .sort((x, y) => x.name.localeCompare(y.name));
  }, [drifted, agentName]);

  const toggle = (set: Set<string>, id: string) => {
    const next = new Set(set);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  };
  const setMany = (ids: string[], on: boolean) => setPicked((p) => {
    const next = new Set(p);
    for (const id of ids) if (on) next.add(id); else next.delete(id);
    return next;
  });

  const names = (list: ConfigArtifact[]) => {
    const titles = list.map((a) => labelFor(a).title);
    return titles.length <= 3 ? titles.join(', ') : t('config.bulkNamesMore', { names: titles.slice(0, 3).join(', '), count: titles.length - 3 });
  };
  const hosts = [...new Set(overwritable.map((a) => agentName(a.agent_id)))].join(', ');

  async function run(action: 'accept' | 'reject') {
    const list = action === 'accept' ? keepable : overwritable;
    if (list.length === 0) return;
    setBusy(action);
    try {
      const res = await api.bulkArtifactsSelected(action, list.map((a) => a.id));
      const what = names(list);
      if (res.resolved === list.length) {
        toast.success(action === 'accept' ? t('config.bulkKept', { names: what }) : t('config.bulkOverwritten', { names: what }));
      } else {
        toast.push(t('config.bulkPartial', { resolved: res.resolved, total: list.length }), 'info');
      }
      onClose();
      onDone();
      void refreshAttention();
    } catch (err) {
      toast.error(errMessage(err, t('config.bulkFailed')));
    } finally {
      setBusy(null);
    }
  }

  if (step) {
    const overwrite = step === 'overwrite';
    const list = overwrite ? overwritable : keepable;
    return (
      <Modal
        open={open}
        onClose={() => { if (!busy) setStep(null); }}
        title={overwrite ? t('config.bulkOverwriteTitle', { count: overwritable.length }) : t('config.bulkKeepTitle', { count: keepable.length })}
        footer={
          <>
            <Button variant="secondary" onClick={() => setStep(null)} disabled={busy !== null}>{t('common.back')}</Button>
            {overwrite ? (
              <Button variant="danger" onClick={() => run('reject')} loading={busy === 'reject'} data-autofocus>
                {t('config.bulkOverwriteConfirm', { count: overwritable.length })}
              </Button>
            ) : (
              <Button onClick={() => run('accept')} loading={busy === 'accept'} data-autofocus>
                {t('config.bulkKeepConfirm', { count: keepable.length })}
              </Button>
            )}
          </>
        }
      >
        <div className="space-y-3 text-sm leading-relaxed text-fg-muted">
          <p>
            {overwrite
              ? t('config.bulkOverwriteBody', { count: overwritable.length, hosts })
              : t('config.bulkKeepPins', { count: pinning.length, domains: names(pinning) })}
          </p>
          {overwrite && hostOnlyCount > 0 && <p>{t('config.bulkHostOnlySkipped', { count: hostOnlyCount })}</p>}
          <ul className="space-y-1">
            {list.map((a) => {
              const l = labelFor(a);
              const pins = !overwrite && pinning.includes(a);
              return (
                <li key={a.id} className="flex items-center gap-2">
                  <span className={cn('truncate text-fg', l.mono && 'font-mono')}>{l.title}</span>
                  <span className="shrink-0 font-mono text-xs">{agentName(a.agent_id)}</span>
                  {pins && <span className="shrink-0 rounded-full bg-warning-soft px-2 py-0.5 text-xs font-medium text-warning-fg">{t('config.source.pinned')}</span>}
                </li>
              );
            })}
          </ul>
        </div>
      </Modal>
    );
  }

  return (
    <Modal
      open={open}
      onClose={() => { if (!busy) onClose(); }}
      title={t('config.bulkReview')}
      description={t('config.bulkModalDesc', { count: drifted.length })}
      wide
      footer={
        <>
          <Button
            variant="danger-ghost"
            className="mr-auto"
            onClick={() => setStep('overwrite')}
            disabled={overwritable.length === 0 || busy !== null}
            title={hostOnlyCount > 0 ? t('config.bulkHostOnlySkipped', { count: hostOnlyCount }) : undefined}
          >
            {t('config.bulkOverwrite', { count: overwritable.length })}
          </Button>
          <Button variant="secondary" onClick={onClose} disabled={busy !== null}>{t('common.cancel')}</Button>
          <Button
            onClick={() => (pinning.length > 0 ? setStep('keep') : run('accept'))}
            loading={busy === 'accept'}
            disabled={keepable.length === 0 || busy !== null}
          >
            {t('config.bulkKeep', { count: keepable.length })}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <Checkbox
          checked={allPicked}
          onChange={(e) => setPicked(e.target.checked ? new Set(drifted.map((a) => a.id)) : new Set())}
          label={t('config.bulkSelectAll')}
        />
        {groups.map((g) => {
          const ids = g.items.map((a) => a.id);
          const allInGroup = ids.every((id) => picked.has(id));
          return (
            <section key={g.agentId} className="space-y-2">
              {groups.length > 1 && (
                <Checkbox
                  checked={allInGroup}
                  onChange={(e) => setMany(ids, e.target.checked)}
                  label={<span className="font-medium text-fg">{t('config.bulkAllOn', { agent: g.name, count: g.items.length })}</span>}
                />
              )}
              <div className="space-y-2">
                {g.items.map((a) => {
                  const l = labelFor(a);
                  const host = a.drift_content ?? '';
                  const isOpen = expanded.has(a.id);
                  return (
                    <div key={a.id} className="rounded-lg border border-border">
                      <div className="flex items-center gap-2 px-3 py-2 text-sm">
                        <input
                          type="checkbox"
                          checked={picked.has(a.id)}
                          onChange={() => setPicked((p) => toggle(p, a.id))}
                          aria-label={l.title}
                          className="h-4 w-4 shrink-0 accent-[var(--accent)]"
                        />
                        <button
                          onClick={() => setExpanded((p) => toggle(p, a.id))}
                          aria-expanded={isOpen}
                          disabled={host === ''}
                          className="flex min-w-0 flex-1 items-center gap-2 text-left disabled:cursor-default"
                        >
                          {host !== '' && (isOpen ? <ChevronDown className="h-3.5 w-3.5 shrink-0 text-fg-muted" /> : <ChevronRight className="h-3.5 w-3.5 shrink-0 text-fg-muted" />)}
                          <span className={cn('truncate text-fg', l.mono && 'font-mono')} title={a.target.path}>{l.title}</span>
                          {groups.length === 1 && <span className="shrink-0 font-mono text-xs text-fg-muted">{g.name}</span>}
                          <span className="ml-auto shrink-0 text-xs">
                            {host === '' ? <span className="text-fg-muted">{t('config.bulkNoContent')}</span> : <DiffCounts before={a.content} after={host} />}
                          </span>
                        </button>
                      </div>
                      {isOpen && host !== '' && (
                        <div className="border-t border-border p-2">
                          <DiffView before={a.content} after={host} beforeLabel={t('config.versionN', { n: a.live_version })} afterLabel={t('config.onHost')} capHeight={false} />
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>
          );
        })}
      </div>
    </Modal>
  );
}

function DiffCounts({ before, after }: { before: string; after: string }) {
  const stats = useMemo(() => diffStats(diffLines(prettyContent(before), prettyContent(after))), [before, after]);
  return (
    <span className="font-mono">
      <span className="text-success-fg">+{stats.added}</span> <span className="text-danger-fg">-{stats.removed}</span>
    </span>
  );
}

// versionNoteText puts a version note into the operator's language. New notes
// are codes with parameters ("rollback?pinned=1&version=3", see versionNote in
// the API); older ones and the agent's own are plain English phrases, mapped
// where known and shown as they are otherwise.
const LEGACY_NOTES: Record<string, string> = {
  'apply': 'apply',
  'initial apply': 'initial_apply',
  'canonical apply after restart adoption': 'apply',
  'adopted from host': 'adopted',
  'accept drift': 'accept_drift',
  'accept drift (generated → manual)': 'accept_drift?pinned=1',
  'bulk accept drift': 'bulk_accept_drift',
  'raw edit': 'raw_edit',
  'raw edit (generated → manual)': 'raw_edit?pinned=1',
  'reset to model': 'reset_to_model',
};

const NOTE_CODES = new Set(['apply', 'initial_apply', 'adopted', 'accept_drift', 'bulk_accept_drift', 'raw_edit', 'rollback', 'reset_to_model']);

/** A version note as its code and parameters; code '' for a note that is not one. */
function parseNote(note: string | undefined): { code: string; params: URLSearchParams } {
  if (!note) return { code: '', params: new URLSearchParams() };
  let coded = LEGACY_NOTES[note] ?? note;
  const legacyRollback = note.match(/^rollback to version (\d+)( \(pinned, generated → manual\))?$/);
  if (legacyRollback) coded = `rollback?version=${legacyRollback[1]}${legacyRollback[2] ? '&pinned=1' : ''}`;
  const [code, query = ''] = coded.split('?', 2);
  return NOTE_CODES.has(code) ? { code, params: new URLSearchParams(query) } : { code: '', params: new URLSearchParams() };
}

function versionNoteText(note: string | undefined, t: (k: string, o?: Record<string, unknown>) => string): string {
  if (!note) return '';
  const { code, params } = parseNote(note);
  if (!code) return note;
  const text = t(`config.note.${code}`, { version: params.get('version') ?? '' });
  return params.get('pinned') === '1' ? `${text} · ${t('config.note.pinned')}` : text;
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
// pick any two versions to diff, and restores any prior version (§11).
function VersionHistory({
  versions,
  loading,
  liveVersion,
  liveContent,
  agentNameById,
  onRestore,
}: {
  versions: ConfigArtifactVersion[];
  loading: boolean;
  liveVersion: number;
  /** The config in effect; a version equal to it has nothing to restore. */
  liveContent: string;
  agentNameById: (id: string) => string;
  /** Restores a version; without it (a file without a domain) no restore is offered. */
  onRestore?: (version: ConfigArtifactVersion) => void;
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

  if (loading && versions.length === 0) return <p className="py-8 text-center text-sm text-fg-muted">{t('common.loading')}</p>;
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
      <ul className={cn('space-y-2', comparable && 'max-h-64 overflow-y-auto')}>
        {versions.map((v, i) => {
          const who = actorLabel(v.actor, agentNameById, t('config.unknownActor'));
          const note = versionNoteText(v.note, t) || t(`config.source.${v.source}`);
          // The reason, read from what changed against the version before
          // ("Force HTTPS on"): for a change applied from the domain's
          // settings it replaces "Applied on the host", otherwise it follows the note.
          const older = versions[i + 1];
          const reason = older ? changeText(describeConfigChange(older.content, v.content), t) : '';
          const fromSettings = parseNote(v.note).code === 'apply';
          const what = reason ? (fromSettings ? reason : `${note} · ${reason}`) : note;
          const isLive = v.version === liveVersion;
          return (
            <li key={v.id} className="flex flex-col gap-2 rounded-lg border border-border px-3 py-2 sm:flex-row sm:items-center sm:justify-between sm:gap-3">
              <div className="min-w-0 flex-1">
                <p className="flex items-center gap-2 text-sm font-medium text-fg">
                  {t('config.versionN', { n: v.version })}
                  {isLive && <span className="rounded-full bg-surface-2 px-2 py-0.5 text-xs font-medium text-fg-muted">{t('config.current')}</span>}
                  <time dateTime={v.created_at} title={formatDateTime(v.created_at)} className="ml-auto shrink-0 text-xs font-normal text-fg-muted sm:ml-0">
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
                  {!onRestore ? null : isLive ? (
                    // Holds the column so the pickers line up across rows.
                    <span aria-hidden="true" className="invisible hidden sm:inline-flex">
                      <Button variant="secondary" size="sm" tabIndex={-1}>
                        <RotateCcw className="h-3.5 w-3.5" />
                        {t('config.restore')}
                      </Button>
                    </span>
                  ) : (
                    <Button variant="secondary" size="sm" onClick={() => onRestore(v)}
                      disabled={sameConfig(v.content, liveContent)}
                      title={sameConfig(v.content, liveContent) ? t('config.restoreSame') : t('config.restoreVersion')}>
                      <RotateCcw className="h-3.5 w-3.5" />
                      {t('config.restore')}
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
