import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Bell, BookOpen, Globe, HelpCircle, KeyRound, LockKeyhole, LogOut, Palette, Plus, RefreshCw, Server as ServerIcon, ServerCog, ShieldCheck, SunMoon, Wrench } from 'lucide-react';
import { useTheme } from '../lib/theme-context';
import { useUIVariant, UI_VARIANTS } from '../lib/ui-variant-context';
import { NAV } from '../shells/nav';
import { TOPICS } from '../lib/wiki';
import { flushPendingDeletes } from '../lib/undo';
import { cn } from '../lib/cn';
import { api } from '../lib/api';
import { domainFqdn } from '../lib/utils';

type Group = 'domains' | 'agents' | 'servers' | 'navigation' | 'actions' | 'settings' | 'appearance' | 'docs';
interface Cmd { id: string; label: string; group: Group; icon: ReactNode; run: () => void; meta?: string; keys?: string[] }

const GROUP_LABEL: Record<Group, string> = {
  domains: 'palette.groupDomains',
  agents: 'palette.groupAgents',
  servers: 'palette.groupServers',
  navigation: 'palette.groupNavigation',
  actions: 'palette.groupActions',
  settings: 'palette.groupSettings',
  appearance: 'palette.groupAppearance',
  docs: 'palette.groupDocs',
};

const iconCls = 'h-4 w-4';

// How many hits per object group the palette lists; more means "type more".
const OBJECT_LIMIT = 6;

// Words people type for a page that its label does not contain.
const NAV_ALIASES: Record<string, string[]> = {
  '/activity': ['log', 'logs', 'audit', 'protokoll', 'history', 'verlauf', 'events'],
  '/certificates': ['tls', 'ssl', 'https', 'zertifikat'],
  '/config': ['caddy', 'nginx', 'drift'],
};

// Queries that clearly mean "sign out" (en + de).
const SIGN_OUT_PREFIXES = ['sign', 'abm', 'logout', 'log out'];

/** What the palette can jump to, loaded each time it opens. */
interface Objects { domains: Cmd[]; agents: Cmd[]; servers: Cmd[] }

// True when every character of needle appears in hay in order ("sttings"
// finds "settings"), so a typo or a skipped letter still matches.
function isSubsequence(needle: string, hay: string): boolean {
  let i = 0;
  for (const ch of hay) if (ch === needle[i]) i++;
  return i === needle.length;
}

// rank orders a hit: a key that starts with the query beats one that contains
// it, which beats a loose in-order match; -1 means no match.
function rank(c: Cmd, needle: string): number {
  const keys = [c.label, ...(c.keys ?? [])].map((k) => k.toLowerCase());
  if (keys.some((k) => k.startsWith(needle))) return 0;
  if (keys.some((k) => k.includes(needle))) return 1;
  if (needle.length >= 3 && keys.some((k) => isSubsequence(needle, k))) return 2;
  return -1;
}

function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded border border-border bg-surface-2 px-1 font-sans text-[11px] font-medium text-fg-muted">{children}</kbd>;
}

/**
 * Global ⌘K / Ctrl+K command palette. Mounted inside every shell (within the
 * router), so navigation + quick actions are keyboard-reachable everywhere.
 * Follows the ARIA combobox pattern: focus stays in the input, ↑/↓ move the
 * active option (announced via aria-activedescendant), Enter runs it.
 */
export default function CommandPalette() {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const [active, setActive] = useState(0);
  const [moreBelow, setMoreBelow] = useState(false);
  const navigate = useNavigate();
  const { t } = useTranslation();
  const { toggle: toggleTheme } = useTheme();
  const { variant, setVariant } = useUIVariant();
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const baseId = useId();
  const listId = `${baseId}-list`;
  const [objects, setObjects] = useState<Objects | null>(null);
  const optId = (i: number) => `${baseId}-opt-${i}`;

  const commands = useMemo<Cmd[]>(() => [
    // Navigation comes from the same definition the shells render, so nothing goes missing.
    ...NAV.map((n): Cmd => ({
      id: `go:${n.to}`, label: t(n.label), group: 'navigation',
      icon: <span className="[&>svg]:h-4 [&>svg]:w-4">{n.icon}</span>, run: () => navigate(n.to),
      keys: NAV_ALIASES[n.to],
    })),
    { id: 'go:/help', label: t('common.docs'), group: 'navigation', icon: <HelpCircle className={iconCls} />, run: () => navigate('/help') },
    // Domains opens its create dialog for ?new=1.
    { id: 'new-domain', label: t('palette.newDomain'), group: 'actions', icon: <Plus className={iconCls} />, run: () => navigate('/domains?new=1') },
    // Settings sections, reached by their anchors; keys hold en + de words.
    { id: 'set:appearance', label: t('palette.appearanceSettings'), group: 'settings', icon: <Palette className={iconCls} />, run: () => navigate('/settings#appearance'), keys: ['appearance', 'darstellung', 'layout', 'language', 'sprache', 'theme', 'dark', 'dunkel'] },
    { id: 'set:providers', label: t('palette.addProvider'), group: 'settings', icon: <Globe className={iconCls} />, run: () => navigate('/settings#providers'), keys: ['provider', 'anbieter', 'cloudflare', 'dns', 'zone', 'token'] },
    { id: 'set:discovery', label: t('discovery.sectionTitle'), group: 'settings', icon: <ServerIcon className={iconCls} />, run: () => navigate('/settings#discovery'), keys: ['discovery', 'erkennung', 'proxmox', 'import'] },
    { id: 'set:tls', label: t('palette.tlsEmail'), group: 'settings', icon: <ShieldCheck className={iconCls} />, run: () => navigate('/settings#tls'), keys: ['email', 'e-mail', "let's encrypt", 'acme', 'staging', 'zertifikat'] },
    { id: 'set:notifications', label: t('palette.notifications'), group: 'settings', icon: <Bell className={iconCls} />, run: () => navigate('/settings#notifications'), keys: ['notifications', 'benachrichtigungen', 'meldungen', 'webhook', 'ntfy', 'discord', 'slack', 'alerts'] },
    { id: 'set:password', label: t('palette.changePassword'), group: 'settings', icon: <LockKeyhole className={iconCls} />, run: () => navigate('/settings#password'), keys: ['password', 'passwort', 'kennwort'] },
    { id: 'set:sessions', label: t('palette.sessions'), group: 'settings', icon: <LogOut className={iconCls} />, run: () => navigate('/settings#sessions'), keys: ['sessions', 'sitzungen', 'sign out everywhere', 'überall abmelden', 'logout all', 'devices', 'geräte'] },
    { id: 'set:api-key', label: t('palette.apiKey'), group: 'settings', icon: <KeyRound className={iconCls} />, run: () => navigate('/settings#api-key'), keys: ['api key', 'api keys', 'api-schlüssel', 'schlüssel', 'token', 'bearer', 'mcp', 'cli'] },
    { id: 'set:sync', label: t('palette.syncInterval'), group: 'settings', icon: <RefreshCw className={iconCls} />, run: () => navigate('/settings#sync'), keys: ['sync', 'reconcile', 'reconciler', 'abgleich', 'interval', 'intervall'] },
    { id: 'set:repair', label: t('settings.safeAutoRepair'), group: 'settings', icon: <Wrench className={iconCls} />, run: () => navigate('/settings#repair'), keys: ['repair', 'reparatur', 'auto repair', 'automatisch', 'self-heal'] },
    { id: 'set:backup', label: t('palette.backup'), group: 'settings', icon: <ServerCog className={iconCls} />, run: () => navigate('/settings#system'), keys: ['backup', 'sicherung', 'datensicherung', 'version', 'system', 'health', 'status'] },
    { id: 'sign-out', label: t('palette.signOut'), group: 'settings', icon: <LogOut className={iconCls} />, run: () => { flushPendingDeletes(); api.logout().catch(() => undefined).finally(() => window.location.assign('/')); }, keys: ['logout', 'sign out', 'abmelden'] },
    { id: 'theme', label: t('palette.toggleTheme'), group: 'appearance', icon: <SunMoon className={iconCls} />, run: toggleTheme },
    ...UI_VARIANTS.filter((v) => v.id !== variant).map((v): Cmd => ({
      id: `variant:${v.id}`, label: t('palette.switchTo', { name: t(`appearanceVariants.${v.id}.name`) }), group: 'appearance',
      icon: <Palette className={iconCls} />, run: () => setVariant(v.id),
    })),
  ], [navigate, t, toggleTheme, setVariant, variant]);

  // Domains, agents and servers are fetched fresh on every open so a jump
  // never lands on something that was deleted in the meantime. A failed load
  // leaves the palette with its commands only.
  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    (async () => {
      try {
        const [domains, agents, zones] = await Promise.all([api.listDomains(), api.listAgents(), api.listAllZones()]);
        const managed = agents.filter((a) => a.status !== 'pending');
        const servers = (await Promise.all(managed.map((a) => api.listServers(a.id).catch(() => [])))).flat();
        if (cancelled) return;
        const zoneName = (id: string) => zones.find((z) => z.id === id)?.name ?? '';
        const agentName = (id: string) => agents.find((a) => a.id === id)?.name ?? '';
        const serverById = new Map(servers.map((sv) => [sv.id, sv]));
        setObjects({
          domains: domains.filter((d) => d.status !== 'deleting').map((d): Cmd => {
            const target = serverById.get(d.server_id);
            return {
              id: `domain:${d.id}`, label: domainFqdn(d.subdomain, zoneName(d.zone_id)), group: 'domains',
              icon: <Globe className={iconCls} />, run: () => navigate(`/domains?edit=${d.id}`),
              meta: target ? `${target.address}:${d.port}` : undefined,
              keys: target ? [target.name, target.address] : [],
            };
          }),
          agents: agents.map((a): Cmd => ({
            id: `agent:${a.id}`, label: a.name || a.fqdn, group: 'agents',
            icon: <ServerCog className={iconCls} />, run: () => navigate(`/agents?agent=${encodeURIComponent(a.id)}`),
            meta: a.fqdn !== a.name ? a.fqdn : a.public_ip,
            keys: [a.fqdn, a.public_ip ?? ''].filter(Boolean),
          })),
          servers: servers.map((sv): Cmd => ({
            id: `server:${sv.id}`, label: sv.name, group: 'servers',
            icon: <ServerIcon className={iconCls} />, run: () => navigate(`/servers?edit=${encodeURIComponent(sv.id)}`),
            meta: `${sv.address} · ${agentName(sv.agent_id)}`,
            keys: [sv.address],
          })),
        });
      } catch { /* commands only */ }
    })();
    return () => { cancelled = true; };
  }, [open, navigate]);

  // Objects and wiki topics only join the list once the user types, so the
  // default list stays short. Matching objects come first: typing "app1" is
  // almost always "take me to app1".
  const filtered = useMemo(() => {
    // Settings targets only join once the user types, like objects and docs.
    if (!q.trim()) return commands.filter((c) => c.group !== 'settings');
    const needle = q.trim().toLowerCase();
    const docs = TOPICS.map((tp): Cmd => ({
      id: `doc:${tp.slug}`, label: tp.title, group: 'docs', icon: <BookOpen className={iconCls} />, run: () => navigate(`/help/${tp.slug}`),
    }));
    const hits = (list: Cmd[]) => list
      .map((c) => ({ c, r: rank(c, needle) }))
      .filter((h) => h.r >= 0)
      .sort((a, b) => a.r - b.r || a.c.label.localeCompare(b.c.label))
      .slice(0, OBJECT_LIMIT)
      .map((h) => h.c);
    const found = objects ? [...hits(objects.domains), ...hits(objects.agents), ...hits(objects.servers)] : [];
    const rest = commands
      .map((c) => ({ c, r: rank(c, needle) }))
      .filter((h) => h.r >= 0)
      .map((h) => h.c);
    // Wiki pages are reading, not jumping: their own group, always last.
    const docHits = hits(docs);
    // Signing out is never the accidental first hit ("log" means the activity
    // log): it leads only when the query clearly asks for it.
    const signOutFirst = t('palette.signOut').toLowerCase().startsWith(needle)
      || SIGN_OUT_PREFIXES.some((p) => needle.startsWith(p) || (needle.length >= 4 && p.startsWith(needle)));
    const ordered = signOutFirst ? rest : [...rest.filter((c) => c.id !== 'sign-out'), ...rest.filter((c) => c.id === 'sign-out')];
    return [...found, ...ordered, ...docHits];
  }, [q, commands, navigate, objects, t]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setOpen((o) => !o); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => { if (open) { setQ(''); setActive(0); const t = setTimeout(() => inputRef.current?.focus(), 0); return () => clearTimeout(t); } }, [open]);
  useEffect(() => { setActive(0); }, [q]);

  // Keep the active option visible while arrowing through a scrolled list.
  useEffect(() => {
    if (open) document.getElementById(`${baseId}-opt-${active}`)?.scrollIntoView({ block: 'nearest' });
  }, [active, open, baseId]);

  // Show a "more below" cue while the list has hidden rows under its bottom edge.
  useEffect(() => {
    const el = listRef.current;
    if (!open || !el) return;
    const update = () => setMoreBelow(el.scrollTop + el.clientHeight < el.scrollHeight - 2);
    const ro = new ResizeObserver(update);
    ro.observe(el);
    el.addEventListener('scroll', update, { passive: true });
    return () => { ro.disconnect(); el.removeEventListener('scroll', update); };
  }, [open, filtered.length]);

  if (!open) return null;

  const run = (c: Cmd) => { setOpen(false); c.run(); };

  // Rows interleaved with group headings, keeping each command's index in `filtered`.
  const rows: ReactNode[] = [];
  filtered.forEach((c, i) => {
    if (i === 0 || filtered[i - 1].group !== c.group) {
      rows.push(
        <li key={`g:${c.group}:${i}`} role="presentation" className={cn('px-3 pb-1 pt-2.5 text-xs font-semibold text-fg-muted first:pt-1.5', c.group === 'docs' && i > 0 && 'mt-1.5 border-t border-border pt-3')}>
          {t(GROUP_LABEL[c.group])}
        </li>,
      );
    }
    const isActive = i === active;
    rows.push(
      <li
        key={c.id}
        id={optId(i)}
        role="option"
        aria-selected={isActive}
        onMouseMove={() => { if (!isActive) setActive(i); }}
        onClick={() => run(c)}
        className={cn(
          'flex min-h-10 cursor-pointer items-center gap-3 rounded-lg px-3 text-sm transition-colors sm:min-h-9',
          isActive ? 'bg-surface-2 text-fg shadow-[inset_2px_0_0_var(--accent)]' : 'text-fg',
        )}
      >
        <span className={cn('flex-shrink-0', isActive ? 'text-accent' : 'text-fg-muted')} aria-hidden="true">{c.icon}</span>
        <span className="min-w-0 truncate">{c.label}</span>
        {c.meta && <span className="ml-auto min-w-0 flex-shrink truncate pl-2 font-mono text-xs text-fg-muted">{c.meta}</span>}
      </li>,
    );
  });

  return createPortal(
    <div
      className="animate-fade-in fixed inset-0 z-[80] flex items-start justify-center bg-[oklch(0.15_0.01_60_/_0.5)] p-4 pt-[10vh] backdrop-blur-[2px]"
      onClick={(e) => { if (e.target === e.currentTarget) setOpen(false); }}
    >
      <div className="animate-pop-in flex max-h-[80vh] w-full max-w-lg flex-col overflow-hidden rounded-xl border border-border bg-surface shadow-pop" role="dialog" aria-modal="true" aria-label={t('palette.label')}>
        <input
          ref={inputRef}
          value={q}
          onChange={(e) => setQ(e.target.value)}
          role="combobox"
          aria-expanded="true"
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={filtered.length ? optId(active) : undefined}
          aria-label={t('palette.label')}
          onKeyDown={(e) => {
            if (e.key === 'Escape') setOpen(false);
            else if (e.key === 'Tab') e.preventDefault(); // focus stays in the dialog
            else if (e.key === 'ArrowDown') { e.preventDefault(); setActive((a) => Math.min(a + 1, filtered.length - 1)); }
            else if (e.key === 'ArrowUp') { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
            else if (e.key === 'Home' && !q) { e.preventDefault(); setActive(0); }
            else if (e.key === 'End' && !q) { e.preventDefault(); setActive(filtered.length - 1); }
            else if (e.key === 'Enter') { const c = filtered[active]; if (c) run(c); }
          }}
          placeholder={t('palette.placeholder')}
          className="w-full flex-shrink-0 border-b border-border bg-transparent px-4 py-3.5 text-base text-fg placeholder:text-fg-faint focus:outline-none sm:text-sm"
        />
        <div className="relative min-h-0 flex-1">
          <ul ref={listRef} id={listId} role="listbox" aria-label={t('palette.label')} className="h-full max-h-[min(64vh,36rem)] overflow-y-auto p-1.5">
            {filtered.length === 0
              ? <li role="presentation" className="px-3 py-2 text-sm text-fg-muted">{t('palette.noCommands')}</li>
              : rows}
          </ul>
          {moreBelow && (
            <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 bottom-0 flex h-12 items-end justify-center bg-linear-to-t from-surface via-surface/80 to-transparent pb-1.5">
              <span className="rounded-full border border-border bg-surface px-2.5 py-0.5 text-[11px] font-medium text-fg-muted shadow-card">{t('palette.more')} ↓</span>
            </div>
          )}
        </div>
        <div className="hidden flex-shrink-0 items-center gap-4 border-t border-border px-4 py-2 text-xs text-fg-muted sm:flex">
          <span className="flex items-center gap-1.5"><Kbd>↑</Kbd><Kbd>↓</Kbd>{t('palette.keySelect')}</span>
          <span className="flex items-center gap-1.5"><Kbd>↵</Kbd>{t('palette.keyRun')}</span>
          <span className="flex items-center gap-1.5"><Kbd>Esc</Kbd>{t('palette.keyClose')}</span>
        </div>
      </div>
    </div>,
    document.body,
  );
}
