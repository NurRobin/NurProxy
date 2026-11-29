import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { BookOpen, HelpCircle, Palette, Plus, SunMoon } from 'lucide-react';
import { useTheme } from '../lib/theme-context';
import { useUIVariant, UI_VARIANTS } from '../lib/ui-variant-context';
import { NAV } from '../shells/nav';
import { TOPICS } from '../lib/wiki';
import { cn } from '../lib/cn';

type Group = 'navigation' | 'actions' | 'appearance' | 'docs';
interface Cmd { id: string; label: string; group: Group; icon: ReactNode; run: () => void }

const GROUP_LABEL: Record<Group, string> = {
  navigation: 'palette.groupNavigation',
  actions: 'palette.groupActions',
  appearance: 'palette.groupAppearance',
  docs: 'palette.groupDocs',
};

const iconCls = 'h-4 w-4';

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
  const optId = (i: number) => `${baseId}-opt-${i}`;

  const commands = useMemo<Cmd[]>(() => [
    // Navigation comes from the same definition the shells render, so nothing goes missing.
    ...NAV.map((n): Cmd => ({
      id: `go:${n.to}`, label: t(n.label), group: 'navigation',
      icon: <span className="[&>svg]:h-4 [&>svg]:w-4">{n.icon}</span>, run: () => navigate(n.to),
    })),
    { id: 'go:/help', label: t('common.docs'), group: 'navigation', icon: <HelpCircle className={iconCls} />, run: () => navigate('/help') },
    // Domains opens its create dialog for ?new=1.
    { id: 'new-domain', label: t('palette.newDomain'), group: 'actions', icon: <Plus className={iconCls} />, run: () => navigate('/domains?new=1') },
    { id: 'theme', label: t('palette.toggleTheme'), group: 'appearance', icon: <SunMoon className={iconCls} />, run: toggleTheme },
    ...UI_VARIANTS.filter((v) => v.id !== variant).map((v): Cmd => ({
      id: `variant:${v.id}`, label: t('palette.switchTo', { name: t(`appearanceVariants.${v.id}.name`) }), group: 'appearance',
      icon: <Palette className={iconCls} />, run: () => setVariant(v.id),
    })),
  ], [navigate, t, toggleTheme, setVariant, variant]);

  // Wiki topics only join the list once the user types, so the default list stays short.
  const filtered = useMemo(() => {
    if (!q.trim()) return commands;
    const needle = q.trim().toLowerCase();
    const docs = TOPICS.map((tp): Cmd => ({
      id: `doc:${tp.slug}`, label: tp.title, group: 'docs', icon: <BookOpen className={iconCls} />, run: () => navigate(`/help/${tp.slug}`),
    }));
    return [...commands, ...docs].filter((c) => c.label.toLowerCase().includes(needle));
  }, [q, commands, navigate]);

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
        <li key={`g:${c.group}`} role="presentation" className="px-3 pb-1 pt-2.5 text-xs font-semibold text-fg-muted first:pt-1.5">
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
