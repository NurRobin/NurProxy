import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { HelpCircle, LogOut, MoreHorizontal } from 'lucide-react';
import { cn } from '../lib/cn';
import { NAV } from './nav';
import NavBadge from './NavBadge';
import { useNavBadges, type NavBadgeInfo } from './navBadges';

// The first four destinations get their own tab; the rest live behind "More".
// Six tabs do not fit 390px with German labels ("Einstellungen").
const PRIMARY = NAV.slice(0, 4);
const SECONDARY = NAV.slice(4);

// The breakpoint from which the shell shows its own desktop navigation.
const HIDE_FROM = { sm: 'sm:hidden', md: 'md:hidden', lg: 'lg:hidden' } as const;

const tabBase = 'flex min-h-14 min-w-0 flex-1 flex-col items-center justify-center gap-0.5 px-1 text-[11px] font-medium leading-tight transition-colors';
const tabIdle = 'text-fg-muted hover:text-fg';
const tabActive = 'text-accent';

/**
 * Bottom tab bar for narrow screens. Every destination stays reachable without
 * horizontal scrolling, the active one is always visible (a secondary page
 * takes over the "More" tab), and each target is at least 56px tall.
 *
 * Its height is published as --mobile-nav-h on <html> (0 while hidden), so
 * other fixed elements such as toasts can sit above it.
 */
export default function MobileNav({ onLogout, hideFrom = 'lg' }: { onLogout: () => void; hideFrom?: keyof typeof HIDE_FROM }) {
  const { t } = useTranslation();
  const { pathname } = useLocation();
  const badges = useNavBadges();
  // Problems on pages behind "More" (e.g. config drift) still show on the More
  // tab: the number of problems behind it, in the tone of the worst one.
  const behind = SECONDARY.map((n) => badges[n.to]).filter((b): b is NavBadgeInfo => !!b);
  const moreBadge: NavBadgeInfo | undefined = behind.length === 0 ? undefined : {
    count: behind.reduce((n, b) => n + (typeof b.count === 'number' ? b.count : 0), 0),
    tone: behind.some((b) => b.tone === 'danger') ? 'danger' : behind.some((b) => b.tone === 'warning') ? 'warning' : 'neutral',
    label: behind.map((b) => b.label).join(', '),
  };
  const [open, setOpen] = useState(false);
  const navRef = useRef<HTMLElement>(null);
  const sheetRef = useRef<HTMLDivElement>(null);
  const moreRef = useRef<HTMLButtonElement>(null);

  const activeSecondary = SECONDARY.find((n) => pathname.startsWith(n.to))
    ?? (pathname.startsWith('/help') ? { to: '/help', label: 'common.docs', icon: <HelpCircle className="h-5 w-5" /> } : undefined);

  // Close the sheet whenever the route changes (a link inside it was used).
  const [lastPath, setLastPath] = useState(pathname);
  if (lastPath !== pathname) {
    setLastPath(pathname);
    if (open) setOpen(false);
  }

  useLayoutEffect(() => {
    const el = navRef.current;
    const root = document.documentElement;
    if (!el) return;
    const update = () => root.style.setProperty('--mobile-nav-h', `${el.offsetHeight}px`);
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => { ro.disconnect(); root.style.setProperty('--mobile-nav-h', '0px'); };
  }, []);

  useEffect(() => {
    if (!open) return;
    sheetRef.current?.querySelector<HTMLElement>('a,button')?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { setOpen(false); moreRef.current?.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open]);

  const hide = HIDE_FROM[hideFrom];
  const sheetItem = 'flex min-h-12 w-full items-center gap-3 rounded-lg px-3 text-base font-medium transition-colors';

  return (
    <>
      {open && (
        <div className={cn('fixed inset-0 z-40', hide)}>
          <button
            type="button"
            aria-label={t('common.close')}
            tabIndex={-1}
            onClick={() => setOpen(false)}
            className="absolute inset-0 h-full w-full cursor-default bg-[oklch(0.15_0.01_60_/_0.45)]"
          />
          <div
            ref={sheetRef}
            role="dialog"
            aria-modal="true"
            aria-label={t('nav.main')}
            style={{ bottom: 'var(--mobile-nav-h, 0px)' }}
            className="animate-pop-in absolute inset-x-0 rounded-t-2xl border border-b-0 border-border bg-surface p-2 shadow-pop"
          >
            {SECONDARY.map(({ to, label, icon }) => (
              <NavLink
                key={to}
                to={to}
                className={({ isActive }) => cn(sheetItem, isActive ? 'bg-accent-soft text-accent' : 'text-fg hover:bg-surface-2')}
              >
                {icon}<span className="flex-1">{t(label)}</span><NavBadge badge={badges[to]} />
              </NavLink>
            ))}
            <NavLink
              to="/help"
              className={({ isActive }) => cn(sheetItem, isActive ? 'bg-accent-soft text-accent' : 'text-fg hover:bg-surface-2')}
            >
              <HelpCircle className="h-5 w-5" />{t('common.docs')}
            </NavLink>
            <div className="my-1 border-t border-border" />
            <button type="button" onClick={onLogout} className={cn(sheetItem, 'text-fg-muted hover:bg-surface-2 hover:text-fg')}>
              <LogOut className="h-5 w-5" />{t('common.logout')}
            </button>
          </div>
        </div>
      )}

      <nav
        ref={navRef}
        aria-label={t('nav.main')}
        className={cn('fixed inset-x-0 bottom-0 z-40 flex border-t border-border bg-bg/95 pb-[env(safe-area-inset-bottom)] backdrop-blur', hide)}
      >
        {PRIMARY.map(({ to, label, icon }) => (
          <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => cn(tabBase, isActive ? tabActive : tabIdle)}>
            {({ isActive }) => (
              <>
                <span className={cn('relative flex h-7 w-12 items-center justify-center rounded-full transition-colors', isActive && 'bg-accent-soft')}>
                  {icon}<span className="absolute right-2 top-0"><NavBadge badge={badges[to]} variant="corner" /></span>
                </span>
                <span className="max-w-full truncate">{t(label)}</span>
              </>
            )}
          </NavLink>
        ))}
        <button
          ref={moreRef}
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          aria-haspopup="dialog"
          aria-current={activeSecondary ? 'page' : undefined}
          className={cn(tabBase, activeSecondary || open ? tabActive : tabIdle)}
        >
          <span className={cn('relative flex h-7 w-12 items-center justify-center rounded-full transition-colors', (activeSecondary || open) && 'bg-accent-soft')}>
            {activeSecondary && !open ? activeSecondary.icon : <MoreHorizontal className="h-5 w-5" />}
            {!open && <span className="absolute right-2 top-0"><NavBadge badge={moreBadge} variant="corner" /></span>}
          </span>
          <span className="max-w-full truncate">{activeSecondary && !open ? t(activeSecondary.label) : t('nav.more')}</span>
        </button>
      </nav>
    </>
  );
}
