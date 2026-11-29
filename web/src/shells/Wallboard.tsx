import { BrowserRouter, NavLink, useLocation } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { LayoutDashboard, LogOut } from 'lucide-react';
import { ThemeToggle } from '../lib/theme';
import { cn } from '../lib/cn';
import NotificationBell from '../components/NotificationBell';
import CommandPalette from '../components/CommandPalette';
import Wallboard from '../pages/Wallboard';
import { AppRoutes } from './appRoutes';
import { NAV } from './nav';
import NavBadge from './NavBadge';
import { useNavBadges } from './navBadges';
import { useAttentionTitle } from '../lib/attention';

const BOARD_NAV = [
  { to: '/', label: 'nav.board', icon: <LayoutDashboard className="h-5 w-5" /> },
  ...NAV.slice(1),
];

function navClass({ isActive }: { isActive: boolean }) {
  return cn(
    'inline-flex h-10 shrink-0 items-center gap-2 rounded-lg px-2.5 text-sm font-medium transition-colors',
    isActive ? 'bg-accent-soft text-accent' : 'text-fg-muted hover:bg-surface-2 hover:text-fg',
  );
}

/**
 * Glanceable status board for a spare monitor. The toolbar is a regular sticky
 * header in the document flow, so it never covers the dry-run banner or page
 * actions, and it carries the full navigation for the editing pages.
 */
export default function WallboardShell({ onLogout }: { onLogout: () => void }) {
  return (
    <BrowserRouter>
      <WallboardLayout onLogout={onLogout} />
      <CommandPalette />
    </BrowserRouter>
  );
}

function WallboardLayout({ onLogout }: { onLogout: () => void }) {
  const { t } = useTranslation();
  const { pathname } = useLocation();
  const onBoard = pathname === '/';
  const badges = useNavBadges();
  useAttentionTitle();
  return (
    <div className="min-h-[calc(100dvh-var(--banner-h))] bg-bg text-fg">
      <header className="sticky top-0 z-30 border-b border-border bg-bg/90 backdrop-blur">
        <div className="flex h-14 items-center gap-2 px-1 sm:px-6">
          <nav aria-label={t('nav.main')} className="flex min-w-0 flex-1 items-center overflow-x-auto sm:-ml-2.5 sm:gap-1">
            {BOARD_NAV.map(({ to, label, icon }) => (
              <NavLink key={to} to={to} end={to === '/'} className={navClass} title={t(label)}>
                <span className="relative flex">{icon}<NavBadge badge={badges[to]} variant="corner" /></span>
                {/* Icons alone below xl; the label still names the link for assistive tech. */}
                <span className="sr-only xl:not-sr-only">{t(label)}</span>
              </NavLink>
            ))}
          </nav>
          <div className="flex shrink-0 items-center sm:-mr-1.5 sm:gap-1">
            <NotificationBell />
            <ThemeToggle className="h-10 w-10" />
            <button
              type="button"
              onClick={onLogout}
              aria-label={t('common.logout')}
              title={t('common.logout')}
              className="inline-flex h-10 w-10 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg"
            >
              <LogOut className="h-5 w-5" />
            </button>
          </div>
        </div>
      </header>
      {/* The board uses the full width; editing pages get the same reading width as Classic. */}
      <main className={cn('px-4 py-5 sm:px-6', !onBoard && 'mx-auto max-w-6xl lg:px-8')}>
        <AppRoutes overview={<Wallboard />} />
      </main>
    </div>
  );
}
