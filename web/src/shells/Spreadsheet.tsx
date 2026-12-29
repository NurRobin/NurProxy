import { NavLink } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { HelpCircle, LogOut } from 'lucide-react';
import { ThemeToggle } from '../lib/theme';
import BrandMark from '../components/BrandMark';
import NotificationBell from '../components/NotificationBell';
import CommandPalette from '../components/CommandPalette';
import SpreadsheetOverview from '../pages/SpreadsheetOverview';
import { AppRoutes } from './appRoutes';
import MobileNav from './MobileNav';
import { NAV } from './nav';
import NavBadge from './NavBadge';
import { useNavBadges } from './navBadges';
import { useAttentionTitle } from '../lib/attention';

function navLinkClass({ isActive }: { isActive: boolean }) {
  return `whitespace-nowrap rounded-md px-2 py-1.5 text-sm font-medium transition-colors ${
    isActive ? 'bg-accent-soft text-accent' : 'text-fg-muted hover:bg-surface-2 hover:text-fg'
  }`;
}

const iconButton = 'hidden h-9 w-9 items-center justify-center rounded-md text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg lg:inline-flex';

/** Dense, table-first shell for power users. Overview is a sortable grid. */
export default function SpreadsheetShell({ onLogout }: { onLogout: () => void }) {
  const { t } = useTranslation();
  const badges = useNavBadges();
  useAttentionTitle();
  return (
    <>
      <div className="flex min-h-[calc(100dvh-var(--banner-h))] flex-col bg-bg text-fg">
        <header className="sticky top-0 z-30 border-b border-border bg-bg/85 backdrop-blur">
          <div className="mx-auto flex h-12 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6">
            <div className="flex min-w-0 items-center gap-4">
              <span className="flex flex-shrink-0 items-center gap-2"><BrandMark size={22} /><span className="font-display text-base font-bold tracking-tight lg:max-xl:sr-only">NurProxy</span></span>
              <nav aria-label={t('nav.main')} className="hidden items-center gap-0.5 lg:flex">
                {NAV.map(({ to, label }) => <NavLink key={to} to={to} end={to === '/'} className={(st) => `${navLinkClass(st)} inline-flex items-center gap-1.5`}>{t(label)}<NavBadge badge={badges[to]} /></NavLink>)}
              </nav>
            </div>
            <div className="-mr-1.5 flex items-center gap-1 lg:-mr-2.5">
              <NavLink to="/help" aria-label={t('common.docs')} title={t('common.docs')} className={({ isActive }) => `${iconButton} ${isActive ? 'bg-accent-soft text-accent' : ''}`}><HelpCircle className="h-5 w-5" /></NavLink>
              <NotificationBell />
              <ThemeToggle className="h-10 w-10 lg:h-9 lg:w-9" />
              <button type="button" onClick={onLogout} aria-label={t('common.logout')} title={t('common.logout')} className={iconButton}><LogOut className="h-5 w-5" /></button>
            </div>
          </div>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 pb-24 pt-6 sm:px-6 lg:pb-6">
          <AppRoutes overview={<SpreadsheetOverview />} />
        </main>
      </div>
      <MobileNav onLogout={onLogout} hideFrom="lg" />
      <CommandPalette />
    </>
  );
}
