import { NavLink } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { HelpCircle, LogOut } from 'lucide-react';
import { ThemeToggle } from '../lib/theme';
import BrandMark from '../components/BrandMark';
import NotificationBell from '../components/NotificationBell';
import CommandPalette from '../components/CommandPalette';
import Overview from '../pages/Overview';
import { AppRoutes } from './appRoutes';
import MobileNav from './MobileNav';
import { NAV } from './nav';
import NavBadge from './NavBadge';
import { useNavBadges } from './navBadges';
import { useAttentionTitle } from '../lib/attention';

// Tight padding: eight German labels plus their badges have to fit the 1152px content width.
function navLinkClass({ isActive }: { isActive: boolean }) {
  return `whitespace-nowrap rounded-lg px-2 py-2 text-sm font-medium transition-colors ${
    isActive ? 'bg-accent-soft text-accent' : 'text-fg-muted hover:bg-surface-2 hover:text-fg'
  }`;
}

const iconButton = 'hidden h-9 w-9 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg lg:inline-flex';

export default function ClassicShell({ onLogout }: { onLogout: () => void }) {
  const { t } = useTranslation();
  const badges = useNavBadges();
  useAttentionTitle();
  return (
    <>
      <div className="flex min-h-[calc(100dvh-var(--banner-h))] flex-col bg-bg text-fg">
        <header className="sticky top-0 z-30 border-b border-border bg-bg/85 backdrop-blur">
          <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
            <div className="flex min-w-0 items-center gap-4">
              <span className="flex flex-shrink-0 items-center gap-2">
                <BrandMark />
                {/* The mark alone below xl leaves the room to the navigation. */}
                <span className="font-display text-lg font-bold tracking-tight text-fg lg:max-xl:sr-only">NurProxy</span>
              </span>
              <nav aria-label={t('nav.main')} className="hidden items-center gap-0.5 lg:flex">
                {NAV.map(({ to, label }) => (
                  <NavLink key={to} to={to} end={to === '/'} className={(st) => `${navLinkClass(st)} inline-flex items-center gap-1.5`}>{t(label)}<NavBadge badge={badges[to]} /></NavLink>
                ))}
              </nav>
            </div>
            {/* -mr-3 lets the last button's text, not its hover box, meet the content edge. */}
            <div className="-mr-1.5 flex items-center gap-1 lg:-mr-3">
              <NavLink to="/help" aria-label={t('common.docs')} title={t('common.docs')} className={({ isActive }) => `${iconButton} ${isActive ? 'bg-accent-soft text-accent' : ''}`}><HelpCircle className="h-5 w-5" /></NavLink>
              <NotificationBell />
              <ThemeToggle className="h-10 w-10 lg:h-9 lg:w-9" />
              <button type="button" onClick={onLogout} aria-label={t('common.logout')} title={t('common.logout')} className={iconButton}><LogOut className="h-5 w-5" /></button>
            </div>
          </div>
        </header>
        <main className="mx-auto w-full max-w-6xl flex-1 px-4 pb-24 pt-8 sm:px-6 lg:px-8 lg:pb-8">
          <AppRoutes overview={<Overview />} />
        </main>
      </div>
      <MobileNav onLogout={onLogout} hideFrom="lg" />
      <CommandPalette />
    </>
  );
}
