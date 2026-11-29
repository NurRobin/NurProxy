import { BrowserRouter, NavLink } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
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

function navLinkClass({ isActive }: { isActive: boolean }) {
  return `rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
    isActive ? 'bg-accent-soft text-accent' : 'text-fg-muted hover:bg-surface-2 hover:text-fg'
  }`;
}

export default function ClassicShell({ onLogout }: { onLogout: () => void }) {
  const { t } = useTranslation();
  const badges = useNavBadges();
  useAttentionTitle();
  return (
    <BrowserRouter>
      <div className="flex min-h-[calc(100dvh-var(--banner-h))] flex-col bg-bg text-fg">
        <header className="sticky top-0 z-30 border-b border-border bg-bg/85 backdrop-blur">
          <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
            <div className="flex min-w-0 items-center gap-6">
              <span className="flex items-center gap-2">
                <BrandMark />
                <span className="font-display text-lg font-bold tracking-tight text-fg">NurProxy</span>
              </span>
              <nav aria-label={t('nav.main')} className="hidden items-center gap-1 lg:flex">
                {NAV.map(({ to, label }) => (
                  <NavLink key={to} to={to} end={to === '/'} className={(st) => `${navLinkClass(st)} inline-flex items-center gap-1.5`}>{t(label)}<NavBadge badge={badges[to]} /></NavLink>
                ))}
              </nav>
            </div>
            {/* -mr-3 lets the last button's text, not its hover box, meet the content edge. */}
            <div className="-mr-1.5 flex items-center gap-1 lg:-mr-3">
              <NavLink to="/help" className={(s) => `${navLinkClass(s)} hidden lg:inline-flex`}>{t('common.docs')}</NavLink>
              <NotificationBell />
              <ThemeToggle className="h-10 w-10 lg:h-9 lg:w-9" />
              <button onClick={onLogout} className="hidden rounded-lg px-3 py-2 text-sm font-medium text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg lg:inline-flex">{t('common.logout')}</button>
            </div>
          </div>
        </header>
        <main className="mx-auto w-full max-w-6xl flex-1 px-4 pb-24 pt-8 sm:px-6 lg:px-8 lg:pb-8">
          <AppRoutes overview={<Overview />} />
        </main>
      </div>
      <MobileNav onLogout={onLogout} hideFrom="lg" />
      <CommandPalette />
    </BrowserRouter>
  );
}
