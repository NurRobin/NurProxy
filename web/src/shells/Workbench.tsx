import { useCallback, useState } from 'react';
import { BrowserRouter, NavLink } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { HelpCircle, LogOut } from 'lucide-react';
import { api } from '../lib/api';
import { usePolling } from '../lib/usePolling';
import { ThemeToggle } from '../lib/theme';
import { agentHealth } from '../lib/status';
import BrandMark from '../components/BrandMark';
import NotificationBell from '../components/NotificationBell';
import CommandPalette from '../components/CommandPalette';
import Topology from '../pages/Topology';
import { AppRoutes } from './appRoutes';
import MobileNav from './MobileNav';
import { NAV } from './nav';

interface Attention { count: number; tone: 'warning' | 'danger'; label: string }

// Nav badges only flag things that need a look (agents not online, domains in
// error). Plain totals repeat what every page already shows.
function useAttention() {
  const { t } = useTranslation();
  const [badges, setBadges] = useState<Record<string, Attention>>({});
  const load = useCallback(async () => {
    try {
      const [a, d] = await Promise.all([api.listAgents(), api.listDomains()]);
      const next: Record<string, Attention> = {};
      const agentIssues = a.filter((x) => agentHealth(x) !== 'online').length;
      const agentErrors = a.filter((x) => x.status === 'error').length;
      if (agentIssues > 0) {
        next['/agents'] = { count: agentIssues, tone: agentErrors > 0 ? 'danger' : 'warning', label: t('overview.attention', { count: agentIssues }) };
      }
      const domainErrors = d.filter((x) => x.status === 'error').length;
      if (domainErrors > 0) {
        next['/domains'] = { count: domainErrors, tone: 'danger', label: t('counts.errors', { count: domainErrors }) };
      }
      setBadges(next);
    } catch (e) {
      // Non-critical (nav badges); don't toast every 30s, but don't swallow silently.
      console.warn('nav badge refresh failed', e);
    }
  }, [t]);
  usePolling(load, 30000);
  return badges;
}

function railClass({ isActive }: { isActive: boolean }) {
  return `flex min-h-9 w-full items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
    isActive ? 'bg-accent-soft text-accent' : 'text-fg-muted hover:bg-surface-2 hover:text-fg'
  }`;
}

const BADGE_TONE = {
  warning: 'bg-warning-soft text-warning-fg',
  danger: 'bg-danger-soft text-danger-fg',
} as const;

export default function WorkbenchShell({ onLogout }: { onLogout: () => void }) {
  const badges = useAttention();
  const { t } = useTranslation();
  return (
    <BrowserRouter>
      {/* Below md the document scrolls as usual. From md up the shell fills the
          space under the dry-run banner exactly and only the content column
          scrolls, so the sidebar (and Logout at its foot) always fits. */}
      <div className="flex min-h-[calc(100dvh-var(--banner-h))] bg-bg text-fg md:h-[calc(100dvh-var(--banner-h))]">
        <aside className="hidden h-full w-60 shrink-0 flex-col border-r border-border bg-surface md:flex">
          {/* px-6 puts the logo on the same 24px line as the nav icons below. */}
          <div className="flex h-16 shrink-0 items-center gap-1.5 px-6">
            <BrandMark />
            <span className="font-display text-lg font-bold tracking-tight text-fg">NurProxy</span>
          </div>
          <nav aria-label={t('nav.main')} className="min-h-0 flex-1 space-y-0.5 overflow-y-auto px-3 py-2">
            {NAV.map(({ to, label, icon }) => {
              const badge = badges[to];
              return (
                <NavLink key={to} to={to} end={to === '/'} className={railClass}>
                  {icon}
                  <span className="flex-1">{t(label)}</span>
                  {badge && (
                    <span title={badge.label} className={`min-w-6 rounded-full px-1.5 py-0.5 text-center text-xs font-semibold tabular-nums ${BADGE_TONE[badge.tone]}`}>
                      {badge.count}
                      <span className="sr-only"> {badge.label}</span>
                    </span>
                  )}
                </NavLink>
              );
            })}
          </nav>
          <div className="shrink-0 space-y-0.5 border-t border-border px-3 py-3">
            <NavLink to="/help" className={railClass}>
              <HelpCircle className="h-5 w-5" />
              <span className="flex-1">{t('common.docs')}</span>
            </NavLink>
            <button type="button" onClick={onLogout} className={railClass({ isActive: false })}>
              <LogOut className="h-5 w-5" />
              <span className="flex-1 text-left">{t('common.logout')}</span>
            </button>
            {/* pl-1 centres the 20px icons inside 36px buttons on the rail's icon column. */}
            <div className="flex items-center gap-1 pl-1 pt-1">
              <NotificationBell />
              <ThemeToggle />
            </div>
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col md:overflow-y-auto">
          <header className="sticky top-0 z-30 border-b border-border bg-bg/85 backdrop-blur md:hidden">
            <div className="flex h-14 items-center justify-between px-4">
              <span className="flex items-center gap-2"><BrandMark /><span className="font-display text-lg font-bold text-fg">NurProxy</span></span>
              <div className="-mr-1.5 flex items-center gap-1"><NotificationBell /><ThemeToggle className="h-10 w-10" /></div>
            </div>
          </header>
          <main className="min-w-0 flex-1 px-4 pb-24 pt-6 sm:px-6 md:pb-6 lg:px-8">
            <div className="w-full max-w-6xl">
              <AppRoutes overview={<Topology />} />
            </div>
          </main>
        </div>
      </div>
      <MobileNav onLogout={onLogout} hideFrom="md" />
      <CommandPalette />
    </BrowserRouter>
  );
}
