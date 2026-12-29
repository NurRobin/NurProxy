import { Routes, Route, Navigate, Link, useLocation } from 'react-router-dom';
import { lazy, Suspense, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ChunkBoundary, DelayedSpinner } from '../components/ChunkBoundary';
import { buttonClass } from '../components/button-styles';

// Each page is its own chunk, loaded on first visit. The overview comes with
// the shell, so the landing page needs no second round trip.
const Agents = lazy(() => import('../pages/Agents'));
const Servers = lazy(() => import('../pages/Servers'));
const Domains = lazy(() => import('../pages/Domains'));
const Certificates = lazy(() => import('../pages/Certificates'));
const Config = lazy(() => import('../pages/Config'));
const Activity = lazy(() => import('../pages/Activity'));
const Settings = lazy(() => import('../pages/Settings'));
const Help = lazy(() => import('../pages/Help'));

export function AppRoutes({ overview }: { overview: ReactNode }) {
  const { pathname } = useLocation();
  return (
    <ChunkBoundary resetKey={pathname}>
      <Suspense fallback={<DelayedSpinner />}>
        <PageRoutes overview={overview} />
      </Suspense>
    </ChunkBoundary>
  );
}

function PageRoutes({ overview }: { overview: ReactNode }) {
  return (
    <Routes>
      <Route path="/" element={overview} />
      <Route path="/agents" element={<Agents />} />
      <Route path="/servers" element={<Servers />} />
      <Route path="/domains" element={<Domains />} />
      <Route path="/certificates" element={<Certificates />} />
      <Route path="/config" element={<Config />} />
      <Route path="/activity" element={<Activity />} />
      <Route path="/settings" element={<Settings />} />
      <Route path="/help" element={<Help />} />
      <Route path="/help/:slug" element={<Help />} />
      <Route path="/login" element={<Navigate to="/" replace />} />
      <Route path="*" element={<NotFound />} />
    </Routes>
  );
}

/** An unknown address says so instead of quietly showing the Overview. */
function NotFound() {
  const { t } = useTranslation();
  const { pathname } = useLocation();
  return (
    <div className="mx-auto max-w-md rounded-xl border border-border bg-surface p-6 text-center shadow-card">
      <h1 className="font-display text-lg font-semibold text-fg">{t('notFound.title')}</h1>
      <p className="mt-1 break-all font-mono text-sm text-fg-muted">{pathname}</p>
      <Link to="/" className={buttonClass('primary', 'md', 'mt-5')}>{t('notFound.home')}</Link>
    </div>
  );
}
