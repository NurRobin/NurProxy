import { useState, useEffect, useCallback, createContext, useContext, lazy, Suspense } from 'react';
import { useTranslation } from 'react-i18next';
import { BrowserRouter, Routes, Route, RouterProvider, createBrowserRouter } from 'react-router-dom';
import { api, onUnauthorized } from './lib/api';
import { useUIVariant } from './lib/ui-variant-context';
import { Spinner } from './components/Button';
import LoadError from './components/LoadError';
import Login from './pages/Login';
import { ChunkBoundary, DelayedSpinner } from './components/ChunkBoundary';
import DryRunBanner from './components/DryRunBanner';
import { UnsavedGuardProvider } from './lib/useUnsavedGuard';
import { flushPendingDeletes } from './lib/undo';

// Only the chosen layout is downloaded; the other three load when picked.
const SetupWizard = lazy(() => import('./pages/SetupWizard'));
const ClassicShell = lazy(() => import('./shells/Classic'));
const SHELLS = {
  classic: ClassicShell,
  workbench: lazy(() => import('./shells/Workbench')),
  wallboard: lazy(() => import('./shells/Wallboard')),
  spreadsheet: lazy(() => import('./shells/Spreadsheet')),
} as const;

/** Full-screen loading state while a shell or the setup wizard downloads. */
function ScreenFallback() {
  return <DelayedSpinner className="min-h-screen bg-bg py-0" />;
}

// Logout reaches the shell through context, so the router (created once per
// sign-in) never has to be rebuilt when the callback changes.
const LogoutContext = createContext<() => void>(() => {});

/** The shell for the chosen layout, with the unsaved-changes guard around it. */
function ShellRoot() {
  const { variant } = useUIVariant();
  const onLogout = useContext(LogoutContext);
  const Shell = SHELLS[variant] ?? ClassicShell;
  return (
    <UnsavedGuardProvider>
      <ChunkBoundary resetKey={variant}>
        <Suspense fallback={<ScreenFallback />}>
          <Shell onLogout={onLogout} />
        </Suspense>
      </ChunkBoundary>
    </UnsavedGuardProvider>
  );
}

/**
 * The signed-in app runs on a data router, because only a data router can
 * hold back back/forward and programmatic navigation (useBlocker) while a page
 * has unsaved edits. Each shell renders its pages as descendant <Routes>.
 * Login and the setup wizard keep their plain BrowserRouter.
 */
function AuthenticatedApp({ onLogout }: { onLogout: () => void }) {
  const [router] = useState(() => createBrowserRouter([{ path: '*', element: <ShellRoot /> }]));
  return (
    <LogoutContext.Provider value={onLogout}>
      <RouterProvider router={router} />
    </LogoutContext.Provider>
  );
}

type AuthState = 'loading' | 'error' | 'setup_required' | 'unauthenticated' | 'needs_setup_wizard' | 'authenticated';

function App() {
  const [authState, setAuthState] = useState<AuthState>('loading');
  const [loadError, setLoadError] = useState<unknown>(null);
  const { t } = useTranslation();

  const checkSetupWizard = useCallback(async () => {
    try {
      const settings = await api.getSettings();
      const setupComplete = settings.find((s) => s.key === 'setup_complete');
      setAuthState(setupComplete?.value === 'true' ? 'authenticated' : 'needs_setup_wizard');
    } catch (err) {
      // Don't fail open into the dashboard — surface the outage and let the user retry.
      setLoadError(err);
      setAuthState('error');
    }
  }, []);

  const checkAuth = useCallback(async () => {
    try {
      const status = await api.authStatus();
      if (status.setup_required) setAuthState('setup_required');
      else if (status.authenticated) await checkSetupWizard();
      else setAuthState('unauthenticated');
    } catch (err) {
      // Unreachable is not signed out: a reload during an outage must come
      // back to the dashboard once the orchestrator answers again.
      setLoadError(err);
      setAuthState('error');
    }
  }, [checkSetupWizard]);

  useEffect(() => { checkAuth(); }, [checkAuth]);

  // The error card says "retrying": keep asking quietly until it answers.
  useEffect(() => {
    if (authState !== 'error') return;
    const id = window.setInterval(() => { void checkAuth(); }, 5000);
    return () => window.clearInterval(id);
  }, [authState, checkAuth]);

  // A 401 from any non-auth API call means the session expired — drop back to
  // the login screen instead of letting every poll error out forever.
  useEffect(() => {
    onUnauthorized(() => setAuthState('unauthenticated'));
    return () => onUnauthorized(null);
  }, []);

  const handleLogout = useCallback(async () => {
    // "Deleted" was already said: send what still waits in its undo window while the session is valid.
    flushPendingDeletes();
    try { await api.logout(); } catch { /* ignore */ }
    setAuthState('unauthenticated');
  }, []);

  if (authState === 'loading') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-bg text-fg-muted">
        <Spinner className="h-6 w-6" />
      </div>
    );
  }

  if (authState === 'error') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-bg px-4">
        {/* A network failure and a server error (e.g. 500 "database is locked") read differently. */}
        <LoadError
          className="w-full max-w-md"
          error={loadError}
          what={t('loadError.dashboard')}
          onRetry={() => { setAuthState('loading'); checkAuth(); }}
        />
      </div>
    );
  }

  if (authState === 'setup_required' || authState === 'unauthenticated') {
    return (
      <BrowserRouter>
        <Routes><Route path="*" element={<Login onAuth={() => checkSetupWizard()} />} /></Routes>
      </BrowserRouter>
    );
  }

  if (authState === 'needs_setup_wizard') {
    return (
      <BrowserRouter>
        <ChunkBoundary>
          <Suspense fallback={<ScreenFallback />}>
            <Routes><Route path="*" element={<SetupWizard onComplete={() => setAuthState('authenticated')} />} /></Routes>
          </Suspense>
        </ChunkBoundary>
      </BrowserRouter>
    );
  }

  // The banner sits in normal flow above the shell and publishes its height as
  // --banner-h; shells size their full-height layouts to 100dvh minus that.
  return (
    <>
      <DryRunBanner />
      <AuthenticatedApp onLogout={handleLogout} />
    </>
  );
}

export default App;
