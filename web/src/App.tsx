import { useState, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { api, onUnauthorized } from './lib/api';
import { useUIVariant } from './lib/ui-variant-context';
import { Spinner } from './components/Button';
import { buttonClass } from './components/button-styles';
import Login from './pages/Login';
import SetupWizard from './pages/SetupWizard';
import ClassicShell from './shells/Classic';
import WorkbenchShell from './shells/Workbench';
import WallboardShell from './shells/Wallboard';
import SpreadsheetShell from './shells/Spreadsheet';
import DryRunBanner from './components/DryRunBanner';

const SHELLS = {
  classic: ClassicShell,
  workbench: WorkbenchShell,
  wallboard: WallboardShell,
  spreadsheet: SpreadsheetShell,
} as const;

type AuthState = 'loading' | 'error' | 'setup_required' | 'unauthenticated' | 'needs_setup_wizard' | 'authenticated';

function App() {
  const [authState, setAuthState] = useState<AuthState>('loading');
  const { variant } = useUIVariant();
  const { t } = useTranslation();

  const checkSetupWizard = useCallback(async () => {
    try {
      const settings = await api.getSettings();
      const setupComplete = settings.find((s) => s.key === 'setup_complete');
      setAuthState(setupComplete?.value === 'true' ? 'authenticated' : 'needs_setup_wizard');
    } catch {
      // Don't fail open into the dashboard — surface the outage and let the user retry.
      setAuthState('error');
    }
  }, []);

  const checkAuth = useCallback(async () => {
    try {
      const status = await api.authStatus();
      if (status.setup_required) setAuthState('setup_required');
      else if (status.authenticated) await checkSetupWizard();
      else setAuthState('unauthenticated');
    } catch {
      setAuthState('unauthenticated');
    }
  }, [checkSetupWizard]);

  useEffect(() => { checkAuth(); }, [checkAuth]);

  // A 401 from any non-auth API call means the session expired — drop back to
  // the login screen instead of letting every poll error out forever.
  useEffect(() => {
    onUnauthorized(() => setAuthState('unauthenticated'));
    return () => onUnauthorized(null);
  }, []);

  async function handleLogout() {
    try { await api.logout(); } catch { /* ignore */ }
    setAuthState('unauthenticated');
  }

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
        <div className="w-full max-w-sm rounded-xl border border-border bg-surface p-6 text-center shadow-card">
          <h1 className="font-display text-lg font-semibold text-fg">{t('auth.cantReachTitle')}</h1>
          <p className="mt-1 text-sm text-fg-muted">{t('auth.cantReachBody')}</p>
          <button
            onClick={() => { setAuthState('loading'); checkAuth(); }}
            className={buttonClass('primary', 'md', 'mt-5')}
          >
            {t('common.retry')}
          </button>
        </div>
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
        <Routes><Route path="*" element={<SetupWizard onComplete={() => setAuthState('authenticated')} />} /></Routes>
      </BrowserRouter>
    );
  }

  const Shell = SHELLS[variant] ?? ClassicShell;
  // The banner sits in normal flow above the shell and publishes its height as
  // --banner-h; shells size their full-height layouts to 100dvh minus that.
  return (
    <>
      <DryRunBanner />
      <Shell onLogout={handleLogout} />
    </>
  );
}

export default App;
