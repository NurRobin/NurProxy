import { useState, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { api, ApiError, type AuthStatus } from '../lib/api';
import Button, { Spinner } from '../components/Button';
import { Field, Input, PasswordInput } from '../components/Field';
import Callout from '../components/Callout';
import BrandMark from '../components/BrandMark';
import LoadError from '../components/LoadError';
import { CommandBlock } from '../components/CommandBlock';
import { serverErrorText } from '../lib/server-errors';

interface LoginProps {
  onAuth: () => void;
}

// 'error' means the auth status could not be read at all (orchestrator down,
// proxy error). It must never fall through to the create-password form.
type Mode = 'loading' | 'error' | 'setup' | 'login';

export default function Login({ onAuth }: LoginProps) {
  const { t } = useTranslation();
  const [mode, setMode] = useState<Mode>('loading');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [statusError, setStatusError] = useState<unknown>(null);
  const [tokenRequired, setTokenRequired] = useState(false);
  const [setupToken, setSetupToken] = useState('');

  // A still-valid session (the outage was only the network) goes straight on.
  const applyStatus = useCallback((s: AuthStatus) => {
    if (s.authenticated && !s.setup_required) { onAuth(); return; }
    setTokenRequired(!!s.setup_token_required);
    setMode(s.setup_required ? 'setup' : 'login');
  }, [onAuth]);

  const loadStatus = useCallback(() => {
    setMode('loading');
    api.authStatus()
      .then(applyStatus)
      .catch((err) => { setStatusError(err); setMode('error'); });
  }, [applyStatus]);

  useEffect(() => { loadStatus(); }, [loadStatus]);

  // The unreachable card says "retrying": keep asking quietly until it answers.
  useEffect(() => {
    if (mode !== 'error') return;
    const id = setInterval(() => {
      api.authStatus().then(applyStatus).catch(() => {});
    }, 5000);
    return () => clearInterval(id);
  }, [mode, applyStatus]);

  const setupRequired = mode === 'setup';

  function submitError(err: unknown): string {
    if (err instanceof ApiError) {
      const code = (err.data as { code?: string } | undefined)?.code;
      if (code === 'setup_token_required' || code === 'setup_token_invalid') {
        // The server only now says it wants a token (e.g. the status was read
        // before a proxy was put in front): show the field.
        setTokenRequired(true);
        return t(code === 'setup_token_required' ? 'login.errTokenMissing' : 'login.errTokenWrong');
      }
      if (err.status === 401) return t('login.errWrong');
      if (err.status === 429) return t('login.errRateLimited');
      if (err.status >= 500) return t('login.errUnreachable');
      return serverErrorText(t, err, t('login.errAuth'));
    }
    // fetch rejects with a TypeError when the server cannot be reached at all.
    if (err instanceof TypeError) return t('login.errUnreachable');
    return t('login.errAuth');
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (setupRequired) {
      if (password.length < 8) { setError(t('login.errMin')); return; }
      if (password !== confirmPassword) { setError(t('login.errMismatch')); return; }
      if (tokenRequired && !setupToken.trim()) { setError(t('login.errTokenMissing')); return; }
    }
    setLoading(true);
    try {
      if (setupRequired) await api.setup(password, tokenRequired ? setupToken.trim() : undefined);
      else await api.login(password);
      onAuth();
    } catch (err) {
      setError(submitError(err));
    } finally {
      setLoading(false);
    }
  }

  if (mode === 'loading') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-bg text-fg-muted">
        <Spinner className="h-6 w-6" />
      </div>
    );
  }

  return (
    // pb-[10vh] lifts the block slightly above the geometric centre, where it
    // reads as centred; the heavy card would otherwise make it look sunk.
    <div className="flex min-h-screen items-center justify-center bg-bg px-4 py-10 pb-[10vh]">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center text-center">
          <BrandMark size={40} />
          <h1 className="mt-4 font-display text-2xl font-bold tracking-tight text-fg">
            {setupRequired ? t('login.welcome') : 'NurProxy'}
          </h1>
          {setupRequired && <p className="mt-1.5 text-sm text-fg-muted">{t('login.createSub')}</p>}
        </div>

        {mode === 'error' ? (
          <LoadError error={statusError} onRetry={loadStatus} />
        ) : (
          <form onSubmit={handleSubmit} className="rounded-xl border border-border-strong bg-surface p-6 shadow-card">
            {/* Password managers pair a password with a username; there is a
                single admin account, so this hidden field names it. */}
            <input type="text" name="username" autoComplete="username" value="admin" readOnly hidden />

            {error && (
              <div role="alert" className="mb-4">
                <Callout tone="danger">{error}</Callout>
              </div>
            )}

            <div className="space-y-4">
              {setupRequired && tokenRequired && (
                <Field label={t('login.setupToken')} htmlFor="setup-token" hint={t('login.setupTokenHint')}>
                  <Input
                    id="setup-token"
                    name="setup-token"
                    className="font-mono"
                    value={setupToken}
                    onChange={(e) => setSetupToken(e.target.value)}
                    autoComplete="one-time-code"
                    spellCheck={false}
                    placeholder="XXXX-XXXX-XXXX-XXXX"
                    autoFocus
                    required
                  />
                </Field>
              )}
              <Field
                label={setupRequired ? t('login.adminPassword') : t('login.password')}
                htmlFor="password"
                hint={setupRequired ? t('login.phMin') : undefined}
              >
                <PasswordInput
                  id="password"
                  name="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete={setupRequired ? 'new-password' : 'current-password'}
                  aria-invalid={error && error !== t('login.errTokenMissing') && error !== t('login.errTokenWrong') ? true : undefined}
                  autoFocus={!(setupRequired && tokenRequired)}
                  required
                />
              </Field>

              {setupRequired && (
                <Field label={t('login.confirmPassword')} htmlFor="confirm">
                  <PasswordInput
                    id="confirm"
                    name="confirm-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    autoComplete="new-password"
                    required
                  />
                </Field>
              )}
            </div>

            <Button type="submit" loading={loading} className="mt-6 w-full">
              {setupRequired ? t('login.createContinue') : t('login.signIn')}
            </Button>

            {setupRequired ? (
              <div className="mt-4">
                <Callout tone="warning">{t('login.noRecovery')}</Callout>
              </div>
            ) : (
              <details className="mt-4 text-sm">
                <summary className="cursor-pointer text-fg-muted underline decoration-dotted underline-offset-2 hover:text-fg">{t('login.forgot')}</summary>
                <div className="mt-2 space-y-2">
                  <p className="text-fg-muted">{t('login.forgotBody')}</p>
                  <CommandBlock
                    text={`sudo nurproxy auth reset-password --data-dir ${t('login.dataDirPlaceholder')}`}
                    label={t('login.forgotCommand')}
                    placeholders={[t('login.dataDirPlaceholder')]}
                  />
                  <p className="text-xs text-fg-muted">{t('login.dataDirHint')}</p>
                </div>
              </details>
            )}
          </form>
        )}
      </div>
    </div>
  );
}
