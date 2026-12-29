import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Plus, Trash2 } from 'lucide-react';
import { api, ApiError, type APIKeyInfo } from '../lib/api';
import { formatRelativeTime } from '../lib/utils';
import { serverErrorText } from '../lib/server-errors';
import Button from './Button';
import ConfirmDialog from './ConfirmDialog';
import LoadError from './LoadError';
import SettingsSection, { FieldError } from './SettingsSection';
import { Field, Input } from './Field';
import { CommandBlock } from './CommandBlock';
import { useToast } from './toast-context';

/**
 * Settings → API keys: named Bearer keys, each shown once at creation, listed
 * with created/last used and revoked one at a time. `children` (the MCP
 * toggle) renders under the list; `onCount` tells the page whether any key
 * exists.
 */
export default function ApiKeys({ id, onCount, children }: { id: string; onCount?: (n: number) => void; children?: ReactNode }) {
  const { t } = useTranslation();
  const toast = useToast();
  const [keys, setKeys] = useState<APIKeyInfo[] | null>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState('');
  const [nameError, setNameError] = useState('');
  const [busy, setBusy] = useState(false);
  const [fresh, setFresh] = useState<{ name: string; key: string } | null>(null);
  const [revoke, setRevoke] = useState<APIKeyInfo | null>(null);

  const load = useCallback(async () => {
    try { setKeys(await api.listAPIKeys()); setLoadError(null); }
    catch (err) { setLoadError(err); }
  }, []);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => { if (keys) onCount?.(keys.length); }, [keys, onCount]);

  // Recover by itself after an outage, like the rest of the page.
  useEffect(() => {
    if (!loadError) return;
    const timer = window.setInterval(() => { void load(); }, 5000);
    return () => window.clearInterval(timer);
  }, [loadError, load]);

  async function create() {
    const n = name.trim();
    if (!n) { setNameError(t('settings.keyNameRequired')); return; }
    setBusy(true);
    try {
      const res = await api.createAPIKey(n);
      setFresh({ name: res.name, key: res.api_key });
      setCreating(false); setName(''); setNameError('');
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) setNameError(t('settings.keyNameTaken'));
      else if (err instanceof ApiError && err.status === 400) setNameError(serverErrorText(t, err));
      else toast.error(serverErrorText(t, err, t('settings.keyGenFailed')));
    } finally {
      setBusy(false);
    }
  }

  async function confirmRevoke() {
    if (!revoke) return;
    setBusy(true);
    try {
      await api.deleteAPIKey(revoke.id);
      toast.success(t('settings.keyRevokedNamed', { name: revoke.name }));
      if (fresh?.name === revoke.name) setFresh(null);
      setRevoke(null);
      await load();
    } catch (err) {
      toast.error(serverErrorText(t, err, t('settings.keyRevokeFailed')));
    } finally {
      setBusy(false);
    }
  }

  return (
    <SettingsSection
      id={id}
      title={t('settings.adminApiKey')}
      help="admin-api-key"
      action={!creating && (
        <Button variant="secondary" size="sm" className="max-sm:h-10" disabled={!!loadError} onClick={() => { setCreating(true); setFresh(null); }}>
          <Plus className="h-4 w-4" aria-hidden="true" />
          {t('settings.newKey')}
        </Button>
      )}
    >
      {creating && (
        <form
          className="flex flex-wrap items-start gap-2"
          onSubmit={(e) => { e.preventDefault(); void create(); }}
        >
          <Field label={t('settings.keyName')} htmlFor="api-key-name" className="w-full max-w-xs">
            <Input
              id="api-key-name"
              value={name}
              onChange={(e) => { setName(e.target.value); setNameError(''); }}
              onKeyDown={(e) => { if (e.key === 'Escape') { setCreating(false); setName(''); setNameError(''); } }}
              placeholder={t('settings.keyNamePlaceholder')}
              maxLength={64}
              autoComplete="off"
              autoFocus
              aria-invalid={!!nameError}
              aria-describedby={nameError ? 'api-key-name-error' : undefined}
            />
            <FieldError id="api-key-name-error">{nameError}</FieldError>
          </Field>
          <div className="flex gap-2 sm:mt-[1.625rem]">
            <Button type="submit" loading={busy} className="max-sm:h-10">{t('settings.createKey')}</Button>
            <Button type="button" variant="ghost" className="max-sm:h-10" onClick={() => { setCreating(false); setName(''); setNameError(''); }}>{t('common.cancel')}</Button>
          </div>
        </form>
      )}

      {fresh && (
        <div className="space-y-2">
          <CommandBlock text={fresh.key} label={t('settings.copyKeyNow', { name: fresh.name })} />
          <button type="button" className="text-sm font-medium text-fg-muted underline hover:text-fg" onClick={() => setFresh(null)}>{t('settings.keyDismiss')}</button>
        </div>
      )}

      {loadError ? (
        <LoadError error={loadError} onRetry={load} what={t('settings.adminApiKey')} />
      ) : keys === null ? null : keys.length === 0 ? (
        !creating && <p className="text-sm text-fg-muted">{t('settings.noKeys')}</p>
      ) : (
        <ul className="divide-y divide-border rounded-lg border border-border">
          {keys.map((k) => (
            <li key={k.id} className="flex items-center justify-between gap-3 px-4 py-2.5">
              <div className="min-w-0">
                <div className="flex min-w-0 flex-wrap items-baseline gap-x-2">
                  <span className="truncate font-medium text-fg">{k.name}</span>
                  {k.hint && <code className="font-mono text-xs text-fg-muted">{k.hint}</code>}
                </div>
                <p className="text-xs text-fg-muted">
                  {k.last_used_at
                    ? t('settings.keyMetaUsed', { created: formatRelativeTime(k.created_at), used: formatRelativeTime(k.last_used_at) })
                    : t('settings.keyMetaUnused', { created: formatRelativeTime(k.created_at) })}
                </p>
              </div>
              <Button variant="danger-ghost" size="sm" className="flex-shrink-0 max-sm:h-10" onClick={() => setRevoke(k)} title={t('settings.revoke')}>
                <Trash2 className="h-4 w-4" aria-hidden="true" />
                <span className="max-sm:sr-only">{t('settings.revoke')}</span>
              </Button>
            </li>
          ))}
        </ul>
      )}

      {children}

      <ConfirmDialog
        open={revoke !== null}
        onClose={() => setRevoke(null)}
        onConfirm={confirmRevoke}
        title={t('settings.revokeKeyTitle', { name: revoke?.name ?? '' })}
        message={t('settings.revokeKeyMsg')}
        confirmLabel={t('settings.revoke')}
        loading={busy}
        danger
      />
    </SettingsSection>
  );
}
