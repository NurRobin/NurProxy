import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api, ApiError } from '../lib/api';
import { errorPageProblem, htmlBytes, sameErrorPage, servedHtml, type ErrorPageMode, type ErrorPageSetting, type ErrorPageView } from '../lib/error-page';
import { serverErrorText } from '../lib/server-errors';
import type { Agent } from '../lib/types';
import Button from './Button';
import Callout from './Callout';
import { Checkbox, Field, Textarea } from './Field';
import SettingsSection, { FieldError, SaveFooter } from './SettingsSection';
import { useToast } from './toast-context';

function formOf(view: ErrorPageView): ErrorPageSetting {
  return { enabled: view.enabled, mode: view.mode, html: view.html ?? '' };
}

/**
 * "Error page": what visitors see instead of the proxy's bare 502, 503 or 504
 * when a domain's backend is down. The page is static HTML that agents store
 * as a file; the preview renders it in a sandboxed frame without scripts and
 * outside the dashboard's origin.
 */
export function ErrorPageSettings({ id, onDirtyChange }: { id: string; onDirtyChange: (dirty: boolean) => void }) {
  const { t } = useTranslation();
  const toast = useToast();
  const [view, setView] = useState<ErrorPageView | null>(null);
  const [form, setForm] = useState<ErrorPageSetting>({ enabled: false, mode: 'builtin', html: '' });
  const [loadError, setLoadError] = useState('');
  const [saveError, setSaveError] = useState('');
  const [saving, setSaving] = useState(false);
  const [preview, setPreview] = useState(false);
  const [unsupported, setUnsupported] = useState<string[]>([]);

  const load = useCallback(async () => {
    setLoadError('');
    try {
      const v = await api.getErrorPage();
      setView(v);
      setForm(formOf(v));
    } catch (err) {
      setLoadError(serverErrorText(t, err, t('settings.errorPage.loadFailed')));
    }
  }, [t]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    api.listAgents()
      .then((agents: Agent[]) => setUnsupported(agents.filter((a) => a.status !== 'pending' && !a.proxy_capabilities?.error_page).map((a) => a.name || a.fqdn)))
      .catch(() => setUnsupported([]));
  }, []);

  const dirty = view !== null && !sameErrorPage(form, formOf(view));
  useEffect(() => { onDirtyChange(dirty); }, [dirty, onDirtyChange]);
  useEffect(() => () => onDirtyChange(false), [onDirtyChange]);

  if (loadError) {
    return (
      <SettingsSection id={id} title={t('settings.errorPage.title')}>
        <Callout tone="danger">{loadError} <button type="button" className="font-medium underline" onClick={() => void load()}>{t('common.retry')}</button></Callout>
      </SettingsSection>
    );
  }
  if (!view) return null;

  const problem = form.enabled ? errorPageProblem(form, view.max_bytes) : '';
  const bytes = htmlBytes(form.html ?? '');
  const kib = (n: number) => (n / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 });

  const setMode = (mode: ErrorPageMode) => {
    setSaveError('');
    // Switching to an own page starts from the shipped one, not from nothing.
    setForm((prev) => ({ ...prev, mode, html: mode === 'custom' && !(prev.html ?? '').trim() ? view.default_html : prev.html }));
  };

  async function save() {
    if (!view) return;
    setSaving(true); setSaveError('');
    try {
      const v = await api.updateErrorPage(form);
      setView(v);
      setForm(formOf(v));
      toast.success(form.enabled ? t('settings.errorPage.savedOn') : t('settings.errorPage.savedOff'));
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) setSaveError(serverErrorText(t, err));
      else toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric')));
    } finally {
      setSaving(false);
    }
  }

  const problemText = problem === 'empty' ? t('settings.errorPage.empty') : problem === 'tooLarge' ? t('settings.errorPage.tooLarge', { max: kib(view.max_bytes) }) : '';

  return (
    <SettingsSection
      id={id}
      title={t('settings.errorPage.title')}
      description={t('settings.errorPage.description')}
      footer={<SaveFooter dirty={dirty} saving={saving} onSave={save} disabled={problem !== ''} />}
    >
      <Checkbox
        label={t('settings.errorPage.enabled')}
        checked={form.enabled}
        disabled={saving}
        onChange={(e) => { setSaveError(''); setForm((prev) => ({ ...prev, enabled: e.target.checked })); }}
        hint={t('settings.errorPage.enabledHint')}
      />
      <fieldset className="space-y-1" disabled={saving || !form.enabled}>
        <legend className="mb-1 text-sm font-medium text-fg">{t('settings.errorPage.which')}</legend>
        {(['builtin', 'custom'] as const).map((mode) => (
          <label key={mode} className={`flex min-h-8 items-start gap-2.5 py-1 text-sm ${form.enabled ? 'cursor-pointer text-fg' : 'cursor-not-allowed text-fg-faint'}`}>
            <input type="radio" name={`${id}-mode`} value={mode} checked={form.mode === mode} onChange={() => setMode(mode)} className="mt-0.5 h-4 w-4 flex-shrink-0" />
            <span className="min-w-0">
              {t(`settings.errorPage.mode.${mode}`)}
              <span className="mt-0.5 block text-xs text-fg-muted">{t(`settings.errorPage.mode.${mode}Hint`)}</span>
            </span>
          </label>
        ))}
      </fieldset>
      {form.enabled && form.mode === 'custom' && (
        <Field
          label={t('settings.errorPage.html')}
          htmlFor={`${id}-html`}
          hint={problemText ? undefined : t('settings.errorPage.htmlHint', { size: kib(bytes), max: kib(view.max_bytes) })}
        >
          <Textarea
            id={`${id}-html`}
            rows={12}
            spellCheck={false}
            className="font-mono text-xs"
            value={form.html ?? ''}
            disabled={saving}
            aria-invalid={problem !== ''}
            aria-describedby={problem ? `${id}-html-error` : undefined}
            onChange={(e) => { setSaveError(''); setForm((prev) => ({ ...prev, html: e.target.value })); }}
          />
          <FieldError id={`${id}-html-error`}>{problemText}</FieldError>
        </Field>
      )}
      {saveError && <div className="max-w-2xl"><Callout tone="danger">{saveError}</Callout></div>}
      {form.enabled && unsupported.length > 0 && (
        <div className="max-w-2xl">
          <Callout tone="warning">{t('settings.errorPage.unsupported', { count: unsupported.length, agents: unsupported.join(', ') })}</Callout>
        </div>
      )}
      <div className="space-y-2">
        <Button variant="secondary" size="sm" onClick={() => setPreview((p) => !p)} aria-expanded={preview}>
          {preview ? t('settings.errorPage.hidePreview') : t('settings.errorPage.showPreview')}
        </Button>
        {preview && (
          // sandbox="" grants nothing: no scripts, no same origin, no forms,
          // no navigation. The page never runs in the dashboard's origin.
          <iframe
            title={t('settings.errorPage.previewTitle')}
            sandbox=""
            referrerPolicy="no-referrer"
            srcDoc={servedHtml(form, view.default_html)}
            className="h-80 w-full max-w-3xl rounded-lg border border-border bg-white"
          />
        )}
      </div>
      <p className="max-w-prose text-xs text-fg-muted">{t('settings.errorPage.scope')}</p>
    </SettingsSection>
  );
}
