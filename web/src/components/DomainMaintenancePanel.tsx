import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { maintenanceFieldError } from '../lib/maintenance-draft';
import type { MaintenanceDraft } from '../lib/useDomainMaintenance';
import Button from './Button';
import Callout from './Callout';
import { Checkbox, Field, Input, Textarea } from './Field';
import { FieldError } from './SettingsSection';
import { errMessage, useToast } from './toast-context';

/**
 * Maintenance mode in the domain dialog's General tab (REQ-775). The dialog
 * holds the draft and saves it with its footer button; the panel's own button
 * applies only the maintenance settings. The preview renders in a sandboxed
 * frame without scripts and outside the dashboard's origin, like the error
 * page cards.
 */
export default function DomainMaintenancePanel({ draft, manualConfig, disabled, onSaved }: {
  draft: MaintenanceDraft;
  /** The domain is served from a hand-written config, which never gets maintenance. */
  manualConfig: boolean;
  /** The dialog is saving. */
  disabled?: boolean;
  onSaved?: () => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const [preview, setPreview] = useState(false);
  const { view, form, loadError, fieldErrors, dirty, problem, change } = draft;
  const saving = draft.saving || !!disabled;

  const heading = (
    <div>
      <h3 className="text-sm font-medium text-fg">{t('maintenance.title')}</h3>
      <p className="mt-0.5 max-w-prose text-xs text-fg-muted">{t('maintenance.description')}</p>
    </div>
  );
  if (loadError) {
    return (
      <section className="space-y-3">
        {heading}
        <Callout tone="danger">{loadError} <button type="button" className="font-medium underline" onClick={draft.retry}>{t('common.retry')}</button></Callout>
      </section>
    );
  }
  if (!view || !form) return null;

  const kib = (n: number) => (n / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 });
  const problemText: Record<string, string> = {
    untilPast: t('maintenance.untilPast'),
    pageEmpty: t('settings.errorPage.empty'),
    pageTooLarge: t('settings.errorPage.tooLarge', { max: kib(view.max_bytes) }),
  };
  const untilError = fieldErrors.until || (problem === 'untilPast' ? problemText.untilPast : '');
  const htmlError = fieldErrors.html || (problem === 'pageEmpty' || problem === 'pageTooLarge' ? problemText[problem] : '');
  const unsupported = view.unsupported_agents ?? [];

  async function save() {
    try {
      const v = await draft.save();
      if (!v) return;
      toast.success(v.active ? t('maintenance.savedOn') : t('maintenance.saved'));
      onSaved?.();
    } catch (err) {
      if (!maintenanceFieldError(err)) toast.error(errMessage(err, t('maintenance.saveFailed')));
    }
  }

  return (
    <section className="space-y-3">
      {heading}
      <Checkbox
        label={t('maintenance.enabled')}
        checked={form.enabled}
        disabled={saving}
        onChange={(e) => change({ enabled: e.target.checked })}
        hint={t('maintenance.enabledHint')}
      />
      {fieldErrors.enabled && <FieldError id="maintenance-enabled-error">{fieldErrors.enabled}</FieldError>}
      {form.enabled && (
        <Field label={t('maintenance.until')} htmlFor="maintenance-until" hint={untilError ? undefined : t('maintenance.untilHint')}>
          <Input
            id="maintenance-until"
            type="datetime-local"
            className="sm:w-64"
            value={form.until}
            disabled={saving}
            aria-invalid={untilError !== ''}
            aria-describedby={untilError ? 'maintenance-until-error' : undefined}
            onChange={(e) => change({ until: e.target.value })}
          />
          <FieldError id="maintenance-until-error">{untilError}</FieldError>
        </Field>
      )}
      <Field label={t('maintenance.allow')} htmlFor="maintenance-allow"
        hint={fieldErrors.allow ? undefined : t('maintenance.allowHint')}>
        <Textarea
          id="maintenance-allow"
          rows={3}
          spellCheck={false}
          className="font-mono text-xs"
          placeholder={'203.0.113.7\n192.168.1.0/24'}
          value={form.allow}
          disabled={saving}
          aria-invalid={!!fieldErrors.allow}
          aria-describedby={fieldErrors.allow ? 'maintenance-allow-error' : undefined}
          onChange={(e) => change({ allow: e.target.value })}
        />
        <FieldError id="maintenance-allow-error">{fieldErrors.allow}</FieldError>
      </Field>
      <Checkbox
        label={t('maintenance.ownPage')}
        checked={form.html !== null}
        disabled={saving}
        // Turning it on starts from the stored page, else from the standard one.
        onChange={(e) => change({ html: e.target.checked ? (view.page.set ? view.page.html ?? '' : view.default_html) : null })}
        hint={t('maintenance.ownPageHint')}
      />
      {form.html !== null && (
        <Field label={t('settings.errorPage.html')} htmlFor="maintenance-html" hint={htmlError ? undefined : t('settings.errorPage.htmlHint', { size: kib(new TextEncoder().encode(form.html).length), max: kib(view.max_bytes) })}>
          <Textarea
            id="maintenance-html"
            rows={8}
            spellCheck={false}
            className="font-mono text-xs"
            value={form.html}
            disabled={saving}
            aria-invalid={htmlError !== ''}
            aria-describedby={htmlError ? 'maintenance-html-error' : undefined}
            onChange={(e) => change({ html: e.target.value })}
          />
          <FieldError id="maintenance-html-error">{htmlError}</FieldError>
        </Field>
      )}
      {form.enabled && manualConfig && <Callout tone="warning">{t('maintenance.manualConfig')}</Callout>}
      {form.enabled && unsupported.length > 0 && (
        <Callout tone="warning">{t('maintenance.unsupported', { count: unsupported.length, agents: unsupported.join(', ') })}</Callout>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" onClick={() => void save()} disabled={!dirty || problem !== '' || saving} loading={draft.saving}>
          {t('maintenance.save')}
        </Button>
        <Button variant="secondary" size="sm" onClick={() => setPreview((p) => !p)} aria-expanded={preview}>
          {preview ? t('settings.errorPage.hidePreview') : t('settings.errorPage.showPreview')}
        </Button>
      </div>
      {preview && (
        // sandbox="" grants nothing: no scripts, no same origin, no forms,
        // no navigation. The page never runs in the dashboard's origin.
        <iframe
          title={t('settings.errorPage.previewTitle')}
          sandbox=""
          referrerPolicy="no-referrer"
          srcDoc={form.html ?? view.default_html}
          className="h-72 w-full rounded-lg border border-border bg-white"
        />
      )}
    </section>
  );
}
