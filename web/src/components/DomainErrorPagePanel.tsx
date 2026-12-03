import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { domainErrorPageProblem, htmlBytes, type DomainErrorPageView } from '../lib/error-page';
import Button from './Button';
import Callout from './Callout';
import { Checkbox, Field, Textarea } from './Field';
import { FieldError } from './SettingsSection';

/**
 * "Own error page" in the domain dialog's Advanced tab (AC-768.2). The draft
 * is controlled: null means the domain shows the global page, a string is the
 * domain's own page. The dialog saves it with its footer button. The preview
 * renders in a sandboxed frame without scripts and outside the dashboard's
 * origin, like the global card.
 */
export default function DomainErrorPagePanel({ view, loadError, onRetry, value, onChange, manualConfig, disabled }: {
  view: DomainErrorPageView | null;
  loadError: string;
  onRetry: () => void;
  value: string | null;
  onChange: (html: string | null) => void;
  /** The domain is served from a hand-written config, which never gets the page. */
  manualConfig: boolean;
  disabled?: boolean;
}) {
  const { t } = useTranslation();
  const [preview, setPreview] = useState(false);

  const heading = (
    <div>
      <h3 className="text-sm font-medium text-fg">{t('domainErrorPage.title')}</h3>
      <p className="mt-0.5 max-w-prose text-xs text-fg-muted">{t('domainErrorPage.description')}</p>
    </div>
  );
  if (loadError) {
    return (
      <section className="space-y-3">
        {heading}
        <Callout tone="danger">{loadError} <button type="button" className="font-medium underline" onClick={onRetry}>{t('common.retry')}</button></Callout>
      </section>
    );
  }
  if (!view) return null;

  const problem = domainErrorPageProblem(value, view.max_bytes);
  const kib = (n: number) => (n / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 });
  const problemText = problem === 'empty' ? t('settings.errorPage.empty') : problem === 'tooLarge' ? t('settings.errorPage.tooLarge', { max: kib(view.max_bytes) }) : '';
  const unsupported = view.unsupported_agents ?? [];

  return (
    <section className="space-y-3">
      {heading}
      <Checkbox
        label={t('domainErrorPage.enabled')}
        checked={value !== null}
        disabled={disabled}
        // Turning it on starts from the stored page, else from NurProxy's page.
        onChange={(e) => onChange(e.target.checked ? (view.set ? view.html ?? '' : view.default_html) : null)}
        hint={t('domainErrorPage.enabledHint')}
      />
      {value === null && view.set && <Callout tone="info">{t('domainErrorPage.removeNote')}</Callout>}
      {value !== null && (
        <>
          <Field
            label={t('settings.errorPage.html')}
            htmlFor="domain-error-page-html"
            hint={problemText ? undefined : t('settings.errorPage.htmlHint', { size: kib(htmlBytes(value)), max: kib(view.max_bytes) })}
          >
            <Textarea
              id="domain-error-page-html"
              rows={10}
              spellCheck={false}
              className="font-mono text-xs"
              value={value}
              disabled={disabled}
              aria-invalid={problem !== ''}
              aria-describedby={problem ? 'domain-error-page-html-error' : undefined}
              onChange={(e) => onChange(e.target.value)}
            />
            <FieldError id="domain-error-page-html-error">{problemText}</FieldError>
          </Field>
          {manualConfig && <Callout tone="warning">{t('domainErrorPage.manualConfig')}</Callout>}
          {unsupported.length > 0 && (
            <Callout tone="warning">{t('domainErrorPage.unsupported', { count: unsupported.length, agents: unsupported.join(', ') })}</Callout>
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
                srcDoc={value}
                className="h-72 w-full rounded-lg border border-border bg-white"
              />
            )}
          </div>
        </>
      )}
    </section>
  );
}
