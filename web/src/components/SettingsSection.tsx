import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import HelpTip from './HelpTip';
import Button from './Button';

interface SettingsSectionProps {
  /** Anchor for deep links (/settings#tls) and the section nav. */
  id?: string;
  title: string;
  /** Slug in the wiki glossary the title links to. */
  help?: string;
  description?: ReactNode;
  /** Header action, e.g. an "Add …" button. */
  action?: ReactNode;
  /**
   * Bottom action row of the card. Sections that hold server settings put their
   * Save button here, so one button visibly covers every field in the card.
   */
  footer?: ReactNode;
  children?: ReactNode;
}

/**
 * One card on the settings page. Title, description and body keep fixed gaps
 * (4px title → description, 16px between body blocks) so every section, also
 * the ones rendered by other components, is built the same way.
 */
export default function SettingsSection({ id, title, help, description, action, footer, children }: SettingsSectionProps) {
  const headingId = id ? `${id}-title` : undefined;
  return (
    <section id={id} aria-labelledby={headingId} className="scroll-mt-20 rounded-xl border border-border bg-surface p-4 shadow-card sm:p-6">
      <div className="flex items-center justify-between gap-4">
        <h2 id={headingId} className="flex min-w-0 items-center gap-1.5 text-lg font-semibold text-fg">{title}{help && <HelpTip term={help} />}</h2>
        {action && <div className="flex-shrink-0">{action}</div>}
      </div>
      {description && <p className="mt-1 max-w-prose text-sm text-fg-muted">{description}</p>}
      {children && <div className="mt-4 space-y-4">{children}</div>}
      {footer && (
        <div className="-mx-4 -mb-4 mt-6 flex flex-wrap items-center justify-end gap-x-4 gap-y-2 rounded-b-xl border-t border-border bg-surface-2/50 px-4 py-3 sm:-mx-6 sm:-mb-6 sm:px-6">
          {footer}
        </div>
      )}
    </section>
  );
}

/**
 * Footer of a section that holds server settings: marks unsaved changes next
 * to the Save button. A clean section shows only the (disabled) button.
 */
export function SaveFooter({ dirty, saving, onSave, disabled }: { dirty: boolean; saving: boolean; onSave: () => void; disabled?: boolean }) {
  const { t } = useTranslation();
  return (
    <>
      <span className="inline-flex items-center gap-1.5 text-xs text-warning-fg" aria-live="polite">
        {dirty && <span className="h-1.5 w-1.5 rounded-full bg-warning" aria-hidden="true" />}
        {dirty && t('settings.unsaved')}
      </span>
      <Button onClick={onSave} loading={saving} disabled={!dirty || disabled} className="max-sm:h-10">{t('common.save')}</Button>
    </>
  );
}

/** A validation message under a settings field, announced to screen readers. */
export function FieldError({ id, children }: { id?: string; children?: ReactNode }) {
  if (!children) return null;
  return <p id={id} role="alert" className="mt-1.5 text-xs text-danger-fg">{children}</p>;
}
