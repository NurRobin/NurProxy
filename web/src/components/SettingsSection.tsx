import type { ReactNode } from 'react';
import HelpTip from './HelpTip';

interface SettingsSectionProps {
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
export default function SettingsSection({ title, help, description, action, footer, children }: SettingsSectionProps) {
  return (
    <section className="rounded-xl border border-border bg-surface p-4 shadow-card sm:p-6">
      <div className="flex items-center justify-between gap-4">
        <h2 className="flex min-w-0 items-center gap-1.5 text-lg font-semibold text-fg">{title}{help && <HelpTip term={help} />}</h2>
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
