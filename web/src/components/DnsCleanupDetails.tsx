import type { MouseEvent } from 'react';
import { useTranslation } from 'react-i18next';
import type { DNSCleanup } from '../lib/api';

/**
 * A failing DNS-cleanup health line that unfolds into the records behind it:
 * which record, how often it was tried and what the provider answered. Read
 * only; the orchestrator retries on every pass by itself.
 */
export default function DnsCleanupDetails({ summary, cleanups, onProviders }: {
  summary: string;
  cleanups: DNSCleanup[];
  /** Jumps to the DNS providers section, where a refused token is fixed. */
  onProviders: (e: MouseEvent) => void;
}) {
  const { t } = useTranslation();
  return (
    <details className="min-w-0 flex-1">
      <summary className="cursor-pointer break-words underline decoration-dotted underline-offset-2">{summary}</summary>
      <ul className="mt-2 space-y-2 text-fg">
        {cleanups.map((c) => (
          <li key={`${c.kind}-${c.id}`} className="min-w-0">
            <p className="break-all">
              <span className="font-mono text-xs">{c.record_type} {c.fqdn}</span>
              <span className="text-xs text-fg-muted"> · {t('settings.cleanup.attempts', { count: c.attempts })}{c.provider ? ` · ${c.provider}` : ''}</span>
            </p>
            {c.last_error && <p className="break-words font-mono text-xs text-warning-fg">{c.last_error}</p>}
          </li>
        ))}
      </ul>
      <a href="#providers" onClick={onProviders} className="mt-2 inline-block text-sm font-medium text-accent hover:underline">{t('settings.cleanup.checkProvider')}</a>
    </details>
  );
}
