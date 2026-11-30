import { useTranslation } from 'react-i18next';
import { CloudOff, ServerCrash } from 'lucide-react';
import { ApiError } from '../lib/api';
import { errMessage } from './toast-context';
import { buttonClass } from './button-styles';
import { cn } from '../lib/cn';

/**
 * A failed load is one of two things for an operator: the orchestrator cannot
 * be reached (network, or a proxy in front answering 502/504), or it answered
 * with an error (5xx, 4xx) and its text says why. Only the first means "check
 * that it runs".
 */
function classify(error: unknown): { network: boolean; detail: string } {
  if (error instanceof ApiError) {
    if (error.status === 502 || error.status === 504) return { network: true, detail: '' };
    return { network: false, detail: errMessage(error, '') || `HTTP ${error.status}` };
  }
  // fetch() rejects with a TypeError when the request never got an answer.
  return { network: true, detail: '' };
}

/**
 * Error card for a page or panel whose data could not be loaded.
 * `what` names the data ("Settings"); without it the text stays generic.
 */
export default function LoadError({ error, onRetry, what, className }: { error: unknown; onRetry: () => void; what?: string; className?: string }) {
  const { t } = useTranslation();
  const { network, detail } = classify(error);
  const Icon = network ? CloudOff : ServerCrash;
  return (
    <div role="alert" className={cn('rounded-xl border border-danger-border bg-danger-soft p-4 text-danger-fg', className)}>
      <div className="flex items-start gap-3">
        <Icon className="mt-0.5 h-5 w-5 flex-shrink-0" aria-hidden="true" />
        <div className="min-w-0 flex-1">
          <p className="font-medium">
            {network ? t('loadError.unreachable') : what ? t('loadError.failedWhat', { what }) : t('loadError.failed')}
          </p>
          {!network && detail && <p className="mt-0.5 break-words text-sm">{detail}</p>}
        </div>
        <button type="button" onClick={onRetry} className={buttonClass('secondary', 'sm', 'flex-shrink-0')}>{t('common.retry')}</button>
      </div>
    </div>
  );
}

/** Inline variant for a status line that adds its own "retrying": the cause only. */
export function LoadErrorText({ error }: { error: unknown }) {
  const { t } = useTranslation();
  const { network, detail } = classify(error);
  return <>{network ? t('attention.unreachable') : t('loadError.serverSaid', { detail })}</>;
}
