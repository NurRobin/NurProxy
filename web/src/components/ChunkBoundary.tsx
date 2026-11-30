import { Component, useEffect, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { CloudOff } from 'lucide-react';
import { Spinner } from './Button';
import { buttonClass } from './button-styles';
import { cn } from '../lib/cn';

/**
 * Suspense fallback for a lazily loaded page. Shows nothing for the first
 * 150 ms, so a chunk from the cache does not flash a spinner.
 */
export function DelayedSpinner({ className }: { className?: string }) {
  const [show, setShow] = useState(false);
  useEffect(() => {
    const id = window.setTimeout(() => setShow(true), 150);
    return () => window.clearTimeout(id);
  }, []);
  if (!show) return null;
  return (
    <div className={cn('flex items-center justify-center py-16 text-fg-muted', className)} role="status">
      <Spinner className="h-6 w-6" />
    </div>
  );
}

/** Card for a part of the dashboard whose code could not be fetched. */
export function ChunkLoadFailed({ message, onRetry, className }: { message?: string; onRetry?: () => void; className?: string }) {
  const { t } = useTranslation();
  return (
    <div role="alert" className={cn('rounded-xl border border-danger-border bg-danger-soft p-4 text-danger-fg', className)}>
      <div className="flex items-start gap-3">
        <CloudOff className="mt-0.5 h-5 w-5 flex-shrink-0" aria-hidden="true" />
        <p className="min-w-0 flex-1 font-medium">{message ?? t('chunk.failed')}</p>
        <button
          type="button"
          onClick={onRetry ?? (() => window.location.reload())}
          className={buttonClass('secondary', 'sm', 'flex-shrink-0')}
        >
          {onRetry ? t('common.retry') : t('chunk.reload')}
        </button>
      </div>
    </div>
  );
}

interface BoundaryProps { children: ReactNode; resetKey?: string; className?: string }
interface BoundaryState { failed: boolean; key?: string }

/**
 * Catches a lazy page whose chunk failed to load (typically an old tab after
 * an upgrade removed it) and offers a reload instead of a blank screen. A new
 * resetKey (the route) clears the error, so the rest of the app stays usable.
 */
export class ChunkBoundary extends Component<BoundaryProps, BoundaryState> {
  state: BoundaryState = { failed: false, key: this.props.resetKey };

  static getDerivedStateFromError(): Partial<BoundaryState> {
    return { failed: true };
  }

  static getDerivedStateFromProps(props: BoundaryProps, state: BoundaryState): Partial<BoundaryState> | null {
    if (props.resetKey !== state.key) return { failed: false, key: props.resetKey };
    return null;
  }

  render() {
    if (this.state.failed) return <ChunkLoadFailed className={cn('mx-auto my-8 max-w-xl', this.props.className)} />;
    return this.props.children;
  }
}
