import { useCallback, useMemo, useRef, useState, type ReactNode } from 'react';
import { TriangleAlert, CircleCheck, Info, X, type LucideIcon } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { ToastContext, ToastHistoryContext, type ToastVariant, type ToastRecord, type ToastAction, type ToastOptions } from './toast-context';

interface Toast {
  id: number;
  message: string;
  variant: ToastVariant;
  action?: ToastAction;
  duration: number;
}

const HISTORY_CAP = 50;

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [history, setHistory] = useState<ToastRecord[]>([]);
  const [unseen, setUnseen] = useState(0);
  const counter = useRef(0);
  // Currently visible toasts keyed by variant+message, so repeated identical
  // failures (e.g. the same poll erroring every cycle) don't stack up.
  const activeKeys = useRef(new Map<string, number>());

  const remove = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
    for (const [key, toastId] of activeKeys.current) {
      if (toastId === id) activeKeys.current.delete(key);
    }
  }, []);

  const push = useCallback((message: string, variant: ToastVariant = 'info', opts?: ToastOptions) => {
    // Empty messages mark errors handled elsewhere (see errMessage) — drop them.
    if (!message) return;
    const id = counter.current + 1;
    // A toast with an action (Undo) is never folded into an identical one: its action would be lost.
    const key = opts?.action ? `action:${id}` : `${variant}:${message}`;
    if (activeKeys.current.has(key)) return;
    counter.current = id;
    activeKeys.current.set(key, id);
    const duration = opts?.duration ?? (variant === 'error' ? 7000 : 4000);
    setToasts((prev) => [...prev, { id, message, variant, action: opts?.action, duration }]);
    setHistory((prev) => [{ id, message, variant, at: new Date().toISOString() }, ...prev].slice(0, HISTORY_CAP));
    if (variant === 'error') setUnseen((n) => n + 1);
    window.setTimeout(() => remove(id), duration);
  }, [remove]);

  const error = useCallback((message: string) => push(message, 'error'), [push]);
  const success = useCallback((message: string) => push(message, 'success'), [push]);
  const markSeen = useCallback(() => setUnseen(0), []);
  const clearHistory = useCallback(() => { setHistory([]); setUnseen(0); }, []);

  // The actions value must keep its identity between renders: pages put `toast`
  // into useCallback deps of their fetchers, and usePolling refetches whenever
  // the fetcher changes. A fresh object per render (or one that included the
  // history) made every toast trigger an immediate reload, so an undoable
  // delete reappeared at once.
  const actions = useMemo(() => ({ push, error, success }), [push, error, success]);
  const historyValue = useMemo(
    () => ({ history, unseen, markSeen, clearHistory }),
    [history, unseen, markSeen, clearHistory],
  );

  return (
    <ToastContext.Provider value={actions}>
      <ToastHistoryContext.Provider value={historyValue}>
      {children}
      {/* Lifted above the mobile bottom nav, which publishes its height as --mobile-nav-h. */}
      <div className="pointer-events-none fixed bottom-[calc(1rem+var(--mobile-nav-h,0px))] right-4 left-4 z-[100] ml-auto flex max-w-sm flex-col gap-2 sm:left-auto sm:w-full">
        {toasts.map((t) => (
          <ToastItem key={t.id} toast={t} onClose={() => remove(t.id)} />
        ))}
      </div>
      </ToastHistoryContext.Provider>
    </ToastContext.Provider>
  );
}

const styles: Record<ToastVariant, { box: string; Icon: LucideIcon }> = {
  error: { box: 'border-danger/40 bg-danger-soft text-danger-fg', Icon: TriangleAlert },
  success: { box: 'border-success/40 bg-success-soft text-success-fg', Icon: CircleCheck },
  info: { box: 'border-info/40 bg-info-soft text-info-fg', Icon: Info },
};

function ToastItem({ toast, onClose }: { toast: Toast; onClose: () => void }) {
  const { t } = useTranslation();
  const s = styles[toast.variant];
  return (
    <div
      role={toast.variant === 'error' ? 'alert' : 'status'}
      className={`animate-toast-in pointer-events-auto relative flex items-start gap-3 overflow-hidden rounded-lg border px-4 py-3 shadow-pop ${s.box}`}
    >
      <s.Icon className="mt-0.5 h-5 w-5 flex-shrink-0" aria-hidden="true" />
      <p className="flex-1 break-words text-sm">{toast.message}</p>
      {toast.action && (
        <button
          onClick={() => { toast.action!.onClick(); onClose(); }}
          className="-my-0.5 flex-shrink-0 rounded-md border border-current/30 px-2 py-1 text-xs font-semibold hover:bg-current/10"
        >
          {toast.action.label}
        </button>
      )}
      <button onClick={onClose} aria-label={t('common.close')} className="-mr-1 -mt-0.5 rounded p-1 opacity-70 hover:opacity-100">
        <X className="h-4 w-4" />
      </button>
      {toast.action && (
        // Visible countdown for undoable actions: the operation commits when the
        // bar runs out.
        <span
          aria-hidden="true"
          className="animate-toast-countdown absolute bottom-0 left-0 h-0.5 w-full origin-left bg-current opacity-60"
          style={{ animationDuration: `${toast.duration}ms` }}
        />
      )}
    </div>
  );
}
