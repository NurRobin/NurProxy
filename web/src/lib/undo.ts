import { useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { useToast, errMessage } from '../components/toast-context';

interface UndoableOpts {
  /** Toast message, e.g. "Deleted app.example.com". */
  message: string;
  /**
   * The real delete call — fired only if the window lapses without Undo, or
   * when the page goes away first. It must start its request(s) synchronously
   * (before its first await), so a flush on page exit can mark them keepalive.
   */
  doDelete: () => Promise<void>;
  /** Restore local state (the caller removed the item optimistically). */
  onUndo: () => void;
  failMessage?: string;
  windowMs?: number;
}

interface PendingDelete {
  /** Sends the delete now; with keepalive it survives the page unloading. */
  send: (keepalive: boolean) => void;
}

// Deletes inside their undo window, across every page that uses the hook.
const pending = new Set<PendingDelete>();
let listening = false;

/**
 * Runs fn with window.fetch temporarily marked keepalive, so the requests it
 * starts synchronously outlive the document (reload, tab close, navigation).
 */
function withKeepalive(fn: () => void) {
  const original = window.fetch;
  window.fetch = (input, init) => original(input, { ...init, keepalive: true });
  try {
    fn();
  } finally {
    window.fetch = original;
  }
}

/**
 * Sends every delete still waiting in its undo window. Called when the page is
 * hidden or unloaded: the toast said "Deleted", so a reload must not bring the
 * item back.
 */
export function flushPendingDeletes() {
  for (const p of [...pending]) p.send(true);
}

function listen() {
  if (listening || typeof window === 'undefined') return;
  listening = true;
  window.addEventListener('pagehide', flushPendingDeletes);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') flushPendingDeletes();
  });
}

/**
 * Optimistic delete with an undo window. The caller removes the item from local
 * state immediately and provides `onUndo` to restore it. The actual API delete
 * fires after `windowMs` unless the user clicks Undo. (The backend has no
 * restore endpoint, so undo must prevent the call rather than reverse it.)
 * If the tab is hidden or closed inside the window, the delete is sent at once
 * with keepalive; Undo after that only says it is too late.
 */
export function useUndoableDelete() {
  const toast = useToast();
  const { t } = useTranslation();
  return useCallback((opts: UndoableOpts) => {
    const { message, doDelete, onUndo, failMessage = t('common.deleteFailed'), windowMs = 6000 } = opts;
    listen();
    let state: 'waiting' | 'sent' | 'undone' = 'waiting';
    const entry: PendingDelete = {
      send: (keepalive) => {
        if (state !== 'waiting') return;
        state = 'sent';
        window.clearTimeout(timer);
        pending.delete(entry);
        let run: Promise<void> = Promise.resolve();
        const start = () => { run = doDelete(); };
        if (keepalive) withKeepalive(start); else start();
        run.catch((e) => { onUndo(); toast.error(errMessage(e, failMessage)); });
      },
    };
    const timer = window.setTimeout(() => entry.send(false), windowMs);
    pending.add(entry);
    toast.push(message, 'info', {
      duration: windowMs,
      action: {
        label: t('common.undo'),
        onClick: () => {
          if (state === 'sent') { toast.push(t('common.undoTooLate'), 'info'); return; }
          if (state !== 'waiting') return;
          state = 'undone';
          window.clearTimeout(timer);
          pending.delete(entry);
          onUndo();
        },
      },
    });
  }, [toast, t]);
}
