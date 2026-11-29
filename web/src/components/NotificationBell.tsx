import { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { Bell, BellOff } from 'lucide-react';
import { useToastHistory, type ToastRecord } from './toast-context';
import { formatRelativeTime } from '../lib/utils';
import { cn } from '../lib/cn';

const dotColor = { error: 'bg-danger', success: 'bg-success', info: 'bg-info' } as const;

// Failed background requests ("Failed to fetch") are connection noise, not
// events: the health summary already reports an unreachable orchestrator.
const NOISE = /failed to fetch|networkerror|load failed|network request failed/i;
const isNoise = (r: ToastRecord) => r.variant === 'error' && NOISE.test(r.message);

const PANEL_W = 320;
const GAP = 8;

export default function NotificationBell() {
  const { t } = useTranslation();
  const { history: all, markSeen, clearHistory } = useToastHistory();
  const history = all.filter((r) => !isNoise(r));
  // Counted here rather than taken from the provider so filtered noise never lights the badge.
  const [seenAt, setSeenAt] = useState(() => new Date().toISOString());
  const unseen = history.filter((r) => r.variant === 'error' && r.at > seenAt).length;
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top?: number; bottom?: number; left: number; width: number; maxHeight: number }>({ top: 0, left: 0, width: PANEL_W, maxHeight: 400 });
  const btnRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const panelId = useId();

  function toggle() {
    if (open) { setOpen(false); return; }
    const btn = btnRef.current;
    const r = btn?.getBoundingClientRect();
    if (btn && r) {
      // Hang below the header's bottom edge (not the bell's), so the panel never
      // cuts the header divider; outside a header (sidebar shells) use the bell.
      // In a header, the right edge follows the header's content box (the page
      // edge) instead of ending a pixel short of buttons on the page below.
      const header = btn.closest('header');
      const anchorBottom = header ? header.getBoundingClientRect().bottom : r.bottom;
      let anchorRight = r.right;
      const inner = header?.firstElementChild;
      if (inner) {
        const ir = inner.getBoundingClientRect();
        anchorRight = Math.max(r.right, ir.right - parseFloat(getComputedStyle(inner).paddingRight || '0'));
      }
      const width = Math.min(PANEL_W, window.innerWidth - 2 * GAP);
      const clampLeft = (x: number) => Math.min(Math.max(GAP, x), window.innerWidth - width - GAP);
      if (!header && window.innerHeight - r.bottom < 320) {
        // A bell low in a sidebar: open upwards, starting at the bell's left edge.
        setPos({ bottom: window.innerHeight - r.top + GAP, left: clampLeft(r.left), width, maxHeight: r.top - 2 * GAP });
      } else {
        const top = anchorBottom + GAP;
        setPos({ top, left: clampLeft(header ? anchorRight - width : r.left), width, maxHeight: Math.max(200, window.innerHeight - top - GAP) });
      }
    }
    markSeen();
    setSeenAt(new Date().toISOString());
    setOpen(true);
  }

  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      const t = e.target as Node;
      if (panelRef.current?.contains(t) || btnRef.current?.contains(t)) return;
      setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { setOpen(false); btnRef.current?.focus(); } };
    const close = () => setOpen(false);
    window.addEventListener('pointerdown', onDown);
    window.addEventListener('keydown', onKey);
    window.addEventListener('resize', close);
    return () => { window.removeEventListener('pointerdown', onDown); window.removeEventListener('keydown', onKey); window.removeEventListener('resize', close); };
  }, [open]);

  return (
    <>
      <button
        ref={btnRef}
        type="button"
        onClick={toggle}
        aria-label={unseen > 0 ? t('notifications.ariaUnseen', { count: unseen }) : t('notifications.aria')}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        className={cn(
          'relative inline-flex h-10 w-10 items-center justify-center rounded-lg transition-colors lg:h-9 lg:w-9',
          open ? 'bg-surface-2 text-fg ring-1 ring-border-strong' : 'text-fg-muted hover:bg-surface-2 hover:text-fg',
        )}
      >
        <Bell className="h-5 w-5" aria-hidden="true" />
        {unseen > 0 && (
          <span className="absolute right-1 top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-danger px-1 text-[10px] font-bold leading-none text-white">
            {unseen > 9 ? '9+' : unseen}
          </span>
        )}
      </button>
      {open && createPortal(
        <div
          ref={panelRef}
          id={panelId}
          role="dialog"
          aria-label={t('notifications.title')}
          style={pos}
          className="animate-pop-in fixed z-[90] flex flex-col overflow-hidden rounded-xl border border-border bg-surface shadow-[0_8px_24px_oklch(0_0_0/0.18)] dark:shadow-[0_8px_24px_oklch(0_0_0/0.4)]"
        >
          <div className="flex min-h-12 flex-shrink-0 items-center justify-between gap-3 border-b border-border py-1.5 pl-4 pr-1.5">
            <p className="min-w-0 text-sm font-semibold text-fg">{t('notifications.title')}</p>
            {/* The slot is always there so the header doesn't jump when the list fills. */}
            <button
              type="button"
              onClick={clearHistory}
              disabled={history.length === 0}
              className="min-h-10 flex-shrink-0 rounded-md px-3 text-xs font-medium text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg disabled:invisible"
            >
              {t('common.clear')}
            </button>
          </div>
          {history.length === 0 ? (
            <div className="flex flex-col items-center gap-2 px-4 py-5 text-center">
              <BellOff className="h-5 w-5 text-fg-faint" aria-hidden="true" />
              <p className="text-sm text-fg-muted">{t('notifications.none')}</p>
              <Link
                to="/activity"
                onClick={() => setOpen(false)}
                className="inline-flex min-h-10 items-center text-sm font-medium text-accent underline decoration-accent/40 underline-offset-2 hover:decoration-accent"
              >
                {t('notifications.openActivity')}
              </Link>
            </div>
          ) : (
            <ul className="min-h-0 flex-1 divide-y divide-border overflow-y-auto">
              {history.map((r) => (
                <li key={r.id} className="flex items-start gap-3 px-4 py-2.5">
                  <span className={`mt-1.5 h-2 w-2 flex-shrink-0 rounded-full ${dotColor[r.variant]}`} />
                  <div className="min-w-0 flex-1">
                    <p className="break-words text-sm text-fg">{r.message}</p>
                    <p className="mt-0.5 text-xs text-fg-faint">{formatRelativeTime(r.at)}</p>
                  </div>
                </li>
              ))}
            </ul>
          )}
          {history.length > 0 && (
            <Link
              to="/activity"
              onClick={() => setOpen(false)}
              className="flex min-h-10 flex-shrink-0 items-center justify-center border-t border-border text-sm font-medium text-accent hover:bg-surface-2"
            >
              {t('notifications.openActivity')}
            </Link>
          )}
        </div>,
        document.body,
      )}
    </>
  );
}
