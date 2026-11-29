import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { Bell } from 'lucide-react';
import { useToastHistory } from './toast-context';
import { formatRelativeTime } from '../lib/utils';

const dotColor = { error: 'bg-danger', success: 'bg-success', info: 'bg-info' } as const;

export default function NotificationBell() {
  const { t } = useTranslation();
  const { history, unseen, markSeen, clearHistory } = useToastHistory();
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState({ top: 0, right: 0 });
  const btnRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  function toggle() {
    if (open) { setOpen(false); return; }
    const r = btnRef.current?.getBoundingClientRect();
    if (r) setPos({ top: r.bottom + 8, right: Math.max(8, window.innerWidth - r.right) });
    markSeen();
    setOpen(true);
  }

  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      const t = e.target as Node;
      if (panelRef.current?.contains(t) || btnRef.current?.contains(t)) return;
      setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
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
        className="relative inline-flex h-9 w-9 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg"
      >
        <Bell className="h-5 w-5" />
        {unseen > 0 && (
          <span className="absolute right-1 top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-danger px-1 text-[10px] font-bold leading-none text-white">
            {unseen > 9 ? '9+' : unseen}
          </span>
        )}
      </button>
      {open && createPortal(
        <div
          ref={panelRef}
          style={{ top: pos.top, right: pos.right }}
          className="animate-pop-in fixed z-[90] w-80 max-w-[calc(100vw-1rem)] overflow-hidden rounded-xl border border-border bg-surface shadow-pop"
        >
          <div className="flex items-center justify-between border-b border-border px-4 py-2.5">
            <span className="text-sm font-semibold text-fg">{t('notifications.title')}</span>
            {history.length > 0 && (
              <button onClick={clearHistory} className="text-xs font-medium text-fg-faint hover:text-fg">{t('common.clear')}</button>
            )}
          </div>
          {history.length === 0 ? (
            <p className="px-4 py-6 text-center text-sm text-fg-faint">{t('notifications.none')}</p>
          ) : (
            <ul className="max-h-80 divide-y divide-border overflow-y-auto">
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
        </div>,
        document.body,
      )}
    </>
  );
}
