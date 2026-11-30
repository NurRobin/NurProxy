import { useEffect, useLayoutEffect, useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { X } from 'lucide-react';

interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: ReactNode;
  children: ReactNode;
  wide?: boolean;
  /**
   * Action row pinned to the bottom of the dialog (Cancel / Save ...). Kept
   * outside the scrolling body so the buttons stay reachable in long dialogs and
   * every dialog lays out its actions the same way.
   */
  footer?: ReactNode;
}

// Open dialogs, innermost last. Keyboard handling (Escape, focus trap) only
// applies to the top one, so Escape in a confirmation opened from another
// dialog closes just the confirmation.
const openStack: symbol[] = [];

const FOCUSABLE = 'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

export default function Modal({ open, onClose, title, description, children, wide, footer }: ModalProps) {
  const { t } = useTranslation();
  const overlayRef = useRef<HTMLDivElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  // Keep the latest onClose without making it an effect dependency — otherwise
  // a new inline onClose on every parent render would re-run the effect and
  // yank focus back to the first element on each keystroke.
  const onCloseRef = useRef(onClose);
  useEffect(() => { onCloseRef.current = onClose; }, [onClose]);

  useLayoutEffect(() => {
    if (!open) return;
    const previouslyFocused = document.activeElement as HTMLElement | null;
    const id = Symbol('modal');
    openStack.push(id);

    const handler = (e: KeyboardEvent) => {
      if (openStack[openStack.length - 1] !== id) return;
      if (e.key === 'Escape') {
        // Mark the key as used: closing can re-enable a page-level Escape
        // handler (the config editor's "cancel edit") that would otherwise
        // see this same event on its way up and act on it again.
        e.preventDefault();
        onCloseRef.current();
        return;
      }
      if (e.key === 'Tab' && panelRef.current) {
        const nodes = Array.from(panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
          (n) => n.offsetParent !== null,
        );
        if (nodes.length === 0) return;
        const first = nodes[0];
        const last = nodes[nodes.length - 1];
        const active = document.activeElement;
        // Also from the panel itself (dialogs without a field focus it) or from outside it.
        const outside = !panelRef.current.contains(active) || active === panelRef.current;
        // The help panel lies above the dialog and keeps its own tab order.
        if (outside && active instanceof Element && active.closest('[data-help-panel]')) return;
        if (e.shiftKey && (active === first || outside)) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && (active === last || (outside && active !== panelRef.current))) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener('keydown', handler);
    // Focus the field marked data-autofocus, else the first form field. Dialogs without fields focus the panel
    // itself: focusing the first button would be the close button, and Enter
    // would then dismiss the dialog by accident.
    const panel = panelRef.current;
    const target =
      panel?.querySelector<HTMLElement>('[data-autofocus]') ??
      panel?.querySelector<HTMLElement>('input:not([type=hidden]), select, textarea') ??
      panel;
    target?.focus();

    return () => {
      document.removeEventListener('keydown', handler);
      const i = openStack.lastIndexOf(id);
      if (i !== -1) openStack.splice(i, 1);
      previouslyFocused?.focus?.();
    };
  }, [open]);

  if (!open) return null;

  // The dialog is anchored near the top instead of vertically centred: centred
  // dialogs jump up and down whenever their height changes (tab switches,
  // wizard steps, validation messages).
  // Portalled to <body> so a dialog opened inside a sticky or transformed
  // container is not trapped under the app header. An open help panel lies
  // above the overlay on the right; the padding keeps the dialog clear of it.
  return createPortal(
    <div
      ref={overlayRef}
      className="animate-fade-in fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-[oklch(0.15_0.01_60_/_0.55)] px-4 pb-4 pt-[8vh] backdrop-blur-[2px] sm:pr-[calc(1rem+var(--help-open-w,0px))]"
      onClick={(e) => { if (e.target === overlayRef.current) onClose(); }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        className={`animate-pop-in flex w-full outline-none ${wide ? 'max-w-2xl' : 'max-w-md'} max-h-[84vh] flex-col rounded-xl border border-border bg-surface shadow-pop`}
      >
        <div className="relative flex-shrink-0 border-b border-border py-4 pl-6 pr-14">
          <div className="min-w-0">
            <h2 className="font-sans text-lg font-semibold tracking-normal text-fg">{title}</h2>
            {description && <div className="mt-0.5 break-words text-sm text-fg-muted">{description}</div>}
          </div>
          <button
            onClick={onClose}
            aria-label={t('common.close')}
            className="absolute right-3 top-3 flex h-9 w-9 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-6 py-5">{children}</div>
        {footer && (
          <div className="flex flex-shrink-0 flex-wrap items-center justify-end gap-2 rounded-b-xl border-t border-border bg-surface-2/50 px-6 py-3">
            {footer}
          </div>
        )}
      </div>
    </div>,
    document.body,
  );
}
