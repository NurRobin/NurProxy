import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';

/**
 * Keeps unsaved edits from vanishing silently while `dirty` is true:
 * - closing or reloading the tab triggers the browser's own "leave site?" prompt;
 * - clicking an in-app link (the shell nav, any <a href="/…">) is held back and
 *   `pending` is set, so the page can ask first. `proceed()` follows the link,
 *   `stay()` drops it.
 *
 * The app uses a plain BrowserRouter, where react-router's useBlocker is not
 * available, so links are intercepted in the capture phase instead.
 * Programmatic navigate() calls are not intercepted.
 */
export function useUnsavedGuard(dirty: boolean) {
  const navigate = useNavigate();
  const [pending, setPending] = useState<string | null>(null);
  const dirtyRef = useRef(dirty);
  useEffect(() => { dirtyRef.current = dirty; }, [dirty]);

  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      // Older browsers need returnValue set to show the prompt.
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [dirty]);

  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (!dirtyRef.current || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const a = (e.target as Element | null)?.closest?.('a[href]') as HTMLAnchorElement | null;
      if (!a || a.target === '_blank' || a.hasAttribute('download')) return;
      const url = new URL(a.href, window.location.href);
      if (url.origin !== window.location.origin) return;
      // Same page, other anchor (the section nav): nothing is lost.
      if (url.pathname === window.location.pathname && url.search === window.location.search) return;
      e.preventDefault();
      e.stopPropagation();
      setPending(url.pathname + url.search + url.hash);
    };
    document.addEventListener('click', onClick, true);
    return () => document.removeEventListener('click', onClick, true);
  }, []);

  const proceed = useCallback(() => {
    const to = pending;
    setPending(null);
    dirtyRef.current = false;
    if (to) navigate(to);
  }, [navigate, pending]);
  const stay = useCallback(() => setPending(null), []);

  return { pending: pending !== null, proceed, stay };
}
