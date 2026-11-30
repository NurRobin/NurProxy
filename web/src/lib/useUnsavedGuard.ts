import { createContext, createElement, useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { useBlocker, type BlockerFunction } from 'react-router-dom';
import { leavesEdits } from './navigation-guard';

interface GuardEntry { dirty: boolean }

interface GuardContextValue {
  register: (id: string, entry: GuardEntry) => () => void;
  /** The guard that asks about the navigation that is held back right now. */
  askingId: string | null;
  proceed: () => void;
  stay: () => void;
}

const GuardContext = createContext<GuardContextValue | null>(null);

// Every guard that holds unsaved edits right now, wherever it renders (also
// outside the provider), for code that runs outside React.
const dirtyGuards = new Set<string>();

/** True while any form on screen holds unsaved edits. */
export function hasUnsavedEdits(): boolean {
  return dirtyGuards.size > 0;
}

/**
 * The one navigation blocker of the authenticated app. React Router supports a
 * single active blocker per router, so every useUnsavedGuard registers here and
 * this provider decides: a navigation is held back while any registered guard
 * is dirty, and the most recently registered dirty guard shows its prompt.
 *
 * Held back: a move to another page (links, the palette's navigate(), browser
 * back/forward), back/forward between query states of the same page (a
 * dialog's ?edit= going away) and a link to another dialog of the same page
 * (?edit=, ?new= from the palette). Not held back: a hash change (section
 * anchors) and a page rewriting its own query (tabs, filters; a page closes
 * its own dialog with a replace).
 *
 * Must render inside a data router (createBrowserRouter), see App.tsx.
 */
export function UnsavedGuardProvider({ children }: { children: ReactNode }) {
  // A registry, not render state: guards add and remove themselves in effects.
  const [entries] = useState(() => new Map<string, GuardEntry>());
  const [askingId, setAskingId] = useState<string | null>(null);

  const shouldBlock = useCallback<BlockerFunction>(({ currentLocation, nextLocation, historyAction }) => {
    if (![...entries.values()].some((e) => e.dirty)) return false;
    return leavesEdits(currentLocation, nextLocation, historyAction);
  }, [entries]);
  const blocker = useBlocker(shouldBlock);

  useEffect(() => {
    if (blocker.state !== 'blocked') return;
    // One tick later, so a page that saved and then navigated in the same
    // handler has published its clean state before anyone is asked.
    const timer = setTimeout(() => {
      const dirty = [...entries.entries()].filter(([, e]) => e.dirty);
      if (dirty.length === 0) { blocker.proceed(); return; }
      setAskingId(dirty[dirty.length - 1][0]);
    }, 0);
    return () => clearTimeout(timer);
  }, [blocker, entries]);

  const register = useCallback((id: string, entry: GuardEntry) => {
    entries.set(id, entry);
    return () => { entries.delete(id); };
  }, [entries]);

  const proceed = useCallback(() => {
    setAskingId(null);
    if (blocker.state === 'blocked') blocker.proceed();
  }, [blocker]);
  const stay = useCallback(() => {
    setAskingId(null);
    if (blocker.state === 'blocked') blocker.reset();
  }, [blocker]);

  const value = useMemo(() => ({ register, askingId: blocker.state === 'blocked' ? askingId : null, proceed, stay }), [register, askingId, blocker.state, proceed, stay]);
  return createElement(GuardContext.Provider, { value }, children);
}

/**
 * Keeps unsaved edits from vanishing silently while `dirty` is true:
 * - closing or reloading the tab triggers the browser's own "leave site?" prompt;
 * - any in-app navigation away (nav links, the command palette, browser
 *   back/forward) is held back and `pending` is set, so the page can ask first.
 *   `proceed()` continues the navigation, `stay()` cancels it and keeps the edits.
 *
 * Outside UnsavedGuardProvider (login, setup wizard) only the reload prompt works.
 */
export function useUnsavedGuard(dirty: boolean) {
  const ctx = useContext(GuardContext);
  const id = useId();
  const entry = useRef<GuardEntry>({ dirty });

  useEffect(() => { entry.current.dirty = dirty; }, [dirty]);
  useEffect(() => {
    if (!dirty) return;
    dirtyGuards.add(id);
    return () => { dirtyGuards.delete(id); };
  }, [dirty, id]);

  const register = ctx?.register;
  useEffect(() => register?.(id, entry.current), [register, id]);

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

  const noop = useCallback(() => {}, []);
  return {
    pending: !!ctx && ctx.askingId === id,
    proceed: ctx?.proceed ?? noop,
    stay: ctx?.stay ?? noop,
  };
}
