import { useCallback, useEffect, useRef } from 'react';
import { followUp, type FollowUpOptions } from './followUp';

/**
 * Starts follow-up reloads (see followUp) that end with the component. One
 * sequence runs per key: a new start for the same key replaces the old one,
 * so two saves of the same object do not double the reloads.
 */
export function useFollowUp() {
  const running = useRef(new Map<string, () => void>());
  const mounted = useRef(false);
  useEffect(() => {
    const current = running.current;
    mounted.current = true;
    return () => {
      mounted.current = false;
      current.forEach((cancel) => cancel());
      current.clear();
    };
  }, []);
  return useCallback((key: string, load: () => unknown, options: FollowUpOptions = {}) => {
    // A delete that fires when its undo window lapses may run after the page is gone.
    if (!mounted.current) return;
    running.current.get(key)?.();
    let done = false;
    const cancel = followUp(load, {
      ...options,
      onDone: () => {
        done = true;
        options.onDone?.();
      },
    });
    if (done) running.current.delete(key);
    else running.current.set(key, () => { cancel(); running.current.delete(key); });
  }, []);
}

/** A ref that always holds the latest rendered value, for `settled` checks. */
export function useLatest<T>(value: T) {
  const ref = useRef(value);
  useEffect(() => { ref.current = value; });
  return ref;
}
