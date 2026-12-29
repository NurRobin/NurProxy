import { useEffect, useState } from 'react';
import { dashboardEvents, type EventStream, type EventTopic } from './events.ts';

export function pollingActive(visibility: DocumentVisibilityState, keepAliveWhenHidden = false): boolean {
  return visibility === 'visible' || keepAliveWhenHidden;
}

/** The interval while the change stream is up: a safety net, the events do the work. */
export const STREAM_POLL_MS = 60_000;
/** Events of a burst are folded into one reload. */
export const EVENT_DEBOUNCE_MS = 200;
/** How long the stream may be gone before the page polls at its own pace again. */
export const STREAM_DOWN_GRACE_MS = 5000;

export interface PollerTimers {
  setInterval: (fn: () => void, ms: number) => unknown;
  clearInterval: (id: unknown) => void;
  setTimeout: (fn: () => void, ms: number) => unknown;
  clearTimeout: (id: unknown) => void;
}

export interface Poller {
  /** Polls (and reacts to events) only while active. */
  setActive(active: boolean): void;
  /** The interval in use right now. */
  periodMs(): number;
  dispose(): void;
}

/**
 * The timing behind usePolling, without React. With `topics` and a stream,
 * a matching event reloads within EVENT_DEBOUNCE_MS and the interval is
 * stretched to STREAM_POLL_MS while the stream is up; once it has been down
 * for STREAM_DOWN_GRACE_MS the original interval applies again.
 */
export function createPoller(
  fn: () => void,
  intervalMs: number,
  options: { topics?: readonly string[] | null; stream?: EventStream | null; timers: PollerTimers },
): Poller {
  const { timers } = options;
  const topics = options.topics && options.topics.length > 0 ? new Set(options.topics) : null;
  const stream = topics ? options.stream ?? null : null;
  let active = false;
  let streamUp = false;
  let interval: unknown = null;
  let debounce: unknown = null;
  let downTimer: unknown = null;

  const periodMs = () => (streamUp ? Math.max(intervalMs, STREAM_POLL_MS) : intervalMs);
  const stopInterval = () => { if (interval != null) { timers.clearInterval(interval); interval = null; } };
  const restart = () => {
    stopInterval();
    if (active) interval = timers.setInterval(fn, periodMs());
  };
  const soon = () => {
    if (!active || debounce != null) return;
    debounce = timers.setTimeout(() => { debounce = null; if (active) fn(); }, EVENT_DEBOUNCE_MS);
  };

  const unsubscribe = stream?.subscribe({
    topics,
    onChange: soon,
    onResync: soon,
    onState: (connected) => {
      if (connected) {
        if (downTimer != null) { timers.clearTimeout(downTimer); downTimer = null; }
        if (!streamUp) { streamUp = true; restart(); }
        return;
      }
      if (!streamUp || downTimer != null) return;
      downTimer = timers.setTimeout(() => {
        downTimer = null;
        streamUp = false;
        // Changes during the outage were not heard.
        if (active) fn();
        restart();
      }, STREAM_DOWN_GRACE_MS);
    },
  });

  return {
    setActive(next) {
      if (next === active) return;
      active = next;
      if (!active && debounce != null) { timers.clearTimeout(debounce); debounce = null; }
      restart();
    },
    periodMs,
    dispose() {
      active = false;
      stopInterval();
      if (debounce != null) timers.clearTimeout(debounce);
      if (downTimer != null) timers.clearTimeout(downTimer);
      debounce = downTimer = null;
      unsubscribe?.();
    },
  };
}

const browserTimers: PollerTimers = {
  setInterval: (fn, ms) => setInterval(fn, ms),
  clearInterval: (id) => clearInterval(id as ReturnType<typeof setInterval>),
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (id) => clearTimeout(id as ReturnType<typeof setTimeout>),
};

export interface PollingOptions {
  keepAliveWhenHidden?: boolean;
  /**
   * Change-stream topics that make this page reload at once. While the stream
   * is up the interval is stretched to at least STREAM_POLL_MS; without the
   * stream the page polls at `intervalMs` as before.
   */
  topics?: readonly EventTopic[];
}

/**
 * Runs `fn` immediately, then on an interval while the tab is visible.
 * Callers with an active operation may keep polling while hidden;
 * once it becomes terminal, the hidden interval stops on the next render.
 * `fn` should be a stable reference (wrap in useCallback).
 */
export function usePolling(fn: () => void, intervalMs: number, options?: PollingOptions) {
  const keepAliveWhenHidden = options?.keepAliveWhenHidden ?? false;
  const topicsKey = options?.topics?.join(',') ?? '';
  useEffect(() => {
    const topics = topicsKey ? topicsKey.split(',') : null;
    const poller = createPoller(fn, intervalMs, { topics, stream: topics ? dashboardEvents() : null, timers: browserTimers });

    fn(); // initial load
    poller.setActive(pollingActive(document.visibilityState, keepAliveWhenHidden));

    const onVisibility = () => {
      const on = pollingActive(document.visibilityState, keepAliveWhenHidden);
      if (on) fn();
      poller.setActive(on);
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => { poller.dispose(); document.removeEventListener('visibilitychange', onVisibility); };
  }, [fn, intervalMs, keepAliveWhenHidden, topicsKey]);
}

/** Re-renders every `ms` so relative times ("12s ago") keep moving between polls. */
export function useTick(ms: number) {
  const [, setN] = useState(0);
  useEffect(() => {
    const id = setInterval(() => setN((n) => n + 1), ms);
    return () => clearInterval(id);
  }, [ms]);
}
