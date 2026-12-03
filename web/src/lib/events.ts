/**
 * The dashboard's change stream (GET /api/v1/events). One EventSource per tab,
 * shared by every page that listens. Events are hints only ({topic, id}): a
 * listener reloads what it shows through the regular API.
 */

export type EventTopic = 'domain' | 'agent' | 'server' | 'artifact' | 'cert' | 'recovery' | 'attention' | 'audit';

export interface ChangeEvent {
  topic: string;
  id?: string;
}

export interface StreamListener {
  /** null: every topic. */
  topics: ReadonlySet<string> | null;
  onChange: (ev: ChangeEvent) => void;
  /** Events may have been lost (server buffer overflow, or a reconnect): reload everything. */
  onResync: () => void;
  /** Whether the stream is up. Called once right away with the current state. */
  onState: (connected: boolean) => void;
}

export interface EventStream {
  subscribe(listener: StreamListener): () => void;
  connected(): boolean;
}

/** The part of EventSource the stream uses. */
export interface EventSourceLike {
  addEventListener(type: string, fn: (ev: { data?: string }) => void): void;
  onerror: ((ev: unknown) => void) | null;
  close(): void;
}

export interface EventStreamDeps {
  create: (url: string) => EventSourceLike;
  setTimeout: (fn: () => void, ms: number) => unknown;
  clearTimeout: (id: unknown) => void;
}

export const EVENTS_URL = '/api/v1/events';
/** Waits before reconnecting after a failure; the last one repeats. */
export const RECONNECT_DELAYS_MS: readonly number[] = [1000, 2000, 5000, 10_000, 30_000];
/** The source stays open this long after its last listener left (page change). */
export const IDLE_CLOSE_MS = 2000;

export function createEventStream(deps: EventStreamDeps, url = EVENTS_URL): EventStream {
  const listeners = new Set<StreamListener>();
  let source: EventSourceLike | null = null;
  let up = false;
  let everUp = false;
  let failures = 0;
  let retryTimer: unknown = null;
  let idleTimer: unknown = null;

  const setUp = (next: boolean) => {
    if (up === next) return;
    up = next;
    listeners.forEach((l) => l.onState(up));
  };

  const close = () => {
    if (source) { source.close(); source = null; }
    if (retryTimer != null) { deps.clearTimeout(retryTimer); retryTimer = null; }
  };

  const fail = () => {
    close();
    setUp(false);
    if (listeners.size === 0) return;
    const delay = RECONNECT_DELAYS_MS[Math.min(failures, RECONNECT_DELAYS_MS.length - 1)];
    failures += 1;
    retryTimer = deps.setTimeout(() => { retryTimer = null; open(); }, delay);
  };

  const open = () => {
    if (source) return;
    let es: EventSourceLike;
    try {
      es = deps.create(url);
    } catch {
      fail();
      return;
    }
    source = es;
    es.addEventListener('ready', () => {
      if (source !== es) return;
      failures = 0;
      const missed = everUp;
      everUp = true;
      setUp(true);
      // Whatever happened while the stream was down was not heard.
      if (missed) listeners.forEach((l) => l.onResync());
    });
    es.addEventListener('change', (msg) => {
      if (source !== es) return;
      let ev: ChangeEvent;
      try {
        ev = JSON.parse(msg.data ?? '') as ChangeEvent;
      } catch {
        return;
      }
      if (!ev || typeof ev.topic !== 'string') return;
      listeners.forEach((l) => { if (!l.topics || l.topics.has(ev.topic)) l.onChange(ev); });
    });
    es.addEventListener('resync', () => {
      if (source === es) listeners.forEach((l) => l.onResync());
    });
    // The session ended or the key was revoked: the server closed the stream.
    es.addEventListener('expired', () => { if (source === es) fail(); });
    // EventSource retries on its own only for some failures (not for a 401
    // or 429); reconnecting here with a backoff covers all of them.
    es.onerror = () => { if (source === es) fail(); };
  };

  return {
    subscribe(listener) {
      listeners.add(listener);
      if (idleTimer != null) { deps.clearTimeout(idleTimer); idleTimer = null; }
      listener.onState(up);
      if (!source && retryTimer == null) open();
      return () => {
        if (!listeners.delete(listener) || listeners.size > 0) return;
        idleTimer = deps.setTimeout(() => {
          idleTimer = null;
          if (listeners.size > 0) return;
          close();
          setUp(false);
          everUp = false;
          failures = 0;
        }, IDLE_CLOSE_MS);
      };
    },
    connected: () => up,
  };
}

let shared: EventStream | null | undefined;

/** The tab's stream, or null where the browser has no EventSource. */
export function dashboardEvents(): EventStream | null {
  if (shared !== undefined) return shared;
  const ES = (globalThis as { EventSource?: new (url: string, init?: { withCredentials?: boolean }) => EventSourceLike }).EventSource;
  shared = ES
    ? createEventStream({
      create: (url) => new ES(url),
      setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
      clearTimeout: (id) => globalThis.clearTimeout(id as ReturnType<typeof setTimeout>),
    })
    : null;
  return shared;
}
