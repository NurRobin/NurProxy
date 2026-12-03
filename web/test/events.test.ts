import assert from 'node:assert/strict';
import test from 'node:test';
import { createEventStream, createSharedEventStream, IDLE_CLOSE_MS, RECONNECT_DELAYS_MS, type ChannelLike, type EventSourceLike, type EventStream, type StreamListener } from '../src/lib/events.ts';
import { createPoller, EVENT_DEBOUNCE_MS, STREAM_DOWN_GRACE_MS, STREAM_POLL_MS, type PollerTimers } from '../src/lib/usePolling.ts';

// A clock whose timers run only when the test advances it.
function fakeClock() {
  let now = 0;
  let seq = 0;
  const timers = new Map<number, { at: number; fn: () => void; every?: number }>();
  const add = (fn: () => void, ms: number, every?: number) => { const id = ++seq; timers.set(id, { at: now + ms, fn, every }); return id; };
  const clear = (id: unknown) => { timers.delete(id as number); };
  const api: PollerTimers = {
    setInterval: (fn, ms) => add(fn, ms, ms),
    clearInterval: clear,
    setTimeout: (fn, ms) => add(fn, ms),
    clearTimeout: clear,
  };
  const advance = (ms: number) => {
    const end = now + ms;
    for (;;) {
      let nextId = -1;
      let next: { at: number; fn: () => void; every?: number } | undefined;
      for (const [id, t] of timers) if (t.at <= end && (!next || t.at < next.at)) { next = t; nextId = id; }
      if (!next) break;
      now = next.at;
      if (next.every) next.at += next.every; else timers.delete(nextId);
      next.fn();
    }
    now = end;
  };
  return { api, advance, now: () => now };
}

class FakeEventSource implements EventSourceLike {
  static all: FakeEventSource[] = [];
  handlers = new Map<string, ((ev: { data?: string }) => void)[]>();
  onerror: ((ev: unknown) => void) | null = null;
  closed = false;
  url: string;
  constructor(url: string) { this.url = url; FakeEventSource.all.push(this); }
  addEventListener(type: string, fn: (ev: { data?: string }) => void) {
    this.handlers.set(type, [...(this.handlers.get(type) ?? []), fn]);
  }
  close() { this.closed = true; }
  emit(type: string, data = '{}') { (this.handlers.get(type) ?? []).forEach((fn) => fn({ data })); }
  fail() { this.onerror?.({}); }
  static last() { return FakeEventSource.all[FakeEventSource.all.length - 1]; }
}

function setup() {
  FakeEventSource.all = [];
  const clock = fakeClock();
  const stream: EventStream = createEventStream({
    create: (url) => new FakeEventSource(url),
    setTimeout: clock.api.setTimeout,
    clearTimeout: clock.api.clearTimeout,
  });
  const loads: number[] = [];
  const poller = (interval: number, topics: string[] | null = ['domain']) =>
    createPoller(() => { loads.push(clock.now()); }, interval, { topics, stream, timers: clock.api });
  return { clock, stream, loads, poller };
}

test('without the stream the page polls at its own interval', () => {
  const { clock, loads, poller } = setup();
  const p = poller(10_000);
  p.setActive(true);
  clock.advance(30_000);
  assert.deepEqual(loads, [10_000, 20_000, 30_000]);
  assert.equal(p.periodMs(), 10_000);
  assert.equal(FakeEventSource.all.length, 1, 'one source opened');
  p.dispose();
});

test('a matching event reloads at once and the interval stretches while the stream is up', () => {
  const { clock, loads, poller } = setup();
  const p = poller(10_000, ['domain', 'cert']);
  p.setActive(true);
  FakeEventSource.last().emit('ready');
  assert.equal(p.periodMs(), STREAM_POLL_MS);

  clock.advance(1000);
  FakeEventSource.last().emit('change', JSON.stringify({ topic: 'agent', id: 'a' }));
  clock.advance(1000);
  assert.deepEqual(loads, [], 'other topic: no reload');

  // A burst becomes one reload, EVENT_DEBOUNCE_MS later.
  FakeEventSource.last().emit('change', JSON.stringify({ topic: 'domain', id: '1' }));
  FakeEventSource.last().emit('change', JSON.stringify({ topic: 'cert', id: 'a.example.com' }));
  clock.advance(EVENT_DEBOUNCE_MS);
  assert.deepEqual(loads, [2000 + EVENT_DEBOUNCE_MS]);

  // The interval is the 60 s safety net now.
  loads.length = 0;
  clock.advance(STREAM_POLL_MS);
  assert.deepEqual(loads, [STREAM_POLL_MS]);
  p.dispose();
});

test('resync reloads', () => {
  const { clock, loads, poller } = setup();
  const p = poller(10_000);
  p.setActive(true);
  FakeEventSource.last().emit('ready');
  FakeEventSource.last().emit('resync');
  clock.advance(EVENT_DEBOUNCE_MS);
  assert.equal(loads.length, 1);
  p.dispose();
});

test('stream gone: after the grace the original interval applies, and the stream reconnects with backoff', () => {
  const { clock, loads, poller } = setup();
  const p = poller(10_000);
  p.setActive(true);
  const first = FakeEventSource.last();
  first.emit('ready');
  clock.advance(1000);

  first.fail();
  assert.equal(first.closed, true);
  assert.equal(p.periodMs(), STREAM_POLL_MS, 'a short blip keeps the long interval');
  clock.advance(STREAM_DOWN_GRACE_MS - 1);
  assert.deepEqual(loads, []);
  clock.advance(1);
  assert.equal(p.periodMs(), 10_000);
  assert.deepEqual(loads, [1000 + STREAM_DOWN_GRACE_MS], 'reloads what the outage hid');
  // Reconnect attempts followed the backoff: 1 s, then 2 s...
  assert.equal(FakeEventSource.all.length, 2);
  FakeEventSource.last().fail();
  clock.advance(RECONNECT_DELAYS_MS[1]);
  assert.equal(FakeEventSource.all.length, 3);

  // Regular polling meanwhile.
  loads.length = 0;
  clock.advance(10_000);
  assert.equal(loads.length, 1);

  // Back up: the reconnect counts as a resync, interval stretches again.
  FakeEventSource.last().emit('ready');
  clock.advance(EVENT_DEBOUNCE_MS);
  assert.equal(loads.length, 2);
  assert.equal(p.periodMs(), STREAM_POLL_MS);
  p.dispose();
});

test('a blip shorter than the grace changes nothing', () => {
  const { clock, loads, poller } = setup();
  const p = poller(10_000);
  p.setActive(true);
  FakeEventSource.last().emit('ready');
  FakeEventSource.last().fail();
  clock.advance(RECONNECT_DELAYS_MS[0]);
  FakeEventSource.last().emit('ready');
  clock.advance(STREAM_DOWN_GRACE_MS);
  assert.equal(p.periodMs(), STREAM_POLL_MS);
  assert.equal(loads.length, 1, 'only the resync reload');
  p.dispose();
});

test('an expired session closes the source and retries later', () => {
  const { clock, poller } = setup();
  const p = poller(10_000);
  p.setActive(true);
  const es = FakeEventSource.last();
  es.emit('ready');
  es.emit('expired');
  assert.equal(es.closed, true);
  clock.advance(RECONNECT_DELAYS_MS[0]);
  assert.equal(FakeEventSource.all.length, 2);
  p.dispose();
});

test('inactive (hidden tab) ignores events', () => {
  const { clock, loads, poller } = setup();
  const p = poller(10_000);
  FakeEventSource.last().emit('ready');
  FakeEventSource.last().emit('change', JSON.stringify({ topic: 'domain' }));
  clock.advance(STREAM_POLL_MS);
  assert.deepEqual(loads, []);
  p.dispose();
});

test('callers without topics never open the stream', () => {
  const { clock, loads, poller } = setup();
  const p = poller(3000, null);
  p.setActive(true);
  clock.advance(9000);
  assert.equal(FakeEventSource.all.length, 0);
  assert.equal(loads.length, 3);
  p.dispose();
});

test('pages share one source; it closes after the last leaves', () => {
  const { clock, poller } = setup();
  const a = poller(10_000);
  const b = poller(30_000, ['agent']);
  assert.equal(FakeEventSource.all.length, 1);
  a.dispose();
  b.dispose();
  const es = FakeEventSource.last();
  assert.equal(es.closed, false, 'kept for a moment across a page change');
  clock.advance(IDLE_CLOSE_MS);
  assert.equal(es.closed, true);
});

test('malformed change data is ignored', () => {
  const { clock, loads, poller } = setup();
  const p = poller(10_000);
  p.setActive(true);
  FakeEventSource.last().emit('ready');
  FakeEventSource.last().emit('change', 'not json');
  FakeEventSource.last().emit('change', '{"id":"1"}');
  clock.advance(1000);
  assert.deepEqual(loads, []);
  p.dispose();
});

// A BroadcastChannel bus: a message reaches every other tab, not the sender.
function fakeBus() {
  const members: ChannelLike[] = [];
  return () => {
    const ch: ChannelLike = {
      onmessage: null,
      postMessage: (msg) => members.forEach((m) => { if (m !== ch) m.onmessage?.({ data: structuredClone(msg) }); }),
    };
    members.push(ch);
    return ch;
  };
}

// A lock granted to one tab at a time, the next waiter when the holder goes.
function fakeLock() {
  const waiting: (() => void)[] = [];
  let held = false;
  const grant = () => { const fn = waiting.shift(); if (fn) { held = true; fn(); } };
  return {
    acquire: (fn: () => void) => { waiting.push(fn); if (!held) grant(); },
    release: () => { held = false; grant(); },
  };
}

function recorder() {
  const log: string[] = [];
  const l: StreamListener = {
    topics: null,
    onChange: (ev) => log.push(`change:${ev.topic}`),
    onResync: () => log.push('resync'),
    onState: (up) => log.push(up ? 'up' : 'down'),
  };
  return { log, l };
}

test('tabs share one stream: only the lock holder opens it, the others get its events', () => {
  FakeEventSource.all = [];
  const clock = fakeClock();
  const bus = fakeBus();
  const lock = fakeLock();
  const perTab = () => createEventStream({ create: (u) => new FakeEventSource(u), setTimeout: clock.api.setTimeout, clearTimeout: clock.api.clearTimeout });
  const a = createSharedEventStream(perTab, bus(), lock.acquire);
  const b = createSharedEventStream(perTab, bus(), lock.acquire);
  const ra = recorder();
  const rb = recorder();
  a.subscribe(ra.l);
  b.subscribe(rb.l);
  assert.equal(FakeEventSource.all.length, 1, 'one connection for both tabs');
  FakeEventSource.last().emit('ready');
  assert.equal(b.connected(), true);
  FakeEventSource.last().emit('change', JSON.stringify({ topic: 'domain', id: '1' }));
  assert.ok(ra.log.includes('change:domain'));
  assert.ok(rb.log.includes('change:domain'));
});

test('when the holding tab goes, the next one opens the stream and every tab resyncs', () => {
  FakeEventSource.all = [];
  const clock = fakeClock();
  const bus = fakeBus();
  const lock = fakeLock();
  const perTab = () => createEventStream({ create: (u) => new FakeEventSource(u), setTimeout: clock.api.setTimeout, clearTimeout: clock.api.clearTimeout });
  createSharedEventStream(perTab, bus(), lock.acquire);
  const b = createSharedEventStream(perTab, bus(), lock.acquire);
  const rb = recorder();
  b.subscribe(rb.l);
  FakeEventSource.last().emit('ready');
  rb.log.length = 0;
  lock.release();
  assert.equal(FakeEventSource.all.length, 2, 'the second tab opened its own stream');
  FakeEventSource.last().emit('ready');
  assert.ok(rb.log.includes('resync'), 'the gap is reloaded');
  assert.equal(b.connected(), true);
});

test('a tab that joins late learns the stream is up', () => {
  FakeEventSource.all = [];
  const clock = fakeClock();
  const bus = fakeBus();
  const lock = fakeLock();
  const perTab = () => createEventStream({ create: (u) => new FakeEventSource(u), setTimeout: clock.api.setTimeout, clearTimeout: clock.api.clearTimeout });
  createSharedEventStream(perTab, bus(), lock.acquire);
  FakeEventSource.last().emit('ready');
  const late = createSharedEventStream(perTab, bus(), lock.acquire);
  assert.equal(late.connected(), true);
  assert.equal(FakeEventSource.all.length, 1);
});
