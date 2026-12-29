/**
 * Gaps between the reloads after a change: the first comes 250 ms after the
 * save, the last about 3.75 s after it. A change the control plane applies at
 * once (the usual case) shows within the first one or two; anything slower is
 * left to the page's regular poll.
 */
export const FOLLOW_UP_DELAYS_MS: readonly number[] = [250, 500, 1000, 2000];

export interface FollowUpOptions {
  /** Gaps in ms; each one is waited before a reload. */
  delays?: readonly number[];
  /**
   * Whether the server already reports the expected state. It is read when a
   * gap has passed, before the reload, so it sees what the previous reload
   * rendered. True ends the sequence without loading again.
   */
  settled?: () => boolean;
  /** Called once when the sequence ends on its own (settled or out of steps), never after cancel. */
  onDone?: () => void;
}

/**
 * Reloads right after a change, a few times in short succession, until
 * `settled` says the new state is there. Load errors are swallowed: the
 * page's regular poll reports them. Returns a cancel function.
 */
export function followUp(load: () => unknown, options: FollowUpOptions = {}): () => void {
  const delays = options.delays ?? FOLLOW_UP_DELAYS_MS;
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let step = 0;

  const finish = () => {
    if (stopped) return;
    stopped = true;
    options.onDone?.();
  };
  const schedule = () => {
    if (stopped) return;
    if (step >= delays.length) { finish(); return; }
    timer = setTimeout(() => { void run(); }, delays[step]);
    step += 1;
  };
  const run = async () => {
    timer = undefined;
    if (stopped) return;
    // The first reload always happens: what the page showed before the save
    // may look settled although the server has not taken the change in yet.
    if (step > 1 && options.settled?.()) { finish(); return; }
    try {
      await load();
    } catch {
      // Reported by the regular poll.
    }
    schedule();
  };

  schedule();
  return () => {
    stopped = true;
    if (timer !== undefined) clearTimeout(timer);
  };
}
