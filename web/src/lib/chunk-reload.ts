/**
 * After an upgrade, an open tab still runs the old entry chunk, whose lazy
 * pages no longer exist on the server (it answers 404, never HTML). Vite
 * reports such a failed dynamic import as `vite:preloadError`; reloading picks
 * up the new index.html and its chunk names.
 */

const STORAGE_KEY = 'nurproxy-chunk-reload';
/** A second failure within this window means reloading does not help. */
export const RELOAD_GUARD_MS = 30_000;

/**
 * Whether a failed chunk load should reload the page by itself: not while a
 * form holds unsaved edits (the error card offers the reload instead), and not
 * again right after the last automatic reload, which would loop.
 */
export function shouldReloadForChunkError(now: number, lastReload: number | null, unsavedEdits: boolean): boolean {
  if (unsavedEdits) return false;
  return lastReload == null || now - lastReload >= RELOAD_GUARD_MS || now < lastReload;
}

function readLast(): number | null {
  try {
    const v = Number(sessionStorage.getItem(STORAGE_KEY));
    return Number.isFinite(v) && v > 0 ? v : null;
  } catch {
    return null;
  }
}

export function installChunkReload(hasUnsavedEdits: () => boolean) {
  window.addEventListener('vite:preloadError', () => {
    const now = Date.now();
    if (!shouldReloadForChunkError(now, readLast(), hasUnsavedEdits())) return;
    try { sessionStorage.setItem(STORAGE_KEY, String(now)); } catch { /* the guard just does not survive */ }
    window.location.reload();
  });
}
