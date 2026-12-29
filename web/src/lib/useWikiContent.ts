import { useCallback, useEffect, useState } from 'react';
import { loadWikiContent } from './wiki';

let loaded: Record<string, string> | null = null;

/**
 * The Markdown of one help topic: null while the wiki chunk loads, `failed`
 * when it could not be loaded (retry() asks again).
 */
export function useTopicContent(slug: string): { content: string | null; failed: boolean; retry: () => void } {
  const [all, setAll] = useState(loaded);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (all) return;
    let live = true;
    loadWikiContent()
      .then((c) => { loaded = c; if (live) { setAll(c); setFailed(false); } })
      .catch(() => { if (live) setFailed(true); });
    return () => { live = false; };
  }, [all, attempt]);
  const retry = useCallback(() => { setFailed(false); setAttempt((n) => n + 1); }, []);
  return { content: all ? all[slug] ?? '' : null, failed, retry };
}
