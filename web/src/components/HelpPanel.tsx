import { useCallback, useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { HelpCircle, ChevronDown, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { HelpContext } from './help-context';
import { TOPICS, getTopic, parseHelpLink, DEFAULT_SLUG, type HelpTarget } from '../lib/wiki';
import Markdown from './Markdown';
import { useTopicContent } from '../lib/useWikiContent';
import { ChunkLoadFailed, DelayedSpinner } from './ChunkBoundary';

const WIDTH_KEY = 'nurproxy-help-width';
const MIN_W = 300;
const MAX_W = 680;

function readWidth(): number {
  try {
    const v = Number(localStorage.getItem(WIDTH_KEY));
    if (v >= MIN_W && v <= MAX_W) return v;
  } catch { /* ignore */ }
  return 400;
}

/**
 * Wraps the app in a horizontal split: main content on the left, an optional
 * resizable wiki panel on the right. Opening help never navigates the router,
 * so in-progress forms keep their state. On small screens the panel is a
 * full-screen overlay instead of a split.
 */
export function HelpProvider({ children }: { children: ReactNode }) {
  const { t: tr } = useTranslation();
  const [open, setOpen] = useState(false);
  // Where the panel points. Every jump makes a new object, so following the
  // same link twice scrolls to its section again.
  const [target, setTarget] = useState<HelpTarget | null>(null);
  const slug = target?.slug ?? null;
  const [width, setWidth] = useState(readWidth);
  const [dragging, setDragging] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const widthRef = useRef(width);
  useEffect(() => { widthRef.current = width; }, [width]);

  // Close the topic menu on an outside click.
  useEffect(() => {
    if (!menuOpen) return;
    const onClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    };
    window.addEventListener('mousedown', onClick);
    return () => window.removeEventListener('mousedown', onClick);
  }, [menuOpen]);

  const goTo = useCallback((href: string) => setTarget((cur) => parseHelpLink(href, cur?.slug ?? DEFAULT_SLUG)), []);
  const openHelp = useCallback((s?: string) => { goTo(s ?? DEFAULT_SLUG); setOpen(true); }, [goTo]);
  const closeHelp = useCallback(() => setOpen(false), []);

  // Escape closes the panel, and only the panel: it is the top layer, so a
  // dialog underneath must not see the same key and close with it.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [open]);

  // Dialogs centre themselves in what the panel leaves free (see Modal).
  useEffect(() => {
    if (!open) return;
    const root = document.documentElement;
    root.style.setProperty('--help-open-w', `${width}px`);
    return () => { root.style.removeProperty('--help-open-w'); };
  }, [open, width]);

  // Drag-to-resize.
  useEffect(() => {
    if (!dragging) return;
    const onMove = (e: PointerEvent) => {
      const w = Math.min(Math.min(MAX_W, window.innerWidth - 320), Math.max(MIN_W, window.innerWidth - e.clientX));
      setWidth(w);
    };
    const onUp = () => {
      setDragging(false);
      try { localStorage.setItem(WIDTH_KEY, String(widthRef.current)); } catch { /* ignore */ }
    };
    document.body.style.userSelect = 'none';
    document.body.style.cursor = 'col-resize';
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    return () => {
      document.body.style.userSelect = '';
      document.body.style.cursor = '';
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };
  }, [dragging]);

  const topic = open ? getTopic(slug ?? undefined) : null;

  return (
    <HelpContext.Provider value={{ open, slug, openHelp, closeHelp }}>
      <div className="flex min-h-screen w-full">
        <div className="min-w-0 flex-1">{children}</div>

        {open && topic && (
          <>
            <div
              role="separator"
              aria-orientation="vertical"
              aria-label={tr('help.resizePanel')}
              onPointerDown={(e) => { e.preventDefault(); setDragging(true); }}
              className={`relative z-[60] hidden w-1.5 shrink-0 cursor-col-resize transition-colors sm:block ${dragging ? 'bg-accent' : 'bg-border hover:bg-accent'}`}
            />
            <aside
              data-help-panel
              style={{ '--help-w': `${width}px` } as CSSProperties}
              // Above dialogs (z-50): help is opened from inside them too.
              className="fixed inset-0 z-[60] flex flex-col border-border bg-surface shadow-pop sm:inset-auto sm:h-[calc(100dvh-var(--banner-h))] sm:w-[var(--help-w)] sm:shrink-0 sm:border-l sm:shadow-none sm:sticky sm:top-0"
            >
              <header className="flex items-center justify-between gap-3 border-b border-border py-2 pl-4 pr-2">
                <div ref={menuRef} className="relative flex items-center gap-2">
                  <HelpCircle className="h-4 w-4 flex-shrink-0 text-accent" />
                  <button
                    type="button"
                    onClick={() => setMenuOpen((v) => !v)}
                    aria-haspopup="listbox"
                    aria-expanded={menuOpen}
                    aria-label={tr('help.topicMenu')}
                    className="flex min-h-10 items-center gap-1 rounded-md px-2 text-sm font-semibold text-fg transition-colors hover:bg-surface-2 sm:min-h-8"
                  >
                    {topic.title}
                    <ChevronDown className={`h-4 w-4 text-fg-muted transition-transform ${menuOpen ? 'rotate-180' : ''}`} />
                  </button>
                  {menuOpen && (
                    <div role="listbox" className="absolute left-6 top-full z-10 mt-1 max-h-80 w-60 overflow-y-auto rounded-lg border border-border bg-surface p-1 shadow-pop">
                      {TOPICS.map((t) => (
                        <button
                          key={t.slug}
                          type="button"
                          role="option"
                          aria-selected={t.slug === topic.slug}
                          onClick={() => { goTo(t.slug); setMenuOpen(false); }}
                          className={`block w-full rounded-md px-3 py-2 text-left text-sm transition-colors ${
                            t.slug === topic.slug ? 'bg-accent-soft font-medium text-fg' : 'text-fg-muted hover:bg-surface-2 hover:text-fg'
                          }`}
                        >
                          {t.title}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <button type="button" onClick={closeHelp} aria-label={tr('help.close')} className="inline-flex h-10 w-10 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg sm:h-8 sm:w-8">
                  <X className="h-5 w-5" />
                </button>
              </header>
              <TopicBody slug={topic.slug} target={target} onLink={goTo} />
            </aside>
          </>
        )}
      </div>
    </HelpContext.Provider>
  );
}

/** The panel's page text, fetched with the wiki chunk on first open. */
function TopicBody({ slug, target, onLink }: { slug: string; target: HelpTarget | null; onLink: (href: string) => void }) {
  const { t } = useTranslation();
  const { content, failed, retry } = useTopicContent(slug);
  const ref = useRef<HTMLDivElement>(null);

  // Each jump starts at its section, or at the top. Searched inside the panel:
  // the help page behind it may show the same headings.
  useEffect(() => {
    const box = ref.current;
    if (!box || content === null) return;
    const el = target?.anchor ? box.querySelector(`#${CSS.escape(target.anchor)}`) : null;
    box.scrollTop = el ? box.scrollTop + el.getBoundingClientRect().top - box.getBoundingClientRect().top - 16 : 0;
  }, [target, content]);

  return (
    <div ref={ref} lang="en" className="min-h-0 flex-1 overflow-y-auto px-5 py-5">
      {failed ? <ChunkLoadFailed message={t('chunk.helpFailed')} onRetry={retry} />
        : content === null ? <DelayedSpinner />
        : <Markdown source={content} onLink={onLink} />}
    </div>
  );
}
