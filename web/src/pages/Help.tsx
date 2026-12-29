import { useParams, Link, useLocation, useNavigate } from 'react-router-dom';
import { useEffect, useMemo, useRef, useState, type CSSProperties, type MouseEvent, type RefObject } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import Markdown from '../components/Markdown';
import { Select } from '../components/Field';
import { cn } from '../lib/cn';
import { TOPICS, TOPIC_GROUPS, TOPIC_GROUP_TITLES, anchorId, getTopic, getHeadings, type Heading } from '../lib/wiki';
import { useTopicContent } from '../lib/useWikiContent';
import { ChunkLoadFailed, DelayedSpinner } from '../components/ChunkBoundary';

/**
 * Smoothly scrolls to a heading and records it in the URL without a history
 * entry. jumpedRef tells the page that this change of the hash is already handled.
 */
function useJumpTo(jumpedRef: RefObject<boolean>) {
  const navigate = useNavigate();
  return (e: MouseEvent, id: string) => {
    e.preventDefault();
    jumpedRef.current = true;
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    navigate({ hash: id }, { replace: true });
  };
}

/** The nearest ancestor that scrolls vertically, or null when the document itself scrolls. */
function scrollParent(el: Element | null): HTMLElement | null {
  for (let p = el?.parentElement; p && p !== document.body; p = p.parentElement) {
    const oy = getComputedStyle(p).overflowY;
    if ((oy === 'auto' || oy === 'scroll') && p.scrollHeight > p.clientHeight) return p;
  }
  return null;
}

/**
 * Offset for the sticky columns. Shells differ: Classic-style shells scroll the
 * document under a sticky header, Workbench scrolls a content column that starts
 * at the top of the screen. Measured, so the columns sit just below whatever is on top.
 */
function measureStickyTop(anchor: Element | null): number {
  if (scrollParent(anchor)) return 16;
  let header = 0;
  document.querySelectorAll('header').forEach((h) => {
    if (h.offsetHeight > 0 && getComputedStyle(h).position === 'sticky') header = Math.max(header, h.offsetHeight);
  });
  return header + 24;
}

function useStickyTop(anchor: RefObject<HTMLElement | null>) {
  const [top, setTop] = useState(80);
  useEffect(() => {
    const update = () => setTop(measureStickyTop(anchor.current));
    update();
    window.addEventListener('resize', update);
    return () => window.removeEventListener('resize', update);
  }, [anchor]);
  return top;
}

/** The id of the heading the reader is currently in (the last one scrolled past the sticky top). */
function useActiveHeading(headings: Heading[], stickyTop: number) {
  const [active, setActive] = useState<string | null>(null);
  useEffect(() => {
    if (headings.length === 0) return;
    let frame = 0;
    const update = () => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        let current: string | null = null;
        const first = document.getElementById(headings[0].id);
        const scroller = scrollParent(first);
        const offset = (scroller ? scroller.getBoundingClientRect().top : 0) + stickyTop + 40;
        for (const h of headings) {
          const el = document.getElementById(h.id);
          if (el && el.getBoundingClientRect().top <= offset) current = h.id;
        }
        // At the very bottom the last sections can never reach the top; mark the last one.
        const atBottom = scroller
          ? scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 4
          : window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4;
        if (atBottom) current = headings[headings.length - 1].id;
        setActive(current);
      });
    };
    update();
    // Capture catches scrolls of any container (scroll events don't bubble).
    document.addEventListener('scroll', update, { passive: true, capture: true });
    window.addEventListener('resize', update);
    return () => { cancelAnimationFrame(frame); document.removeEventListener('scroll', update, { capture: true }); window.removeEventListener('resize', update); };
  }, [headings, stickyTop]);
  return active;
}

function Toc({ headings, active, onJump }: { headings: Heading[]; active: string | null; onJump: (e: MouseEvent, id: string) => void }) {
  return (
    <ul className="space-y-0.5 border-l border-border text-sm">
      {headings.map((h) => (
        <li key={h.id}>
          <a
            href={`#${h.id}`}
            onClick={(e) => onJump(e, h.id)}
            aria-current={active === h.id ? 'location' : undefined}
            className={cn(
              '-ml-px block border-l-2 py-1.5 leading-snug transition-colors',
              h.level === 3 ? 'pl-6' : 'pl-3',
              active === h.id ? 'border-accent font-medium text-fg' : 'border-transparent text-fg-muted hover:border-border-strong hover:text-fg',
            )}
          >
            {h.text}
          </a>
        </li>
      ))}
    </ul>
  );
}

export default function Help() {
  const { t, i18n } = useTranslation();
  const { slug } = useParams();
  const navigate = useNavigate();
  const known = TOPICS.some((t) => t.slug === slug);

  // Unknown slug → fall back to the index.
  useEffect(() => {
    if (slug && !known) navigate('/help', { replace: true });
  }, [slug, known, navigate]);

  const current = getTopic(slug);
  const { content, failed, retry } = useTopicContent(current.slug);
  const headings = useMemo(() => getHeadings(content ?? ''), [content]);
  const gridRef = useRef<HTMLDivElement>(null);
  const stickyTop = useStickyTop(gridRef);
  const active = useActiveHeading(headings, stickyTop);
  const jumpedRef = useRef(false);
  const jumpTo = useJumpTo(jumpedRef);
  const index = TOPICS.findIndex((x) => x.slug === current.slug);
  const prev = index > 0 ? TOPICS[index - 1] : null;
  const next = index < TOPICS.length - 1 ? TOPICS[index + 1] : null;
  const showToc = headings.length >= 2;

  // A new topic starts at the top, unless the URL points at a section of it.
  // A link to a section of the open topic only changes the hash; location.key
  // also changes when the same link is followed again.
  const { hash, key: locationKey } = useLocation();
  const shown = useRef<string | null>(null);
  useEffect(() => {
    const page = content === null ? null : current.slug;
    const newPage = shown.current !== page;
    shown.current = page;
    const id = anchorId(hash);
    const el = id ? document.getElementById(id) : null;
    // The table of contents has started its own smooth scroll (useJumpTo).
    if (el && (newPage || !jumpedRef.current)) el.scrollIntoView();
    else if (newPage) (scrollParent(gridRef.current) ?? window).scrollTo({ top: 0 });
    jumpedRef.current = false;
  }, [current.slug, content, hash, locationKey]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('help.title')}</h1>
        {!i18n.resolvedLanguage?.startsWith('en') && <p className="mt-1 text-sm text-fg-muted">{t('help.englishOnly')}</p>}
      </div>

      <div ref={gridRef} style={{ '--help-sticky-top': `${stickyTop}px` } as CSSProperties} className="grid gap-6 lg:grid-cols-[13.5rem_minmax(0,1fr)] lg:gap-8 xl:gap-6 xl:grid-cols-[13.5rem_minmax(0,1fr)_11rem]">
        {/* Small screens: a native picker instead of a long sideways-scrolling strip. */}
        <div className="lg:hidden">
          <label htmlFor="help-topic" className="mb-1.5 block text-sm font-medium text-fg">{t('help.topic')}</label>
          <Select id="help-topic" value={current.slug} onChange={(e) => navigate(`/help/${e.target.value}`)}>
            {TOPIC_GROUPS.map((g) => (
              <optgroup key={g} label={TOPIC_GROUP_TITLES[g]}>
                {TOPICS.filter((x) => x.group === g).map((x) => <option key={x.slug} value={x.slug}>{x.title}</option>)}
              </optgroup>
            ))}
          </Select>
        </div>

        <nav aria-label={t('help.topics')} className="hidden lg:sticky lg:top-(--help-sticky-top) lg:-ml-3 lg:block lg:max-h-[calc(100dvh-var(--banner-h)-var(--help-sticky-top)-1rem)] lg:self-start lg:overflow-y-auto lg:pb-4">
          {TOPIC_GROUPS.map((g) => (
            <div key={g} className="mb-5 last:mb-0">
              <p className="mb-1 px-3 text-xs font-semibold text-fg-faint">{TOPIC_GROUP_TITLES[g]}</p>
              {/* The nav is pulled left by the pill padding, so item text lines up with the page title. */}
              <ul className="space-y-0.5">
                {TOPICS.filter((x) => x.group === g).map((x) => {
                  const isActive = x.slug === current.slug;
                  return (
                    <li key={x.slug}>
                      <Link
                        to={`/help/${x.slug}`}
                        aria-current={isActive ? 'page' : undefined}
                        className={cn(
                          'block rounded-lg px-3 py-1.5 text-sm font-medium transition-colors',
                          isActive ? 'bg-accent-soft text-fg shadow-[inset_3px_0_0_var(--accent)]' : 'text-fg-muted hover:bg-surface-2 hover:text-fg',
                        )}
                      >
                        {x.title}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="min-w-0">
          <article lang="en" className="rounded-xl border border-border bg-surface p-5 shadow-card sm:p-8">
            {showToc && (
              <details className="group mb-6 rounded-lg border border-border xl:hidden">
                <summary className="flex min-h-10 cursor-pointer list-none items-center justify-between gap-2 px-4 text-sm font-medium text-fg">
                  {t('help.onThisPage')}
                  <ChevronRight className="h-4 w-4 text-fg-muted transition-transform group-open:rotate-90" aria-hidden="true" />
                </summary>
                <div className="px-4 pb-3">
                  <Toc headings={headings} active={active} onJump={jumpTo} />
                </div>
              </details>
            )}
            <div className="max-w-[44rem]">
              {failed ? <ChunkLoadFailed message={t('chunk.helpFailed')} onRetry={retry} />
                : content === null ? <DelayedSpinner />
                : <Markdown key={current.slug} source={content} anchors />}
            </div>
          </article>

          {(prev || next) && (
            <nav aria-label={t('help.pager')} className="mt-4 grid grid-cols-2 gap-3">
              {prev ? (
                <Link to={`/help/${prev.slug}`} className="group flex min-h-14 flex-col justify-center rounded-lg border border-border bg-surface px-4 py-2 transition-colors hover:border-border-strong">
                  <span className="flex items-center gap-1 text-xs text-fg-muted"><ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />{t('help.previous')}</span>
                  <span className="text-sm font-medium text-fg group-hover:text-accent">{prev.title}</span>
                </Link>
              ) : <span />}
              {next && (
                <Link to={`/help/${next.slug}`} className="group flex min-h-14 flex-col items-end justify-center rounded-lg border border-border bg-surface px-4 py-2 text-right transition-colors hover:border-border-strong">
                  <span className="flex items-center gap-1 text-xs text-fg-muted">{t('help.next')}<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" /></span>
                  <span className="text-sm font-medium text-fg group-hover:text-accent">{next.title}</span>
                </Link>
              )}
            </nav>
          )}
        </div>

        {showToc && (
          <aside aria-label={t('help.onThisPage')} className="hidden xl:sticky xl:top-(--help-sticky-top) xl:block xl:max-h-[calc(100dvh-var(--banner-h)-var(--help-sticky-top)-1rem)] xl:self-start xl:overflow-y-auto">
            <p className="mb-2 text-xs font-semibold text-fg-faint">{t('help.onThisPage')}</p>
            <Toc headings={headings} active={active} onJump={jumpTo} />
          </aside>
        )}
      </div>
    </div>
  );
}
