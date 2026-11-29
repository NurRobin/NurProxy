import { useEffect, useMemo, useRef, useState, type TextareaHTMLAttributes } from 'react';
import { useTranslation } from 'react-i18next';
import { collapseDiff, diffLines, diffStats, prettyContent, type DiffLine } from '../lib/diff';
import { cn } from '../lib/cn';

interface DiffViewProps {
  before: string;
  after: string;
  /** Optional labels for the two sides, shown in the header. */
  beforeLabel?: string;
  afterLabel?: string;
  /**
   * Cap the diff body at a height and scroll inside it. Off when the diff sits
   * in a container that already scrolls (a dialog body), so the user does not
   * get a scroll area inside a scroll area.
   */
  capHeight?: boolean;
}

// Code text wraps the same way in every view (raw, diff, bulk review): long
// lines break wherever they must instead of running off to the right behind an
// invisible overlay scrollbar.
const codeText = 'whitespace-pre-wrap [overflow-wrap:anywhere]';
const gutter = 'w-10 shrink-0 select-none px-1 text-right tabular-nums text-fg-faint';

// DiffView renders a unified, line-numbered diff between two config texts.
// Added lines are tinted success, removed lines danger; equal lines are muted.
// Color is paired with a +/- gutter sign so meaning never relies on color alone.
// JSON (Caddy routes) is indented first, otherwise a one-line route would diff
// as "one line removed, one line added". Unchanged runs are folded to three
// lines of context around each change, so the change is on the first screen;
// a fold opens on click, "Show all" opens every fold.
export default function DiffView({ before, after, beforeLabel, afterLabel, capHeight = true }: DiffViewProps) {
  const { t } = useTranslation();
  const a = useMemo(() => prettyContent(before), [before]);
  const b = useMemo(() => prettyContent(after), [after]);
  const lines = useMemo(() => diffLines(a, b), [a, b]);
  const stats = useMemo(() => diffStats(lines), [lines]);
  const items = useMemo(() => collapseDiff(lines), [lines]);
  const [showAll, setShowAll] = useState(false);
  const [opened, setOpened] = useState<Set<number>>(new Set());
  const folds = items.some((it) => it.kind === 'fold');

  if (a === b) {
    return (
      <div className="rounded-lg border border-border bg-surface-2 px-3 py-4 text-center text-sm text-fg-muted">
        {t('config.noChanges')}
      </div>
    );
  }

  return (
    <div className="overflow-hidden rounded-lg border border-border">
      <div className="flex items-center justify-between gap-3 border-b border-border bg-surface-2 px-3 py-1.5 text-xs">
        <span className="truncate text-fg-muted">
          {beforeLabel && afterLabel ? `${beforeLabel} → ${afterLabel}` : t('config.diff')}
        </span>
        <span className="flex shrink-0 items-center gap-2">
          {folds && (
            <button
              type="button"
              onClick={() => setShowAll((v) => !v)}
              className="rounded px-1 font-medium text-fg-muted underline underline-offset-2 hover:text-fg"
            >
              {showAll ? t('config.diffCollapse') : t('config.diffShowAll')}
            </button>
          )}
          <span className="font-mono text-success-fg">+{stats.added}</span>
          <span className="font-mono text-danger-fg">-{stats.removed}</span>
        </span>
      </div>
      <div className={cn('bg-surface py-1 font-mono text-xs leading-relaxed', capHeight && 'max-h-[28rem] overflow-auto')}>
        {showAll
          ? lines.map((l, idx) => <DiffRow key={idx} line={l} />)
          : items.map((it) => {
            if (it.kind === 'line') return <DiffRow key={`l${it.line.oldNo ?? ''}-${it.line.newNo ?? ''}`} line={it.line} />;
            if (opened.has(it.from)) {
              return lines.slice(it.from, it.from + it.count).map((l, k) => <DiffRow key={`o${it.from + k}`} line={l} />);
            }
            return (
              <button
                key={`f${it.from}`}
                type="button"
                onClick={() => setOpened((prev) => new Set(prev).add(it.from))}
                className="flex w-full items-center bg-surface-2/70 py-0.5 text-left font-sans text-fg-muted hover:bg-surface-2 hover:text-fg"
              >
                <span className={cn(gutter, 'hidden sm:block')} />
                <span className={gutter} />
                <span className="w-4 shrink-0 text-center">…</span>
                <span className="min-w-0 flex-1 pr-3">{t('config.diffFolded', { count: it.count })}</span>
              </button>
            );
          })}
      </div>
    </div>
  );
}

function DiffRow({ line: l }: { line: DiffLine }) {
  const tone =
    l.op === 'add'
      ? 'bg-success-soft/60 text-success-fg'
      : l.op === 'remove'
        ? 'bg-danger-soft/60 text-danger-fg'
        : 'text-fg-muted';
  const sign = l.op === 'add' ? '+' : l.op === 'remove' ? '-' : ' ';
  return (
    <div className={`flex ${tone}`}>
      <span className={cn(gutter, 'hidden sm:block')}>{l.oldNo ?? ''}</span>
      <span className={gutter}>{l.newNo ?? ''}</span>
      <span className="w-4 shrink-0 select-none text-center">{sign}</span>
      <span className={cn('min-w-0 flex-1 pr-3', codeText)}>{l.text || ' '}</span>
    </div>
  );
}

/**
 * CodeView shows config text read-only with line numbers, formatted like the
 * diff (JSON indented, long lines wrapped). The text passed in is shown as
 * given apart from that indentation; it is never written back.
 */
export function CodeView({ content, empty, className }: { content: string; empty: string; className?: string }) {
  const lines = useMemo(() => (content ? prettyContent(content).split('\n') : []), [content]);
  return (
    <div className={cn('overflow-auto rounded-lg border border-border bg-surface-2 py-2 font-mono text-xs leading-relaxed text-fg', className)}>
      {lines.length === 0 ? (
        <p className="px-3 text-fg-muted">{empty}</p>
      ) : (
        lines.map((line, i) => (
          <div key={i} className="flex">
            <span className={gutter}>{i + 1}</span>
            <span className={cn('min-w-0 flex-1 pl-2 pr-3', codeText)}>{line || ' '}</span>
          </div>
        ))
      )}
    </div>
  );
}

/**
 * CodeEditor is a plain textarea with a line-number gutter, for raw config
 * edits. Lines do not wrap (so each number sits next to its line). markLine
 * tints that line's number as the error line; when jumpTo is set, the editor
 * scrolls there and puts the cursor at the start of that line once.
 */
export function CodeEditor({
  value,
  markLine,
  jumpTo,
  invalid,
  className,
  ...rest
}: Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, 'value'> & {
  value: string;
  markLine?: number | null;
  jumpTo?: number | null;
  invalid?: boolean;
}) {
  const ref = useRef<HTMLTextAreaElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const count = useMemo(() => value.split('\n').length, [value]);

  useEffect(() => {
    const el = ref.current;
    if (!el || !jumpTo) return;
    const lines = value.split('\n');
    const start = lines.slice(0, jumpTo - 1).reduce((n, l) => n + l.length + 1, 0);
    const lh = parseFloat(getComputedStyle(el).lineHeight) || 18;
    el.focus();
    el.setSelectionRange(start, start);
    el.scrollTop = Math.max(0, (jumpTo - 1) * lh - el.clientHeight / 3);
    // Only when a new error arrives; typing must not move the cursor.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jumpTo]);

  return (
    <div
      className={cn(
        'flex h-[28rem] resize-y overflow-hidden rounded-lg border bg-bg font-mono text-xs leading-relaxed focus-within:ring-2',
        invalid ? 'border-danger focus-within:ring-danger/30' : 'border-border-input focus-within:border-accent focus-within:ring-accent/30',
        className,
      )}
    >
      <div aria-hidden="true" className="relative w-10 shrink-0 overflow-hidden border-r border-border bg-surface-2 py-3">
        <div style={{ transform: `translateY(${-scrollTop}px)` }}>
          {Array.from({ length: count }, (_, i) => (
            <div
              key={i}
              className={cn(
                'select-none px-1 text-right tabular-nums',
                markLine === i + 1 ? 'bg-danger-soft font-semibold text-danger-fg' : 'text-fg-faint',
              )}
            >
              {i + 1}
            </div>
          ))}
        </div>
      </div>
      <textarea
        ref={ref}
        value={value}
        wrap="off"
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
        className="min-w-0 flex-1 resize-none whitespace-pre bg-transparent p-3 pl-2 text-fg focus:outline-none"
        {...rest}
      />
    </div>
  );
}
