import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { diffLines, diffStats, prettyContent } from '../lib/diff';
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
// as "one line removed, one line added".
export default function DiffView({ before, after, beforeLabel, afterLabel, capHeight = true }: DiffViewProps) {
  const { t } = useTranslation();
  const a = useMemo(() => prettyContent(before), [before]);
  const b = useMemo(() => prettyContent(after), [after]);
  const lines = useMemo(() => diffLines(a, b), [a, b]);
  const stats = useMemo(() => diffStats(lines), [lines]);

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
        <span className="flex shrink-0 items-center gap-2 font-mono">
          <span className="text-success-fg">+{stats.added}</span>
          <span className="text-danger-fg">-{stats.removed}</span>
        </span>
      </div>
      <div className={cn('bg-surface py-1 font-mono text-xs leading-relaxed', capHeight && 'max-h-[28rem] overflow-auto')}>
        {lines.map((l, idx) => {
          const tone =
            l.op === 'add'
              ? 'bg-success-soft/60 text-success-fg'
              : l.op === 'remove'
                ? 'bg-danger-soft/60 text-danger-fg'
                : 'text-fg-muted';
          const sign = l.op === 'add' ? '+' : l.op === 'remove' ? '-' : ' ';
          return (
            <div key={idx} className={`flex ${tone}`}>
              <span className={cn(gutter, 'hidden sm:block')}>{l.oldNo ?? ''}</span>
              <span className={gutter}>{l.newNo ?? ''}</span>
              <span className="w-4 shrink-0 select-none text-center">{sign}</span>
              <span className={cn('min-w-0 flex-1 pr-3', codeText)}>{l.text || ' '}</span>
            </div>
          );
        })}
      </div>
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
