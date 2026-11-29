import { useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Check, Copy } from 'lucide-react';
import { copyText } from '../lib/clipboard';
import { cn } from '../lib/cn';

interface CommandBlockProps {
  text: string;
  label: string;
  explanation?: string;
  /**
   * Substrings of `text` that stand for values the user still has to fill in.
   * They are highlighted so the command does not look finished.
   */
  placeholders?: string[];
  /**
   * When set, copying is disabled and this text is shown under the block as
   * the visible reason (e.g. "Enter the edge server FQDN first").
   */
  copyBlockedReason?: string;
  /**
   * Wrap long lines (default). Pass false for whitespace-sensitive text such as
   * YAML, which then scrolls horizontally instead.
   */
  wrap?: boolean;
}

/**
 * CommandBlock renders a labelled <pre> of copy-paste shell text with a working
 * copy button. It uses copyText so it works over plain http too (hidden-textarea
 * fallback); the text also stays visible for manual selection if the copy fails.
 * The copy button sits in the header row, never over the text.
 *
 * An optional `explanation` adds a collapsible "What is this for?" disclosure
 * (§54) so an operator can understand a command before pasting it as root,
 * instead of running an opaque block on trust.
 */
export function CommandBlock({ text, label, explanation, placeholders, copyBlockedReason, wrap = true }: CommandBlockProps) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  const blocked = !!copyBlockedReason;

  async function copy() {
    if (blocked) return;
    if (await copyText(text)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  }

  return (
    <div>
      <div className="mb-1.5 flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-fg-muted">{label}</span>
        <button
          type="button"
          onClick={copy}
          disabled={blocked}
          className={cn(
            'inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md border border-border-strong bg-surface px-2.5 text-xs font-medium text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg',
            'disabled:cursor-not-allowed disabled:border-border disabled:bg-surface-2 disabled:text-fg-faint disabled:hover:text-fg-faint',
          )}
        >
          {copied ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
          {copied ? t('common.copied') : t('common.copy')}
        </button>
      </div>
      <pre
        className={cn(
          'rounded-lg border border-border bg-surface-2 p-3 font-mono text-xs leading-5 text-fg',
          wrap ? 'whitespace-pre-wrap [overflow-wrap:anywhere]' : 'overflow-x-auto',
        )}
      >
        {placeholders && placeholders.length > 0 ? highlight(text, placeholders) : text}
      </pre>
      {copyBlockedReason && <p className="mt-1.5 text-xs text-warning-fg">{copyBlockedReason}</p>}
      {explanation && (
        <details className="group mt-1.5">
          <summary className="cursor-pointer list-none text-xs font-medium text-fg-muted hover:text-fg">
            <span className="mr-1 inline-block select-none transition-transform group-open:rotate-90">▸</span>
            {t('commandBlock.whatIsThis')}
          </summary>
          <p className="mt-1.5 whitespace-pre-line text-xs leading-relaxed text-fg-muted">{explanation}</p>
        </details>
      )}
    </div>
  );
}

// highlight wraps every occurrence of a placeholder in a <mark>, leaving the
// rest of the text untouched.
function highlight(text: string, placeholders: string[]): ReactNode[] {
  const escaped = placeholders.filter(Boolean).map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (escaped.length === 0) return [text];
  const parts = text.split(new RegExp(`(${escaped.join('|')})`, 'g'));
  return parts.map((part, i) =>
    placeholders.includes(part) ? (
      <mark key={i} className="rounded border border-dashed border-warning-border bg-warning-soft px-0.5 text-warning-fg">
        {part}
      </mark>
    ) : (
      part
    ),
  );
}
