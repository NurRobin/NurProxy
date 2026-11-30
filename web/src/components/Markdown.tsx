import { Fragment, useEffect, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { ArrowUpRight, Check, Copy } from 'lucide-react';
import Callout from './Callout';
import { copyText } from '../lib/clipboard';
import { cn } from '../lib/cn';
import { HEADING, isFence, makeSlugger, stripInline } from '../lib/wiki';

/**
 * A small, dependency-free Markdown renderer for the offline wiki.
 * Supports: headings, paragraphs, ordered/unordered (nested) lists, fenced and
 * inline code, bold, italics, links, GFM pipe tables, blockquotes (including
 * GitHub-style `> [!NOTE]` / `[!TIP]` / `[!WARNING]` callouts) and horizontal
 * rules — the subset the wiki actually uses. Internal links (no scheme) route
 * to /help/<slug>.
 */

const INLINE = /(`[^`]+`)|(\*\*[^*]+\*\*)|(\*[^*\n]+\*)|(\[[^\]]+\]\([^)]+\))/g;

const linkCls = 'font-medium text-accent underline decoration-accent/40 underline-offset-2 transition-colors hover:decoration-accent';

function renderInline(text: string, keyBase: string, onLink?: (slug: string) => void): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  let n = 0;
  INLINE.lastIndex = 0;
  while ((m = INLINE.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const token = m[0];
    const key = `${keyBase}-${n++}`;
    if (token.startsWith('`')) {
      // `box-decoration-clone` keeps padding and radius on both halves when a chip wraps.
      out.push(<code key={key} className="rounded bg-surface-2 px-1 py-0.5 font-mono text-[0.875em] text-fg [overflow-wrap:anywhere] box-decoration-clone">{token.slice(1, -1)}</code>);
    } else if (token.startsWith('**')) {
      out.push(<strong key={key} className="font-semibold text-fg">{token.slice(2, -2)}</strong>);
    } else if (token.startsWith('*')) {
      out.push(<em key={key} className="italic">{token.slice(1, -1)}</em>);
    } else {
      const mm = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(token)!;
      const label = mm[1];
      const href = mm[2];
      const external = /^(https?:|mailto:)/.test(href);
      if (external) {
        out.push(
          <a key={key} href={href} target="_blank" rel="noreferrer" className={linkCls}>
            {label}
            <ArrowUpRight className="ml-0.5 inline h-3 w-3 align-[-0.05em]" aria-hidden="true" />
          </a>,
        );
      } else if (onLink) {
        // In-panel: switch topic without leaving the current page/form.
        out.push(<button key={key} type="button" onClick={() => onLink(href)} className={linkCls}>{label}</button>);
      } else {
        // Same-origin: bare slug -> /help/<slug>; an absolute path is used as-is.
        out.push(<Link key={key} to={href.startsWith('/') ? href : `/help/${href}`} className={linkCls}>{label}</Link>);
      }
    }
    last = m.index + token.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

const leading = (s: string) => (s.match(/^ */)?.[0].length ?? 0);
const isListItem = (s: string) => /^\s*([-*]|\d+\.)\s+/.test(s);

function parseList(lines: string[], start: number, key: string, onLink?: (slug: string) => void): { node: ReactNode; next: number } {
  const baseIndent = leading(lines[start]);
  const ordered = /^\s*\d+\.\s/.test(lines[start]);
  const items: ReactNode[] = [];
  let i = start;
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === '' || !isListItem(line) || leading(line) < baseIndent) break;
    const m = line.match(/^\s*(?:[-*]|\d+\.)\s+(.*)$/)!;
    if (leading(line) > baseIndent) break; // handled as nested by parent
    const parts = [m[1]];
    i++;
    // Absorb wrapped continuation lines (indented, non-blank, not a new item).
    while (i < lines.length && lines[i].trim() !== '' && !isListItem(lines[i]) && leading(lines[i]) > baseIndent) {
      parts.push(lines[i].trim());
      i++;
    }
    const content = parts.join(' ');
    let children: ReactNode = null;
    if (i < lines.length && isListItem(lines[i]) && leading(lines[i]) > baseIndent) {
      const sub = parseList(lines, i, `${key}-${items.length}s`, onLink);
      children = sub.node;
      i = sub.next;
    }
    items.push(<li key={items.length} className="pl-1">{renderInline(content, `${key}-${items.length}`, onLink)}{children}</li>);
  }
  // Nested lists sit closer to their parent item than top-level items to each other.
  const cls = cn(ordered ? 'list-decimal' : 'list-disc', 'space-y-2.5 pl-5 marker:text-fg-faint [&_ol]:mt-2 [&_ol]:space-y-1.5 [&_ul]:mt-2 [&_ul]:space-y-1.5');
  const node = ordered ? <ol key={key} className={cls}>{items}</ol> : <ul key={key} className={cls}>{items}</ul>;
  return { node, next: i };
}

/* ---------- tables ---------- */

const TABLE_SEP = /^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$/;
const isTableStart = (lines: string[], i: number) =>
  lines[i].trim().startsWith('|') && i + 1 < lines.length && TABLE_SEP.test(lines[i + 1]) && lines[i + 1].includes('-');

/** Splits a pipe-table row into cells; pipes inside `code` or escaped as \| stay in the cell. */
function splitRow(line: string): string[] {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|') && !s.endsWith('\\|')) s = s.slice(0, -1);
  const cells: string[] = [];
  let cur = '';
  let inCode = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '\\' && s[i + 1] === '|') { cur += '|'; i++; continue; }
    if (ch === '`') inCode = !inCode;
    if (ch === '|' && !inCode) { cells.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

type Align = 'left' | 'center' | 'right' | undefined;

function parseAlign(sep: string): Align[] {
  return splitRow(sep).map((c) => {
    const l = c.startsWith(':');
    const r = c.endsWith(':');
    return l && r ? 'center' : r ? 'right' : l ? 'left' : undefined;
  });
}

/**
 * Tracks whether a horizontally scrollable element has hidden content on either
 * side, so the caller can draw a fade as a visible "there is more" cue (overlay
 * scrollbars show nothing until you scroll).
 */
function useOverflowCue<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [cue, setCue] = useState({ left: false, right: false });
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const max = el.scrollWidth - el.clientWidth;
      const left = el.scrollLeft > 1;
      const right = el.scrollLeft < max - 1;
      setCue((p) => (p.left === left && p.right === right ? p : { left, right }));
    };
    // The observer also fires once right after observe(), which does the first measurement.
    const ro = new ResizeObserver(update);
    ro.observe(el);
    if (el.firstElementChild) ro.observe(el.firstElementChild);
    el.addEventListener('scroll', update, { passive: true });
    return () => { ro.disconnect(); el.removeEventListener('scroll', update); };
  }, []);
  return { ref, cue };
}

function Fades({ cue, from }: { cue: { left: boolean; right: boolean }; from: string }) {
  return (
    <>
      <div aria-hidden="true" className={cn('pointer-events-none absolute inset-y-0 left-0 w-8 bg-linear-to-r to-transparent transition-opacity', from, cue.left ? 'opacity-100' : 'opacity-0')} />
      <div aria-hidden="true" className={cn('pointer-events-none absolute inset-y-0 right-0 w-10 bg-linear-to-l to-transparent transition-opacity', from, cue.right ? 'opacity-100' : 'opacity-0')} />
    </>
  );
}

function Table({ head, rows, align, keyBase, onLink }: { head: string[]; rows: string[][]; align: Align[]; keyBase: string; onLink?: (slug: string) => void }) {
  const { ref, cue } = useOverflowCue<HTMLDivElement>();
  return (
    <>
      {/* Wide container: a real table. */}
      <div className="relative hidden @md:block">
        <div ref={ref} className="overflow-x-auto rounded-lg border border-border [scrollbar-width:thin]">
          <table className="w-full border-collapse text-left text-sm">
            <thead className="bg-surface-2">
              <tr>
                {head.map((h, c) => (
                  <th key={c} scope="col" style={{ textAlign: align[c] }} className="whitespace-nowrap border-b border-border px-3 py-2 font-semibold text-fg">
                    {renderInline(h, `${keyBase}-h${c}`, onLink)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rows.map((r, ri) => (
                <tr key={ri}>
                  {head.map((_, c) => (
                    <td key={c} style={{ textAlign: align[c] }} className={cn('px-3 py-2 align-top leading-relaxed', c === 0 ? 'font-medium text-fg' : 'text-fg-muted')}>
                      {renderInline(r[c] ?? '', `${keyBase}-${ri}-${c}`, onLink)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <Fades cue={cue} from="from-surface" />
      </div>
      {/* Narrow container: one card per row, each value labelled with its column. */}
      <div className="divide-y divide-border rounded-lg border border-border text-sm @md:hidden">
        {rows.map((r, ri) => (
          <dl key={ri} className="space-y-1.5 px-3 py-2.5">
            <dt className="sr-only">{head[0]}</dt>
            <dd className="font-medium text-fg">{renderInline(r[0] ?? '', `${keyBase}-m${ri}-0`, onLink)}</dd>
            {head.slice(1).map((h, c) => (
              <div key={c} className="leading-relaxed">
                <dt className="text-xs font-medium text-fg-faint">{stripInline(h)}</dt>
                <dd className="text-fg-muted">{renderInline(r[c + 1] ?? '', `${keyBase}-m${ri}-${c + 1}`, onLink)}</dd>
              </div>
            ))}
          </dl>
        ))}
      </div>
    </>
  );
}

/* ---------- code blocks ---------- */

// Fences without a language that start like a command scroll; anything else
// (error messages, log lines) wraps so nothing is hidden off to the right.
const SHELL_START = /^(\$\s|#\s|sudo|curl|wget|sh|bash|nurproxy\S*|systemctl|journalctl|apt|apt-get|dnf|yum|brew|docker|podman|kubectl|cd|ls|cat|export|nginx|caddy|apachectl|ssh|openssl|dig|ping|git)\b/;
const SCROLL_LANGS = new Set(['bash', 'sh', 'shell', 'zsh', 'console', 'sudoers', 'yaml', 'yml', 'json', 'nginx', 'caddyfile', 'apache', 'ini', 'toml', 'go', 'ts', 'js']);

function CodeBlock({ code, lang }: { code: string; lang: string }) {
  const { t } = useTranslation();
  const { ref, cue } = useOverflowCue<HTMLPreElement>();
  const [copied, setCopied] = useState(false);
  const shellLike = !lang && SHELL_START.test(code.trimStart());
  const wrap = lang ? !SCROLL_LANGS.has(lang.toLowerCase()) : !shellLike;
  const label = lang || (shellLike ? 'shell' : '');

  async function copy() {
    if (await copyText(code)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  }

  return (
    <div className="overflow-hidden rounded-lg border border-border bg-surface-2">
      <div className="flex items-center justify-between gap-2 border-b border-border py-1 pl-4 pr-1.5">
        <span className="font-mono text-xs text-fg-muted">{label}</span>
        <button
          type="button"
          onClick={copy}
          className="inline-flex min-h-10 items-center gap-1.5 rounded-md px-2 text-xs font-medium text-fg-muted transition-colors hover:bg-surface-3 hover:text-fg sm:min-h-7"
        >
          {copied ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
          <span aria-live="polite">{copied ? t('common.copied') : t('common.copy')}</span>
        </button>
      </div>
      <div className="relative">
        <pre
          ref={ref}
          tabIndex={wrap ? undefined : 0}
          className={cn('py-3 font-mono text-[13px] leading-relaxed text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent', wrap ? 'whitespace-pre-wrap [overflow-wrap:anywhere]' : 'overflow-x-auto [scrollbar-width:thin]')}
        >
          {/* w-max keeps the right padding inside the scrolled area. */}
          <code className={cn('block px-4', !wrap && 'w-max min-w-full')}>{code}</code>
        </pre>
        {!wrap && <Fades cue={cue} from="from-surface-2" />}
      </div>
    </div>
  );
}

/* ---------- blockquotes ---------- */

type Tone = 'info' | 'warning' | 'success' | 'danger';
const ADMONITION: Record<string, Tone> = { note: 'info', important: 'info', tip: 'success', warning: 'warning', caution: 'danger' };

/* ---------- headings ---------- */

function HeadingAnchor({ id, text }: { id: string; text: string }) {
  const { t } = useTranslation();
  return (
    <a
      href={`#${id}`}
      aria-label={t('help.linkToSection', { section: text })}
      className="ml-2 font-sans text-fg-faint no-underline opacity-0 transition-opacity hover:text-accent focus-visible:opacity-100 group-hover:opacity-100"
    >
      #
    </a>
  );
}

export default function Markdown({ source, onLink, anchors = false }: {
  source: string;
  onLink?: (slug: string) => void;
  /** Show a "#" link next to h2/h3 headings (only useful where the URL can carry the hash). */
  anchors?: boolean;
}) {
  const lines = source.replace(/\r\n/g, '\n').split('\n');
  const slug = makeSlugger();
  const blocks: ReactNode[] = [];
  let i = 0;
  let k = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (line.trim() === '') { i++; continue; }

    // Fenced code
    if (isFence(line)) {
      const lang = line.trim().slice(3).trim().split(/\s+/)[0] ?? '';
      const code: string[] = [];
      i++;
      while (i < lines.length && !isFence(lines[i])) { code.push(lines[i]); i++; }
      i++; // closing fence
      blocks.push(<CodeBlock key={k++} code={code.join('\n')} lang={lang} />);
      continue;
    }

    // Heading
    const h = line.match(HEADING);
    if (h) {
      const level = h[1].length;
      const text = h[2];
      const id = slug(text);
      const content = renderInline(text, `h${k}`, onLink);
      const anchor = anchors && (level === 2 || level === 3) ? <HeadingAnchor id={id} text={stripInline(text)} /> : null;
      if (level === 1) {
        blocks.push(<h1 key={k++} id={id} className="scroll-mt-28 font-display text-2xl font-bold tracking-tight text-fg">{content}</h1>);
      } else if (level === 2) {
        blocks.push(<h2 key={k++} id={id} className="group scroll-mt-28 font-display text-xl font-semibold tracking-tight text-fg">{content}{anchor}</h2>);
      } else {
        blocks.push(<h3 key={k++} id={id} className="group scroll-mt-28 text-base font-semibold text-fg">{content}{anchor}</h3>);
      }
      i++;
      continue;
    }

    // Horizontal rule
    if (/^-{3,}$/.test(line.trim())) { blocks.push(<hr key={k++} className="border-border" />); i++; continue; }

    // Table
    if (isTableStart(lines, i)) {
      const head = splitRow(lines[i]);
      const align = parseAlign(lines[i + 1]);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().startsWith('|')) { rows.push(splitRow(lines[i])); i++; }
      blocks.push(<Table key={k++} head={head} rows={rows} align={align} keyBase={`t${k}`} onLink={onLink} />);
      continue;
    }

    // Blockquote → callout
    if (line.trimStart().startsWith('>')) {
      const quote: string[] = [];
      while (i < lines.length && lines[i].trimStart().startsWith('>')) {
        quote.push(lines[i].replace(/^\s*>\s?/, ''));
        i++;
      }
      let tone: Tone = 'info';
      const tag = quote[0]?.match(/^\[!(\w+)\]\s*$/);
      if (tag && ADMONITION[tag[1].toLowerCase()]) {
        tone = ADMONITION[tag[1].toLowerCase()];
        quote.shift();
      } else if (/^tip:/i.test(quote[0] ?? '')) {
        tone = 'success';
      }
      // Blank quoted lines separate paragraphs inside the callout.
      const paras = quote.join('\n').split(/\n\s*\n/).map((p) => p.replace(/\n/g, ' ').trim()).filter(Boolean);
      const qk = k++;
      blocks.push(
        <Callout key={qk} tone={tone}>
          {paras.map((p, pi) => <p key={pi} className={pi > 0 ? 'mt-2' : undefined}>{renderInline(p, `q${qk}-${pi}`, onLink)}</p>)}
        </Callout>,
      );
      continue;
    }

    // List
    if (isListItem(line)) {
      const { node, next } = parseList(lines, i, `l${k++}`, onLink);
      blocks.push(<Fragment key={k++}>{node}</Fragment>);
      i = next;
      continue;
    }

    // Paragraph (gather consecutive plain lines)
    const para: string[] = [];
    while (i < lines.length && lines[i].trim() !== '' && !isFence(lines[i])
      && !HEADING.test(lines[i]) && !isListItem(lines[i]) && !isTableStart(lines, i)
      && !lines[i].trimStart().startsWith('>') && !/^-{3,}$/.test(lines[i].trim())) {
      para.push(lines[i].trim());
      i++;
    }
    blocks.push(<p key={k++}>{renderInline(para.join(' '), `p${k}`, onLink)}</p>);
  }

  // One type scale for the whole document: body 15/1.65 everywhere (paragraphs,
  // lists), headings get more room above than below so they bind to their section.
  return (
    <div className="@container text-[15px] leading-[1.65] text-fg-muted [&>*+*]:mt-4 [&>h2]:mt-10 [&>h2+*]:mt-3 [&>h3]:mt-7 [&>h3+*]:mt-2">
      {blocks}
    </div>
  );
}
