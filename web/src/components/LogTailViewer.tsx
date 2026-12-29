import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { FileText } from 'lucide-react';
import Modal from './Modal';
import Callout from './Callout';
import Button from './Button';
import { api, ApiError } from '../lib/api';
import { agentLogPaths } from '../lib/recovery-ui';
import type { Agent, LogTailLine } from '../lib/types';
import { cn } from '../lib/cn';

interface Props {
  agentId: string;
  path: string;
  open: boolean;
  onClose: () => void;
  /** Dialog title, e.g. "Agent log · edge1"; defaults to "Log tail". */
  title?: string;
  /** Text the line filter starts with (a host name); the viewer then shows only lines containing it. */
  initialFilter?: string;
}

const POLL_MS = 1000;

type LineLevel = 'error' | 'warn' | 'info';

// lineLevel reads the severity of a log line in the formats agents and proxies
// write: logfmt/JSON "level=error" / "level":"warn", a bare ERROR/WARN token, or
// Go's log lines, where a failure says "failed" or "error".
function lineLevel(text: string): LineLevel {
  const lvl = /\blevel"?\s*[=:]\s*"?([a-z]+)/i.exec(text)?.[1]?.toLowerCase();
  if (lvl) return /^(err|error|fatal|panic|crit|critical|alert|emerg)$/.test(lvl) ? 'error' : /^warn(ing)?$/.test(lvl) ? 'warn' : 'info';
  if (/\b(ERROR|FATAL|PANIC|CRIT(ICAL)?)\b/.test(text)) return 'error';
  if (/\bWARN(ING)?\b/.test(text)) return 'warn';
  if (/\b(failed|error)\b/i.test(text)) return 'error';
  return 'info';
}

const LEVEL_CLASS: Record<LineLevel, string> = {
  error: 'bg-[oklch(0.35_0.12_25/0.45)] text-[oklch(0.86_0.09_25)]',
  warn: 'bg-[oklch(0.38_0.09_80/0.35)] text-[oklch(0.88_0.1_85)]',
  info: '',
};
const MAX_LINES = 2000;

// logTailErrorText turns the start/poll failures into plain words. The raw
// text stays available below for anything not recognised.
function logTailErrorText(t: TFunction, err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 409) return t('logtail.notConnected');
    if (err.status === 403) return t('logtail.notReported');
    if (err.status === 503) return t('logtail.unavailable');
  }
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.includes('allowlist')) return t('logtail.notAllowed');
  if (/no such file/i.test(raw)) return t('logtail.missing');
  if (/permission denied/i.test(raw)) return t('logtail.denied');
  return raw.replace(/^API error \d+:\s*/, '');
}

// LogTailViewer is the dashboard side of the on-demand log tail (§15). It is
// deliberately scoped to the open view: starting the session on open, polling for
// new lines while open, and stopping the session on close/unmount. There is never
// a continuous firehose — the agent only tails while a viewer is mounted, and the
// agent dials out for every hop (the orchestrator never reaches the agent).
export default function LogTailViewer({ agentId, path, open, onClose, title, initialFilter = '' }: Props) {
  const { t } = useTranslation();
  const [lines, setLines] = useState<LogTailLine[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [starting, setStarting] = useState(true);
  const [problemsOnly, setProblemsOnly] = useState(false);
  const [filter, setFilter] = useState(initialFilter);
  const scrollRef = useRef<HTMLDivElement>(null);
  const atBottomRef = useRef(true);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    let sessionId = '';
    let cursor = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const poll = async () => {
      if (cancelled || !sessionId) return;
      try {
        const res = await api.pollLogTail(agentId, sessionId, cursor);
        if (cancelled) return;
        cursor = res.cursor;
        // The agent serializes an empty batch as JSON null, so `lines` can be null
        // even though the type says array — guard it or `.length` throws.
        const batch = res.lines ?? [];
        if (batch.length > 0) {
          setLines((prev) => {
            const next = [...prev, ...batch];
            return next.length > MAX_LINES ? next.slice(next.length - MAX_LINES) : next;
          });
        }
        if (res.error) setError(logTailErrorText(t, new Error(res.error)));
        if (res.done) {
          setDone(true);
          return; // terminal — stop polling
        }
      } catch (e) {
        if (!cancelled) setError(logTailErrorText(t, e));
        return;
      }
      timer = setTimeout(poll, POLL_MS);
    };

    (async () => {
      setLines([]);
      setError(null);
      setDone(false);
      setStarting(true);
      try {
        const res = await api.startLogTail(agentId, path);
        if (cancelled) {
          // Raced a close before start returned: stop the just-opened session.
          await api.stopLogTail(agentId, res.session_id).catch(() => {});
          return;
        }
        sessionId = res.session_id;
        setStarting(false);
        poll();
      } catch (e) {
        if (!cancelled) {
          setStarting(false);
          setError(logTailErrorText(t, e));
        }
      }
    })();

    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      // Close → stop: tear the agent-side tail down when the view closes.
      if (sessionId) api.stopLogTail(agentId, sessionId).catch(() => {});
    };
  }, [open, agentId, path, t]);

  const levelled = lines.map((l) => ({ ...l, level: lineLevel(l.text) }));
  const needle = filter.trim().toLowerCase();
  const matching = needle ? levelled.filter((l) => l.text.toLowerCase().includes(needle)) : levelled;
  const problemCount = matching.filter((l) => l.level !== 'info').length;
  const shown = problemsOnly ? matching.filter((l) => l.level !== 'info') : matching;

  // Keep the view pinned to the newest line unless the operator scrolled up.
  useEffect(() => {
    const el = scrollRef.current;
    if (el && atBottomRef.current) el.scrollTop = el.scrollHeight;
  }, [lines, problemsOnly, needle]);

  return (
    <Modal open={open} onClose={onClose} title={title ?? t('logtail.title')} description={path} wide>
      {error && (
        <Callout tone="danger" title={t('logtail.error')}>
          {error}
        </Callout>
      )}
      {starting && !error && <p className="text-sm text-fg-muted">{t('logtail.starting')}</p>}
      {lines.length > 0 && (
        <div className="flex flex-wrap items-center justify-end gap-2">
          <input
            type="search"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={t('logtail.filter.placeholder')}
            aria-label={t('logtail.filter.placeholder')}
            className="h-8 min-w-0 basis-full rounded-full border border-border bg-surface px-3 text-xs text-fg placeholder:text-fg-faint focus:border-accent focus:outline-none sm:max-w-64 sm:flex-1 sm:basis-auto"
          />
          <button
            type="button"
            aria-pressed={problemsOnly}
            onClick={() => setProblemsOnly((v) => !v)}
            className={cn(
              'inline-flex min-h-8 items-center gap-1.5 rounded-full border px-3 text-xs font-medium transition-colors',
              problemsOnly ? 'border-accent bg-accent-soft text-fg' : 'border-border bg-surface text-fg-muted hover:text-fg',
            )}
          >
            {t('logtail.problemsOnly', { count: problemCount })}
          </button>
        </div>
      )}
      <div
        ref={scrollRef}
        onScroll={(e) => {
          const el = e.currentTarget;
          atBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
        }}
        // A terminal surface stays dark in both themes, so its text colours are fixed too.
        className="mt-2 h-[55vh] overflow-y-auto rounded-lg border border-border bg-[oklch(0.18_0.01_60)] p-3 font-mono text-xs leading-relaxed text-[oklch(0.92_0.01_70)]"
      >
        {lines.length === 0 && !starting ? (
          <p className="text-[oklch(0.72_0.01_70)]">{t('logtail.empty')}</p>
        ) : matching.length === 0 ? (
          <p className="text-[oklch(0.72_0.01_70)]">
            {t('logtail.filter.none', { text: filter.trim() })}
            {' · '}
            <button type="button" onClick={() => setFilter('')} className="underline underline-offset-2 hover:no-underline">{t('logtail.filter.clear')}</button>
          </p>
        ) : shown.length === 0 ? (
          <p className="text-[oklch(0.72_0.01_70)]">{t('logtail.noProblems')}</p>
        ) : (
          shown.map((l) => (
            <div
              key={l.seq}
              className={cn('-mx-1 whitespace-pre-wrap break-words rounded px-1', LEVEL_CLASS[l.level] || 'hover:bg-white/5')}
            >
              {l.text}
            </div>
          ))
        )}
      </div>
      <p className="mt-2 flex items-center gap-1.5 text-xs text-fg-muted" title={done ? undefined : t('logtail.liveHint')}>
        {!done && !error && <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-success" aria-hidden="true" />}
        {done ? t('logtail.ended') : error ? null : t('logtail.liveShort')}
      </p>
    </Modal>
  );
}

type LogKind = 'agent' | 'proxy';

/**
 * LogLinks offers "Agent log" / "Proxy log" next to a problem, so the cause can
 * be read without SSH. A button appears only when the agent is connected and
 * reported that file; otherwise nothing is rendered.
 */
export function LogLinks({ agent, kinds = ['agent', 'proxy'], className }: { agent: Agent; kinds?: LogKind[]; className?: string }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState<LogKind | null>(null);
  if (agent.status !== 'adopted') return null;
  const paths = agentLogPaths(agent);
  const shown = kinds.filter((k) => !!paths[k]);
  if (shown.length === 0) return null;
  const label = (k: LogKind) => t(k === 'agent' ? 'logtail.agentLog' : 'logtail.proxyLog');
  return (
    <span className={className ?? 'inline-flex flex-wrap gap-2'}>
      {shown.map((k) => (
        <Button key={k} variant="secondary" size="sm" onClick={() => setOpen(k)}>
          <FileText className="h-3.5 w-3.5" aria-hidden="true" /> {label(k)}
        </Button>
      ))}
      {open && paths[open] && (
        <LogTailViewer
          agentId={agent.id}
          path={paths[open]!}
          open
          onClose={() => setOpen(null)}
          title={`${label(open)} · ${agent.name}`}
        />
      )}
    </span>
  );
}
