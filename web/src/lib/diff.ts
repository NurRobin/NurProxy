/**
 * Minimal line-based diff for the config drift/version views. Computes an LCS
 * over lines and emits an ordered list of equal / added / removed lines, which
 * the UI renders as a unified diff. Kept dependency-free and small — config
 * artifacts are short config files, not large source trees.
 */

export type DiffOp = 'equal' | 'add' | 'remove';

export interface DiffLine {
  op: DiffOp;
  /** Line number in the "before" text (1-indexed), undefined for added lines. */
  oldNo?: number;
  /** Line number in the "after" text (1-indexed), undefined for removed lines. */
  newNo?: number;
  text: string;
}

function splitLines(s: string): string[] {
  // Trailing newline yields an empty final element we don't want to diff.
  const lines = s.split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  return lines;
}

/** diffLines computes a unified line diff from `before` to `after`. */
export function diffLines(before: string, after: string): DiffLine[] {
  const a = splitLines(before);
  const b = splitLines(after);
  const n = a.length;
  const m = b.length;

  // LCS length table.
  const lcs: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push({ op: 'equal', oldNo: i + 1, newNo: j + 1, text: a[i] });
      i++;
      j++;
    } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
      out.push({ op: 'remove', oldNo: i + 1, text: a[i] });
      i++;
    } else {
      out.push({ op: 'add', newNo: j + 1, text: b[j] });
      j++;
    }
  }
  while (i < n) {
    out.push({ op: 'remove', oldNo: i + 1, text: a[i] });
    i++;
  }
  while (j < m) {
    out.push({ op: 'add', newNo: j + 1, text: b[j] });
    j++;
  }
  return out;
}

/** diffStats returns the count of added and removed lines for a summary chip. */
export function diffStats(lines: DiffLine[]): { added: number; removed: number } {
  let added = 0;
  let removed = 0;
  for (const l of lines) {
    if (l.op === 'add') added++;
    else if (l.op === 'remove') removed++;
  }
  return { added, removed };
}

/**
 * prettyContent formats config text for reading and diffing. Caddy routes are
 * stored as compact single-line JSON; that is indented here so a viewer or a
 * line diff has real lines to work with. Anything that is not a JSON object or
 * array (nginx, Apache, broken JSON) is returned unchanged. Display only: the
 * stored content and its checksum are never derived from this.
 */
export function prettyContent(s: string): string {
  const trimmed = s.trim();
  if (!(trimmed.startsWith('{') || trimmed.startsWith('['))) return s;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return s;
  }
}

/**
 * Whether two config texts say the same: equal after formatting, so compact
 * and indented JSON of the same route count as one. Used to refuse restoring
 * a version that is already in effect.
 */
export function sameConfig(a: string, b: string): boolean {
  return prettyContent(a).trim() === prettyContent(b).trim();
}

/** A diff entry for display: a line, or a run of unchanged lines folded away. */
export type DiffHunkItem = { kind: 'line'; line: DiffLine } | { kind: 'fold'; count: number; from: number };

/**
 * collapseDiff folds runs of unchanged lines so the change is on the first
 * screen: each change keeps `context` equal lines before and after it, and
 * longer equal runs become one fold entry with the number of hidden lines
 * (`from` is the index of the first hidden line in `lines`). A fold is only
 * made when it hides more than one line.
 */
export function collapseDiff(lines: DiffLine[], context = 3): DiffHunkItem[] {
  const keep = new Array<boolean>(lines.length).fill(false);
  lines.forEach((l, i) => {
    if (l.op === 'equal') return;
    for (let k = Math.max(0, i - context); k <= Math.min(lines.length - 1, i + context); k++) keep[k] = true;
  });
  const out: DiffHunkItem[] = [];
  let i = 0;
  while (i < lines.length) {
    if (keep[i]) {
      out.push({ kind: 'line', line: lines[i] });
      i++;
      continue;
    }
    let j = i;
    while (j < lines.length && !keep[j]) j++;
    if (j - i > 1) out.push({ kind: 'fold', count: j - i, from: i });
    else out.push({ kind: 'line', line: lines[i] });
    i = j;
  }
  return out;
}

/** lineAt returns the 1-indexed line of a character offset in text. */
export function lineAt(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/**
 * jsonPathLine finds the line of a JSON path such as
 * "handle[0].routes[1].handle[0].upstreams[0].dial" in a JSON text, so an
 * error that names a path can mark the line it is on. For an object member it
 * is the line of the key. Returns null when the text is not valid JSON or the
 * path does not exist.
 */
export function jsonPathLine(text: string, path: string): number | null {
  let pos = 0;
  let found: number | null = null;
  const fail = (): never => { throw new Error('bad json'); };
  const ws = () => { while (pos < text.length && /\s/.test(text[pos])) pos++; };
  const str = (): string => {
    if (text[pos] !== '"') fail();
    const start = pos++;
    while (pos < text.length && text[pos] !== '"') pos += text[pos] === '\\' ? 2 : 1;
    if (pos >= text.length) fail();
    pos++;
    return JSON.parse(text.slice(start, pos)) as string;
  };
  const value = (p: string, at: number): void => {
    ws();
    if (found === null && p === path) found = at;
    const c = text[pos];
    if (c === '{') {
      pos++; ws();
      if (text[pos] === '}') { pos++; return; }
      for (;;) {
        ws();
        const keyAt = pos;
        const key = str();
        ws();
        if (text[pos++] !== ':') fail();
        value(p ? `${p}.${key}` : key, keyAt);
        ws();
        if (text[pos] === ',') { pos++; continue; }
        if (text[pos++] !== '}') fail();
        return;
      }
    }
    if (c === '[') {
      pos++; ws();
      if (text[pos] === ']') { pos++; return; }
      for (let i = 0; ; i++) {
        ws();
        value(`${p}[${i}]`, pos);
        ws();
        if (text[pos] === ',') { pos++; continue; }
        if (text[pos++] !== ']') fail();
        return;
      }
    }
    if (c === '"') { str(); return; }
    const m = /^(-?\d+(\.\d+)?([eE][+-]?\d+)?|true|false|null)/.exec(text.slice(pos, pos + 64));
    if (!m) fail();
    pos += m![0].length;
  };
  try {
    value('', 0);
  } catch {
    return null;
  }
  return found === null || path === '' ? null : lineAt(text, found);
}

/**
 * errorLine reads the line an editor error points at: a JSON path at the start
 * of a structure error ("handle[0].upstreams[0].dial must be …"), or the
 * position / line a JSON syntax error reports. Null when it names none.
 */
export function errorLine(text: string, message: string): number | null {
  const lc = /line (\d+),? column \d+/.exec(message);
  if (lc) return Number(lc[1]);
  const at = /at position (\d+)/.exec(message);
  if (at) return lineAt(text, Number(at[1]));
  const p = /^((?:[A-Za-z_][\w-]*|\[\d+\])(?:\.[A-Za-z_][\w-]*|\[\d+\])*):?\s/.exec(message.trim());
  return p ? jsonPathLine(text, p[1]) : null;
}

/** What a config does, as far as the reason line of a version needs it. */
interface RouteFacts {
  upstreams: string[];
  forceHttps: boolean;
  basicAuth: boolean;
  ipRules: string;
  headers: string;
}

/** One change between two config versions, named for the version history. */
export type ConfigChange =
  | { kind: 'port'; from: string; to: string }
  | { kind: 'upstream'; from: string; to: string }
  | { kind: 'forceHttps' | 'basicAuth'; on: boolean }
  | { kind: 'ipRules' | 'headers' };

function caddyFacts(route: unknown): RouteFacts {
  const facts: RouteFacts = { upstreams: [], forceHttps: false, basicAuth: false, ipRules: '', headers: '' };
  const ip: string[] = [];
  const headers: string[] = [];
  const walk = (node: unknown, depth: number) => {
    if (depth > 40 || node === null || typeof node !== 'object') return;
    if (Array.isArray(node)) { for (const n of node) walk(n, depth + 1); return; }
    const o = node as Record<string, unknown>;
    if (typeof o.dial === 'string') facts.upstreams.push(o.dial);
    if (o.handler === 'authentication') facts.basicAuth = true;
    if (o.handler === 'static_response') {
      const loc = (o.headers as Record<string, unknown> | undefined)?.Location;
      if (Array.isArray(loc) && loc.some((l) => typeof l === 'string' && l.startsWith('https://'))) facts.forceHttps = true;
    }
    if (o.handler === 'headers') headers.push(JSON.stringify(o));
    if (o.handler === 'reverse_proxy' && o.headers) headers.push(JSON.stringify(o.headers));
    for (const k of ['remote_ip', 'client_ip']) if (o[k] !== undefined) ip.push(JSON.stringify(o[k]));
    for (const v of Object.values(o)) walk(v, depth + 1);
  };
  walk(route, 0);
  facts.ipRules = ip.join('|');
  facts.headers = headers.join('|');
  return facts;
}

function nginxFacts(text: string): RouteFacts {
  // One directive per entry, so "location / { proxy_pass …; }" on one line counts too.
  const lines = text.split('\n').map((l) => l.replace(/#.*$/, '')).join('\n').split(/[;{}]/).map((l) => l.trim());
  const upstreams = lines.flatMap((l) => {
    const m = /^proxy_pass\s+\w+:\/\/([^/\s]+)/.exec(l);
    return m ? [m[1]] : [];
  });
  return {
    upstreams,
    forceHttps: lines.some((l) => /^return\s+30[1278]\s+https:\/\//.test(l)),
    basicAuth: lines.some((l) => /^auth_basic\s+(?!off\b)/.test(l)),
    ipRules: lines.filter((l) => /^(allow|deny)\s/.test(l)).join('|'),
    headers: lines.filter((l) => /^(add_header|proxy_set_header|more_set_headers)\s/.test(l)).join('|'),
  };
}

function routeFacts(content: string): RouteFacts | null {
  const s = content.trim();
  if (!s) return null;
  if (s.startsWith('{')) {
    try { return caddyFacts(JSON.parse(s)); } catch { return null; }
  }
  return nginxFacts(s);
}

function splitHostPort(addr: string): [string, string] {
  const i = addr.lastIndexOf(':');
  return i > 0 ? [addr.slice(0, i), addr.slice(i + 1)] : [addr, ''];
}

/**
 * What changed between two versions of a route, in terms a person set:
 * the target or its port, Force HTTPS, a password, IP rules, headers.
 * Empty when none of these changed (or the text cannot be read).
 */
export function describeConfigChange(before: string, after: string): ConfigChange[] {
  const a = routeFacts(before);
  const b = routeFacts(after);
  if (!a || !b) return [];
  const out: ConfigChange[] = [];
  const from = a.upstreams.join(', ');
  const to = b.upstreams.join(', ');
  if (from !== to && from && to) {
    const [ha, pa] = splitHostPort(a.upstreams[0]);
    const [hb, pb] = splitHostPort(b.upstreams[0]);
    if (a.upstreams.length === 1 && b.upstreams.length === 1 && ha === hb && pa && pb) out.push({ kind: 'port', from: pa, to: pb });
    else out.push({ kind: 'upstream', from, to });
  }
  if (a.forceHttps !== b.forceHttps) out.push({ kind: 'forceHttps', on: b.forceHttps });
  if (a.basicAuth !== b.basicAuth) out.push({ kind: 'basicAuth', on: b.basicAuth });
  if (a.ipRules !== b.ipRules) out.push({ kind: 'ipRules' });
  if (a.headers !== b.headers) out.push({ kind: 'headers' });
  return out;
}
