// The global custom error page as the settings card edits it. The server is
// the authority on size and encoding; these helpers only keep the form honest.

export type ErrorPageMode = 'builtin' | 'custom';

export interface ErrorPageSetting {
  enabled: boolean;
  mode: ErrorPageMode;
  /** The operator's own page; kept while the built-in page is selected. */
  html?: string;
}

export interface ErrorPageView extends ErrorPageSetting {
  /** The page NurProxy ships, for the preview and as a starting point. */
  default_html: string;
  /** Size limit of a custom page in bytes (UTF-8). */
  max_bytes: number;
}

/** UTF-8 size of html, the unit the server's limit counts in. */
export function htmlBytes(html: string): number {
  return new TextEncoder().encode(html).length;
}

/** The problem that keeps a form from being saved, or '' when it can be. */
export function errorPageProblem(form: ErrorPageSetting, maxBytes: number): '' | 'empty' | 'tooLarge' {
  if (form.mode !== 'custom') return '';
  const html = form.html ?? '';
  if (html.trim() === '') return 'empty';
  if (htmlBytes(html) > maxBytes) return 'tooLarge';
  return '';
}

/** Whether two settings store the same thing. */
export function sameErrorPage(a: ErrorPageSetting, b: ErrorPageSetting): boolean {
  return a.enabled === b.enabled && a.mode === b.mode && (a.html ?? '') === (b.html ?? '');
}

/** The HTML a setting serves: the operator's page in custom mode, else the shipped one. */
export function servedHtml(form: ErrorPageSetting, defaultHtml: string): string {
  return form.mode === 'custom' ? form.html ?? '' : defaultHtml;
}

/** A domain's own error page (AC-768.2), as the domain dialog edits it. */
export interface DomainErrorPageView {
  /** Whether the domain has its own page; without one it shows the global page. */
  set: boolean;
  html?: string;
  digest?: string;
  size?: number;
  updated_at?: string;
  max_bytes: number;
  /** The page NurProxy ships, as a starting point. */
  default_html: string;
  /** Agents serving the domain that cannot serve custom error pages. */
  unsupported_agents: string[];
}

/** The stored draft of a view: its HTML, or null without an own page. */
export function domainErrorPageDraft(view: DomainErrorPageView): string | null {
  return view.set ? view.html ?? '' : null;
}

/** The problem that keeps a domain page draft from being saved, or ''. null means no own page. */
export function domainErrorPageProblem(html: string | null, maxBytes: number): '' | 'empty' | 'tooLarge' {
  if (html === null) return '';
  return errorPageProblem({ enabled: true, mode: 'custom', html }, maxBytes);
}
