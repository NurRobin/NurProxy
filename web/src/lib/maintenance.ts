// A domain's maintenance mode (REQ-775). The server is the authority on
// times, addresses and page size; these helpers only keep the form honest.

/** The maintenance fields every domain carries. */
export interface DomainMaintenance {
  enabled: boolean;
  /** RFC 3339; maintenance switches off then. Absent: no end time. */
  until?: string;
  allow?: string[];
}

/** GET/PUT /domains/{id}/maintenance. */
export interface MaintenanceView {
  enabled: boolean;
  until?: string;
  allow: string[];
  /** In maintenance now: switched on and the end time not reached. */
  active: boolean;
  page: { set: boolean; html?: string; digest?: string; size?: number; updated_at?: string };
  max_bytes: number;
  /** The standard maintenance page NurProxy ships. */
  default_html: string;
  /** Agents serving the domain that cannot render maintenance yet. */
  unsupported_agents: string[];
}

/** PUT body: a field left out keeps its value. */
export interface MaintenanceUpdate {
  enabled?: boolean;
  /** null removes the end time. */
  until?: string | null;
  allow?: string[];
  /** null goes back to the standard page. */
  html?: string | null;
}

/** The form the domain dialog edits. */
export interface MaintenanceForm {
  enabled: boolean;
  /** datetime-local value ("2026-12-24T18:00"), '' for no end time. */
  until: string;
  /** One address or range per line. */
  allow: string;
  /** The own page, or null for the standard page. */
  html: string | null;
}

/** Whether a domain is in maintenance at now (ms since epoch). */
export function maintenanceActive(m: DomainMaintenance | undefined, now: number): boolean {
  if (!m?.enabled) return false;
  if (!m.until) return true;
  const end = Date.parse(m.until);
  return Number.isNaN(end) || end > now;
}

const pad = (n: number) => String(n).padStart(2, '0');

/** An RFC 3339 time as a datetime-local value in the browser's time zone. */
export function toLocalInput(iso: string | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** A datetime-local value (browser time zone) as RFC 3339 UTC; '' for none or an invalid value. */
export function fromLocalInput(local: string): string {
  if (!local) return '';
  const d = new Date(local);
  if (Number.isNaN(d.getTime())) return '';
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** The allow list of a textarea: one entry per line or comma, trimmed, without empty lines. */
export function parseAllow(text: string): string[] {
  return text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
}

export function maintenanceForm(v: MaintenanceView): MaintenanceForm {
  return { enabled: v.enabled, until: toLocalInput(v.until), allow: v.allow.join('\n'), html: v.page.set ? v.page.html ?? '' : null };
}

/** UTF-8 size of html, the unit the server's limit counts in. */
function htmlBytes(html: string): number {
  return new TextEncoder().encode(html).length;
}

/**
 * The problem that keeps the form from being saved, or ''. Like the server,
 * the end time is checked only when it is sent or maintenance is being
 * switched on: a stored end time that has just passed (or lies in the
 * current minute, which the datetime-local value cuts off) must not block
 * another change.
 */
export function maintenanceProblem(v: MaintenanceView, f: MaintenanceForm, now: number): '' | 'untilPast' | 'pageEmpty' | 'pageTooLarge' {
  const base = maintenanceForm(v);
  if (f.enabled && f.until && (f.until !== base.until || !base.enabled)) {
    const end = Date.parse(fromLocalInput(f.until));
    if (Number.isNaN(end) || end <= now) return 'untilPast';
  }
  if (f.html !== null) {
    if (f.html.trim() === '') return 'pageEmpty';
    if (htmlBytes(f.html) > v.max_bytes) return 'pageTooLarge';
  }
  return '';
}

/** The PUT body that turns view into form: only what changed. */
export function maintenanceUpdate(v: MaintenanceView, f: MaintenanceForm): MaintenanceUpdate {
  const out: MaintenanceUpdate = {};
  const base = maintenanceForm(v);
  if (f.enabled !== base.enabled) out.enabled = f.enabled;
  // Switching off drops the end time on the server anyway.
  if (f.enabled && f.until !== base.until) out.until = f.until ? fromLocalInput(f.until) : null;
  const allow = parseAllow(f.allow);
  if (allow.join('\n') !== parseAllow(base.allow).join('\n')) out.allow = allow;
  if (f.html !== base.html) out.html = f.html;
  return out;
}
