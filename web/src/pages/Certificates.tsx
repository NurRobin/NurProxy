import { useCallback, useEffect, useMemo, useState, type MouseEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Download, History, KeyRound, MoreHorizontal, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { api } from '../lib/api';
import {
  canRenew, certNeedsAttention, daysLeft, formatDay, formatWhen, isImported, isStagingLeftover, isUntrusted, matchesCertFilter, renewDue, sortCertificates,
  type CertFilter, type CertificateView,
} from '../lib/certificates';
import { describeReason } from '../lib/reasons';
import { usePolling } from '../lib/usePolling';
import { cn } from '../lib/cn';
import CertificateChip from '../components/CertificateChip';
import { CertErrorCallout, UntrustedLine } from '../components/CertificateSection';
import { useCertificateDownload, useRenewCertificate } from '../components/useRenewCertificate';
import { activityLink } from '../lib/activity';
import ContextMenu, { type MenuState } from '../components/ContextMenu';
import LoadError from '../components/LoadError';
import EmptyState from '../components/EmptyState';
import Button, { Spinner } from '../components/Button';
import { Input } from '../components/Field';

const FILTERS: CertFilter[] = ['all', 'problems', 'expiring', 'staging', 'valid'];
const FILTER_LABEL: Record<CertFilter, string> = {
  all: 'certs.filterAll', problems: 'certs.filterProblems', expiring: 'certs.filterExpiring',
  staging: 'certs.filterStaging', valid: 'certs.filterValid',
};

function domainHref(id: number) {
  return `/domains?edit=${id}&tab=certificate`;
}

/** "in 54 days" + the date; red once expired. */
function Expiry({ cert }: { cert: CertificateView }) {
  const { t, i18n } = useTranslation();
  const days = daysLeft(cert);
  if (!cert.expires_at || days === null) return <span className="text-fg-faint">—</span>;
  const rel = days < 0 ? t('certs.daysAgo', { count: -days }) : days === 0 ? t('certs.today') : t('certs.inDays', { count: days });
  return (
    <span className="whitespace-nowrap">
      <span className={cn(days < 0 && 'text-danger-fg', cert.state === 'expiring' && 'text-warning-fg')}>{rel}</span>
      <span className="text-fg-faint"> · {formatDay(cert.expires_at, i18n.language)}</span>
    </span>
  );
}

function Issuer({ cert }: { cert: CertificateView }) {
  const { t } = useTranslation();
  const issuer = cert.issuer === 'self-signed' ? t('certs.selfSigned') : cert.issuer;
  // ACME and test mode go without saying (the dry-run banner covers the
  // latter); only an uploaded or adopted certificate names its source.
  const source = isImported(cert) ? t(`certs.source.${cert.source}`) : '';
  if (!issuer && !source) return <span className="text-fg-faint">—</span>;
  return (
    <span className="block min-w-0">
      <span className="block truncate text-fg" title={issuer}>{issuer || source}</span>
      {issuer && source && <span className="block text-xs text-fg-muted">{source}</span>}
    </span>
  );
}

/** The domains a certificate serves, linked to their certificate tab. */
function Domains({ cert }: { cert: CertificateView }) {
  const { t } = useTranslation();
  const shown = cert.domain_ids.slice(0, 3);
  const extra = cert.domain_ids.length - shown.length;
  // A host whose only domain has the same name needs no second line.
  if (cert.domain_ids.length === 1 && cert.domains[0] === cert.host) return null;
  return (
    <span className="flex flex-wrap gap-x-2 text-xs text-fg-muted">
      {shown.map((id, i) => (
        <Link key={id} to={domainHref(id)} className="hover:text-fg hover:underline">{cert.domains[i]}</Link>
      ))}
      {extra > 0 && <span>{t('certs.moreDomains', { count: extra })}</span>}
    </span>
  );
}

/** One line under a row with a problem: the cause in plain words, and when it retries. */
function ErrorLine({ cert }: { cert: CertificateView }) {
  const { t, i18n } = useTranslation();
  if (!cert.last_error) return null;
  const reason = describeReason(t, cert.last_error, 'cert');
  return (
    <p className={cn('text-xs', cert.state === 'missing' || cert.state === 'pending' ? 'text-warning-fg' : 'text-danger-fg')}>
      {reason.text}
      {cert.next_attempt_at && <span className="text-fg-muted"> · {t('certs.nextTry', { time: formatWhen(cert.next_attempt_at, i18n.language) })}</span>}
    </p>
  );
}

/** The error line of a row with its Details expander (cause, hint, next try, raw text). */
function DetailsToggle({ cert, open, onToggle }: { cert: CertificateView; open: boolean; onToggle: () => void }) {
  const { t } = useTranslation();
  if (!cert.last_error) return null;
  return (
    <div>
      {open ? <div className="mt-1"><CertErrorCallout cert={cert} /></div> : <ErrorLine cert={cert} />}
      <button type="button" onClick={onToggle} aria-expanded={open}
        className="mt-0.5 text-xs font-medium text-fg-muted underline-offset-2 hover:text-fg hover:underline">
        {open ? t('certs.hideDetails') : t('certs.details')}
      </button>
    </div>
  );
}

/**
 * Renew now: labelled where a renewal is due or something is wrong, an icon
 * with a tooltip elsewhere. An uploaded certificate says it gets replaced.
 */
function RenewButton({ cert, busy, onRenew }: { cert: CertificateView; busy: string; onRenew: (cert: CertificateView) => void }) {
  const { t, i18n } = useTranslation();
  const loading = busy === cert.host;
  // While the CA holds the host back the row already says when it retries.
  if (cert.state === 'backoff') return null;
  const label = isImported(cert) ? t('certs.replaceWithLe') : cert.expires_at ? t('certs.renewNow') : t('certs.issueNow');
  const labelled = renewDue(cert) && !isImported(cert);
  return (
    <Button variant="ghost" size="sm" loading={loading} disabled={!canRenew(cert) || (busy !== '' && !loading)}
      title={cert.next_attempt_at ? t('certs.renewBlocked', { time: formatWhen(cert.next_attempt_at, i18n.language) }) : labelled ? undefined : label}
      aria-label={labelled ? undefined : label}
      className={labelled ? undefined : 'w-8 px-0'}
      onClick={() => onRenew(cert)}>
      {!loading && <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
      {labelled && label}
    </Button>
  );
}

/**
 * One line under a certificate browsers warn about (self-signed, or staging
 * left over on a production instance). It carries the way out only when the
 * row's renew button is the unlabelled icon; next to a labelled "Renew now"
 * the link would be the same action twice.
 */
function TrustLine({ cert, onRenew }: { cert: CertificateView; onRenew: (cert: CertificateView) => void }) {
  const staging = isStagingLeftover(cert);
  if (cert.last_error || !(staging || isUntrusted(cert))) return null;
  const buttonSaysIt = renewDue(cert) && !isImported(cert);
  return (
    <UntrustedLine staging={staging} className={staging ? 'text-xs text-danger-fg' : 'text-xs text-warning-fg'}
      onReplace={canRenew(cert) && !buttonSaysIt ? () => onRenew(cert) : undefined} />
  );
}

/** "⋯" with the row's history and, for hosts with a certificate on file, its downloads. */
function RowMenu({ cert, onOpen }: { cert: CertificateView; onOpen: (e: MouseEvent<HTMLButtonElement>, cert: CertificateView) => void }) {
  const { t } = useTranslation();
  const label = t('certs.actions', { host: cert.host });
  return (
    <Button variant="ghost" size="sm" className="w-8 px-0" aria-label={label} title={label} aria-haspopup="menu"
      onClick={(e) => onOpen(e, cert)}>
      <MoreHorizontal className="h-4 w-4" aria-hidden="true" />
    </Button>
  );
}

export default function Certificates() {
  const { t, i18n } = useTranslation();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const [certs, setCerts] = useState<CertificateView[] | null>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [lastOkAt, setLastOkAt] = useState<number | null>(null);
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<string | null>(null);

  const filter = (FILTERS as string[]).includes(params.get('filter') ?? '') ? params.get('filter') as CertFilter : 'all';
  const setFilter = (f: CertFilter) => {
    const next = new URLSearchParams(params);
    if (f === 'all') next.delete('filter'); else next.set('filter', f);
    setParams(next, { replace: true });
  };

  const load = useCallback(() => {
    return api.listCertificates()
      .then((list) => { setCerts(list); setLoadError(null); setLastOkAt(Date.now()); })
      .catch((err) => setLoadError(err));
  }, []);
  usePolling(load, 30000, { topics: ['cert', 'domain'] });
  const { renew, busy, renewed, dialog: renewDialog } = useRenewCertificate(load, (host) => certs?.find((c) => c.host === host));
  const { download, dialog: downloadDialog } = useCertificateDownload();
  const [menu, setMenu] = useState<MenuState | null>(null);
  const openMenu = (e: MouseEvent<HTMLButtonElement>, c: CertificateView) => {
    e.stopPropagation();
    const r = e.currentTarget.getBoundingClientRect();
    const id = c.domain_ids[0];
    const onFile = !!c.expires_at && c.domain_ids.length > 0;
    setMenu({
      x: r.right - 220, y: r.bottom + 4,
      items: [
        ...(onFile ? [
          { label: t('certs.downloadChain'), icon: <Download className="h-4 w-4" />, onSelect: () => download(id, c.host, 'fullchain') },
          { label: t('certs.downloadKeyMenu'), icon: <KeyRound className="h-4 w-4" />, onSelect: () => download(id, c.host, 'key') },
        ] : []),
        // Certificate events are filed under the host name.
        { label: t('certs.history'), icon: <History className="h-4 w-4" />, onSelect: () => navigate(activityLink('certificate', c.host)) },
      ],
    });
  };

  // A renewed row moves to its new place in the expiry order; bring it into
  // view while it is highlighted.
  useEffect(() => {
    if (!renewed) return;
    const id = window.setTimeout(() => {
      document.querySelectorAll<HTMLElement>(`[data-cert-host="${CSS.escape(renewed)}"]`)
        .forEach((el) => { if (el.offsetParent) el.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); });
    }, 300);
    return () => window.clearTimeout(id);
  }, [renewed, certs]);

  const sorted = useMemo(() => sortCertificates(certs ?? []), [certs]);
  const q = query.trim().toLowerCase();
  const visible = sorted.filter((c) => matchesCertFilter(c, filter)
    && (!q || c.host.includes(q) || c.domains.some((d) => d.includes(q))));

  const header = <h1 className="font-display text-3xl font-bold tracking-tight text-fg">{t('certs.title')}</h1>;

  if (!certs) {
    return (
      <div className="space-y-6">
        {header}
        {loadError
          ? <LoadError error={loadError} onRetry={load} what={t('certs.listWhat')} />
          : <div className="flex justify-center py-16 text-fg-muted"><Spinner /></div>}
      </div>
    );
  }

  if (certs.length === 0) {
    return (
      <div className="space-y-6">
        {header}
        <EmptyState icon={<ShieldCheck className="h-6 w-6" />} title={t('certs.empty')} />
      </div>
    );
  }

  const count = (f: CertFilter) => certs.filter((c) => matchesCertFilter(c, f)).length;

  return (
    <div className="space-y-6">
      {header}

      {loadError != null && (
        <p className="flex flex-wrap items-center gap-x-2 text-sm text-warning-fg" role="status">
          {t('certs.stale', { time: lastOkAt ? formatWhen(new Date(lastOkAt).toISOString(), i18n.language) : '' })}
          <button type="button" onClick={load} className="font-medium underline underline-offset-2 hover:no-underline">{t('common.retry')}</button>
        </p>
      )}

      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-faint" aria-hidden="true" />
          <Input type="search" value={query} controlSize="sm" onChange={(e) => setQuery(e.target.value)}
            placeholder={t('certs.searchPh')} aria-label={t('certs.searchLabel')} className="h-10 pl-9 sm:h-8" />
        </div>
        <div className="flex flex-wrap gap-1.5" role="group" aria-label={t('certs.colState')}>
          {FILTERS.map((f) => {
            const n = count(f);
            const active = filter === f;
            // A filter that would show nothing, or exactly the full list, adds no choice.
            if (!active && f !== 'all' && (n === 0 || n === certs.length)) return null;
            return (
              <button key={f} type="button" onClick={() => setFilter(f)} aria-pressed={active}
                className={cn(
                  'inline-flex h-10 items-center gap-1.5 rounded-lg border px-3 text-sm font-medium transition-colors sm:h-8',
                  active ? 'border-accent bg-accent-soft text-fg' : 'border-border bg-surface text-fg-muted hover:bg-surface-2 hover:text-fg',
                )}>
                {t(FILTER_LABEL[f])}
                <span className={cn('tabular-nums text-xs', active ? 'text-fg-muted' : 'text-fg-faint')}>{n}</span>
              </button>
            );
          })}
        </div>
      </div>

      {visible.length === 0 ? (
        <p className="rounded-xl border border-dashed border-border-strong px-4 py-10 text-center text-sm text-fg-muted">{t('certs.emptyFilter')}</p>
      ) : (
        <>
          {/* Phone: one card per certificate. */}
          <ul className="space-y-2 sm:hidden">
            {visible.map((c) => (
              <li key={c.host} data-cert-host={c.host} className={cn('space-y-2 rounded-xl border p-3 shadow-card transition-colors duration-700',
                renewed === c.host ? 'border-success-border bg-success-soft' : 'bg-surface',
                renewed !== c.host && (certNeedsAttention(c) ? 'border-border-strong' : 'border-border'))}>
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    {c.domain_ids.length === 1
                      ? <Link to={domainHref(c.domain_ids[0])} className="break-all font-medium text-fg hover:underline">{c.host}</Link>
                      : <p className="break-all font-medium text-fg">{c.host}</p>}
                    <Domains cert={c} />
                  </div>
                  <CertificateChip cert={c} compact />
                </div>
                <DetailsToggle cert={c} open={expanded === c.host} onToggle={() => setExpanded(expanded === c.host ? null : c.host)} />
                <TrustLine cert={c} onRenew={renew} />
                {(c.expires_at || canRenew(c)) && (
                  <div className="flex items-center justify-between gap-2 text-sm">
                    <span className="min-w-0">{c.expires_at && <Expiry cert={c} />}</span>
                    <span className="flex flex-shrink-0 items-center gap-1">
                      <RenewButton cert={c} busy={busy} onRenew={renew} />
                      <RowMenu cert={c} onOpen={openMenu} />
                    </span>
                  </div>
                )}
                {(c.issuer || c.source) && <div className="text-sm"><Issuer cert={c} /></div>}
              </li>
            ))}
          </ul>

          <div className="hidden overflow-x-auto rounded-xl border border-border bg-surface shadow-card sm:block">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-border text-xs font-semibold uppercase tracking-wide text-fg-muted">
                <tr>
                  <th className="px-4 py-3">{t('certs.colHost')}</th>
                  <th className="px-4 py-3">{t('certs.colState')}</th>
                  <th className="px-4 py-3">{t('certs.colExpires')}</th>
                  <th className="px-4 py-3">{t('certs.colIssuer')}</th>
                  <th className="px-4 py-3"><span className="sr-only">{t('certs.renewNow')}</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {visible.map((c) => {
                  const open = expanded === c.host;
                  return (
                    <tr key={c.host} data-cert-host={c.host}
                      className={cn('align-top transition-colors duration-700', renewed === c.host ? 'bg-success-soft' : 'hover:bg-surface-2')}>
                      <td className="max-w-md px-4 py-3">
                        {c.domain_ids.length === 1
                          ? <Link to={domainHref(c.domain_ids[0])} className="break-all font-medium text-fg hover:underline">{c.host}</Link>
                          : <span className="break-all font-medium text-fg">{c.host}</span>}
                        <Domains cert={c} />
                        <div className="mt-1 empty:hidden">
                          <DetailsToggle cert={c} open={open} onToggle={() => setExpanded(open ? null : c.host)} />
                          <TrustLine cert={c} onRenew={renew} />
                        </div>
                      </td>
                      <td className="px-4 py-3"><CertificateChip cert={c} compact /></td>
                      <td className="px-4 py-3"><Expiry cert={c} /></td>
                      <td className="max-w-56 px-4 py-3"><Issuer cert={c} /></td>
                      <td className="px-4 py-2 text-right">
                        <span className="inline-flex items-center gap-1">
                          <RenewButton cert={c} busy={busy} onRenew={renew} />
                          <RowMenu cert={c} onOpen={openMenu} />
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
      <ContextMenu menu={menu} onClose={() => setMenu(null)} />
      {renewDialog}
      {downloadDialog}
    </div>
  );
}
