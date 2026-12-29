import { useCallback, useState, type ChangeEvent, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { Copy, Download, FileArchive, KeyRound, RefreshCw, Upload } from 'lucide-react';
import { api } from '../lib/api';
import {
  canRenew, daysLeft, formatDay, formatWhen, isFuture, isImported, isStagingLeftover, isUntrusted, renewProminent, uploadCertificate, uploadToast,
  type CertificateView,
} from '../lib/certificates';
import { describeReason } from '../lib/reasons';
import { copyText } from '../lib/clipboard';
import { usePolling } from '../lib/usePolling';
import { cn } from '../lib/cn';
import CertificateChip from './CertificateChip';
import DiskCertificates from './DiskCertificates';
import LoadError from './LoadError';
import Button, { Spinner } from './Button';
import Callout from './Callout';
import { Checkbox, Field, Textarea } from './Field';
import { useToast, errMessage } from './toast-context';
import { useCertificateDownload, useRenewCertificate } from './useRenewCertificate';

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-0.5 sm:grid-cols-[9rem_1fr] sm:gap-3">
      <dt className="text-xs text-fg-muted sm:text-sm">{label}</dt>
      <dd className="min-w-0 break-words text-sm text-fg">{children}</dd>
    </div>
  );
}

function CopyPath({ path }: { path: string }) {
  const { t } = useTranslation();
  const toast = useToast();
  return (
    <span className="flex min-w-0 items-center gap-1">
      <code className="min-w-0 truncate font-mono text-xs text-fg" title={path}>{path}</code>
      <button type="button" aria-label={t('certs.copy')} title={t('certs.copy')}
        onClick={async () => { if (await copyText(path)) toast.success(t('certs.copied')); }}
        className="flex h-7 w-7 flex-shrink-0 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg">
        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
    </span>
  );
}

/**
 * Why a self-signed (or left-over staging) certificate is a problem and the
 * way out, in one line. onReplace is left out where renewing is not possible
 * right now, and where the same action already sits right next to the line.
 */
export function UntrustedLine({ onReplace, className, staging = false }: { onReplace?: () => void; className?: string; staging?: boolean }) {
  const { t } = useTranslation();
  return (
    <p className={className}>
      {t(staging ? 'certs.stagingLeftoverWarning' : 'certs.selfSignedWarning')}
      {onReplace && (
        <>
          {' '}
          <button type="button" onClick={onReplace}
            className="font-semibold underline decoration-current/60 underline-offset-2 hover:decoration-2">
            {t(staging ? 'certs.stagingLeftoverFix' : 'certs.untrustedFix')} →
          </button>
        </>
      )}
    </p>
  );
}

/** Last failure of the host: translated cause, next step, and the raw text on demand. */
export function CertErrorCallout({ cert }: { cert: CertificateView }) {
  const { t, i18n } = useTranslation();
  const [open, setOpen] = useState(false);
  if (!cert.last_error) return null;
  const reason = describeReason(t, cert.last_error, 'cert');
  const when = [
    cert.last_error_at ? t('certs.since', { time: formatWhen(cert.last_error_at, i18n.language) }) : '',
    cert.next_attempt_at ? t('certs.nextTry', { time: formatWhen(cert.next_attempt_at, i18n.language) }) : '',
  ].filter(Boolean).join(' · ');
  const tone = cert.state === 'missing' || cert.state === 'pending' ? 'warning' : 'danger';
  return (
    <Callout tone={tone} title={reason.text}>
      {reason.hint && <p>{reason.hint}</p>}
      <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
        {when && <span>{when}</span>}
        {reason.helpHref && <Link to={reason.helpHref}>{t('certs.learnMore')}</Link>}
        <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open}
          className="font-semibold underline decoration-current/60 underline-offset-2 hover:decoration-2">
          {open ? t('certs.hideRawText') : t('certs.rawText')}
        </button>
      </p>
      {open && <p className="mt-1 break-words font-mono text-xs">{cert.last_error}</p>}
    </Callout>
  );
}

function UploadForm({ domainId, initialKeep, onDone, onCancel }: { domainId: number; initialKeep: boolean; onDone: () => void; onCancel: () => void }) {
  const { t, i18n } = useTranslation();
  const toast = useToast();
  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');
  const [keep, setKeep] = useState(initialKeep);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  const readFile = (set: (v: string) => void) => async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (f) set(await f.text());
    e.target.value = '';
  };

  const save = async () => {
    setSaving(true);
    setError('');
    try {
      const res = await uploadCertificate(domainId, certPem, keyPem, keep);
      const done = uploadToast(res);
      toast.success(t(done.key, {
        date: formatDay(done.expires, i18n.language),
        replace: done.replace ? formatDay(done.replace, i18n.language) : '',
      }));
      if (res.warning) toast.push(describeReason(t, res.warning, 'cert').text, 'info');
      onDone();
    } catch (err) {
      setError(describeReason(t, errMessage(err, '').replace(/^certificate rejected:\s*/i, ''), 'cert').text);
    } finally {
      setSaving(false);
    }
  };

  const fileButton = (accept: string, set: (v: string) => void) => (
    <label className="cursor-pointer text-xs font-medium text-accent underline-offset-2 hover:underline">
      {t('certs.uploadFile')}
      <input type="file" accept={accept} className="sr-only" onChange={readFile(set)} />
    </label>
  );

  return (
    <div className="space-y-3 rounded-lg border border-border p-3">
      <Field label={t('certs.uploadCert')} htmlFor={`cert-pem-${domainId}`} hint={fileButton('.pem,.crt,.cer,.txt', setCertPem)}>
        <Textarea id={`cert-pem-${domainId}`} rows={4} spellCheck={false} value={certPem}
          onChange={(e) => setCertPem(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" className="font-mono text-xs" />
      </Field>
      <Field label={t('certs.uploadKey')} htmlFor={`key-pem-${domainId}`} hint={fileButton('.pem,.key,.txt', setKeyPem)}>
        <Textarea id={`key-pem-${domainId}`} rows={4} spellCheck={false} autoComplete="off" value={keyPem}
          onChange={(e) => setKeyPem(e.target.value)} placeholder="-----BEGIN PRIVATE KEY-----" className="font-mono text-xs" />
      </Field>
      <Checkbox label={t('certs.uploadKeep')} checked={keep} onChange={(e) => setKeep(e.target.checked)} />
      {error && <p role="alert" className="text-sm text-danger-fg">{t('certs.uploadFailed')}: {error}</p>}
      <div className="flex justify-end gap-2">
        <Button variant="ghost" size="sm" onClick={onCancel}>{t('common.cancel')}</Button>
        <Button size="sm" loading={saving} disabled={!certPem.trim() || !keyPem.trim()} onClick={save}>{t('certs.uploadSave')}</Button>
      </div>
    </div>
  );
}

/**
 * Certificate tab of the domain dialog (F4): what serves this domain, until
 * when, from whom, what went wrong last, and the ways to fix it (renew, upload,
 * use one found on an agent).
 */
export default function CertificateSection({ domainId, onChanged }: { domainId: number; onChanged?: () => void }) {
  const { t, i18n } = useTranslation();
  const toast = useToast();
  const [cert, setCert] = useState<CertificateView | null>(null);
  const [keepSaving, setKeepSaving] = useState(false);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [uploading, setUploading] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  const [diskOffers, setDiskOffers] = useState(false);

  const load = useCallback(() => {
    return api.getDomainCertificate(domainId)
      .then((c) => { setCert(c); setLoadError(null); })
      .catch((err) => setLoadError(err));
  }, [domainId]);
  usePolling(load, 15000, { topics: ['cert', 'domain'] });

  const changed = useCallback(() => {
    load();
    setReloadKey((k) => k + 1);
    onChanged?.();
  }, [load, onChanged]);
  const { renew, busy, dialog: renewDialog } = useRenewCertificate(changed, (host) => (cert?.host === host ? cert : undefined), load);
  const { download, dialog: downloadDialog } = useCertificateDownload();

  const setKeep = async (keep: boolean) => {
    if (!cert) return;
    const before = cert;
    setCert({ ...cert, keep_imported: keep });
    setKeepSaving(true);
    try {
      await api.setCertificateKeep(domainId, keep);
      toast.success(keep
        ? t('certs.keepOn', { host: cert.host })
        : t('certs.keepOff', { host: cert.host, date: cert.expires_at ? formatDay(new Date(Date.parse(cert.expires_at) - 30 * 86400000).toISOString(), i18n.language) : '' }));
      changed();
    } catch (err) {
      setCert(before);
      toast.error(`${t('certs.keepFailed')}: ${describeReason(t, errMessage(err, ''), 'cert').text}`);
    } finally {
      setKeepSaving(false);
    }
  };

  if (!cert) {
    if (loadError) return <LoadError error={loadError} onRetry={load} what={t('certs.loadFailed')} />;
    return <div className="flex justify-center py-8 text-fg-muted"><Spinner /></div>;
  }

  if (cert.state === 'none') {
    return <p className="text-sm text-fg-muted">{t('certs.noneText')}</p>;
  }

  const days = daysLeft(cert);
  const wildcardConsumer = cert.host.startsWith('*.');
  const issuer = cert.issuer === 'self-signed' ? t('certs.selfSigned') : cert.issuer;
  const sourceLabel = cert.source ? t(`certs.source.${cert.source}`) : '';
  const adoptedAgent = cert.adopted_from?.split(':')[0];
  const imported = isImported(cert);
  // Labelled and bordered only when renewing is due or something failed;
  // otherwise a quiet text button, as on the list.
  const prominent = renewProminent(cert);
  const renewLabel = imported ? t('certs.replaceWithLe')
    : !cert.expires_at ? t('certs.issueNow')
      : prominent ? t('certs.renewNow') : t('certs.renewQuiet');
  const hasCert = !!cert.expires_at;
  // While issuance waits for the operator to pick a certificate found on a
  // host, the list of those certificates carries the one "order a new one
  // instead" action; a second issue button up here would do the same.
  const waitsForAdoption = !wildcardConsumer && cert.state === 'pending' && !!cert.adoption_hold_until && diskOffers;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <CertificateChip cert={cert} compact />
        <div className="flex flex-wrap gap-2">
          {!wildcardConsumer && !uploading && (
            <Button variant="ghost" size="sm" onClick={() => setUploading(true)}>
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />{t('certs.upload')}
            </Button>
          )}
          {!waitsForAdoption && (
            <Button variant={prominent ? 'secondary' : 'ghost'} size="sm" loading={busy === cert.host} disabled={!canRenew(cert)}
              title={cert.next_attempt_at ? t('certs.renewBlocked', { time: formatWhen(cert.next_attempt_at, i18n.language) }) : undefined}
              onClick={() => renew(cert)}>
              {busy !== cert.host && prominent && <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}{renewLabel}
            </Button>
          )}
        </div>
      </div>

      <CertErrorCallout cert={cert} />
      {/* The way out of both states is the renew button in the header above. */}
      {cert.staging && <Callout tone="warning">{t(isStagingLeftover(cert) ? 'certs.stagingLeftoverWarning' : 'certs.stagingWarning')}</Callout>}
      {isUntrusted(cert) && (
        <Callout tone="warning"><UntrustedLine /></Callout>
      )}
      {cert.state === 'pending' && (
        <p className="text-sm text-fg-muted">
          {cert.adoption_hold_until ? t('certs.holdText', { time: formatWhen(cert.adoption_hold_until, i18n.language) }) : t('certs.pendingText')}
        </p>
      )}

      {uploading && <UploadForm domainId={domainId} initialKeep={!!cert.keep_imported} onCancel={() => setUploading(false)} onDone={() => { setUploading(false); changed(); }} />}

      <dl className="space-y-2">
        {cert.expires_at && (
          <Row label={t('certs.fieldExpires')}>
            <span className={cn(days !== null && days < 0 && 'text-danger-fg', cert.state === 'expiring' && 'text-warning-fg')}>
              {days === null ? '' : days < 0 ? t('certs.daysAgo', { count: -days }) : days === 0 ? t('certs.today') : t('certs.inDays', { count: days })}
            </span>
            <span className="text-fg-muted"> · {formatDay(cert.expires_at, i18n.language)}</span>
          </Row>
        )}
        {imported && hasCert ? (
          <Row label={t('certs.fieldRenewal')}>
            <span className={cn(cert.keep_imported && cert.state === 'expiring' && 'text-warning-fg')}>
              {cert.keep_imported
                ? t('certs.keptRenewal', { date: formatDay(cert.expires_at!, i18n.language) })
                : cert.renew_after && isFuture(cert.renew_after)
                  ? t('certs.replacedFrom', { date: formatDay(cert.renew_after, i18n.language) })
                  : t('certs.replacedNext')}
            </span>
            <span className="mt-1.5 block">
              <Checkbox label={t('certs.keep')} checked={!!cert.keep_imported} disabled={keepSaving}
                onChange={(e) => void setKeep(e.target.checked)} />
            </span>
          </Row>
        ) : cert.renew_after && isFuture(cert.renew_after) && (cert.state === 'valid' || cert.state === 'expiring') && (
          <Row label={t('certs.fieldRenews')}>{formatDay(cert.renew_after, i18n.language)}</Row>
        )}
        {issuer && <Row label={t('certs.fieldIssuer')}>{issuer}</Row>}
        {sourceLabel && (
          <Row label={t('certs.fieldSource')}>
            {sourceLabel}{adoptedAgent && <span className="text-fg-muted"> · {adoptedAgent}</span>}
          </Row>
        )}
        {wildcardConsumer ? (
          <Row label={t('certs.fieldNames')}>{t('certs.wildcardShared', { host: cert.host, count: cert.domain_ids.length })}</Row>
        ) : cert.names.length > 1 && (
          <Row label={t('certs.fieldNames')}>{cert.names.join(', ')}</Row>
        )}
        {cert.cert_path && (
          <>
            <Row label={t('certs.fieldPath')}><CopyPath path={cert.cert_path} /></Row>
            {cert.key_path && <Row label={t('certs.fieldKeyPath')}><CopyPath path={cert.key_path} /></Row>}
            <p className="text-xs text-fg-faint sm:pl-[calc(9rem+0.75rem)]">{cert.path_agent ? t('certs.pathHintOn', { agent: cert.path_agent }) : t('certs.pathHint')}</p>
          </>
        )}
      </dl>

      {hasCert && (
        <div className="flex flex-wrap gap-2">
          <Button variant="ghost" size="sm" onClick={() => download(domainId, cert.host, 'fullchain')}>
            <Download className="h-3.5 w-3.5" aria-hidden="true" />{t('certs.downloadChain')}
          </Button>
          <Button variant="ghost" size="sm" onClick={() => download(domainId, cert.host, 'key')}>
            <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />{t('certs.downloadKey')}
          </Button>
          <Button variant="ghost" size="sm" onClick={() => download(domainId, cert.host, 'zip')}>
            <FileArchive className="h-3.5 w-3.5" aria-hidden="true" />{t('certs.exportZip')}
          </Button>
          <Button variant="ghost" size="sm" onClick={() => download(domainId, cert.host, 'zip-key')}>
            <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />{t('certs.exportZipKey')}
          </Button>
        </div>
      )}
      {renewDialog}
      {downloadDialog}

      {!wildcardConsumer && (
        <DiskCertificates domainId={domainId} adoptedFrom={cert.adopted_from} reloadKey={reloadKey}
          holdUntil={cert.state === 'pending' ? cert.adoption_hold_until : undefined} onChanged={changed} onOffers={setDiskOffers} />
      )}
    </div>
  );
}
