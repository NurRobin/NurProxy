import { createElement, useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api, ApiError } from '../lib/api';
import { useFollowUp, useLatest } from '../lib/useFollowUp';
import { formatWhen, isImported, renewEarlyDays, type CertificateView } from '../lib/certificates';
import { describeReason } from '../lib/reasons';
import ConfirmDialog from './ConfirmDialog';
import { useToast, errMessage } from './toast-context';

type RenewTarget = Pick<CertificateView, 'host' | 'source' | 'state' | 'expires_at' | 'renew_after' | 'staging' | 'self_signed' | 'keep_imported'>;

interface Pending { cert: RenewTarget; replace: boolean; early: number | null }

/**
 * "Renew now" for one certificate, with the result as a toast in plain words.
 * An uploaded certificate is only replaced after a confirmation, and so is a
 * renewal before the renewal window (it counts against the Let's Encrypt
 * limit). busy is the host being renewed ('' when idle), renewed the host that
 * was just renewed (for a short highlight), dialog the confirmation to render.
 * onDone runs after every attempt so the caller reloads what it shows. A
 * renewal that still runs is followed up with quick reloads until `current`
 * (what the caller shows for a host) has a new expiry or a failure; those
 * reloads use `reload` when given, else onDone.
 */
export function useRenewCertificate(
  onDone: () => unknown,
  current?: (host: string) => Pick<CertificateView, 'state' | 'expires_at'> | undefined,
  reload?: () => unknown,
) {
  const { t, i18n } = useTranslation();
  const toast = useToast();
  const [busy, setBusy] = useState('');
  const [renewed, setRenewed] = useState('');
  const [pending, setPending] = useState<Pending | null>(null);
  const startFollowUp = useFollowUp();
  const currentNow = useLatest(current);
  // The highlight of a renewed row fades after a few seconds.
  useEffect(() => {
    if (!renewed) return;
    const id = window.setTimeout(() => setRenewed(''), 4000);
    return () => window.clearTimeout(id);
  }, [renewed]);

  const run = useCallback(async (cert: RenewTarget, replace: boolean) => {
    const host = cert.host;
    setBusy(host);
    try {
      const res = await api.renewCertificate(host, replace);
      if (res.done) {
        toast.success(t('certs.renewDone', { host }));
        setRenewed(host);
      } else {
        toast.push(t('certs.renewRunning', { host }), 'info');
        const before = cert.expires_at;
        startFollowUp(`renew-${host}`, reload ?? onDone, {
          settled: () => {
            const now = currentNow.current?.(host);
            return !!now && (now.expires_at !== before || now.state === 'failed' || now.state === 'backoff');
          },
        });
      }
    } catch (err) {
      const data = err instanceof ApiError ? (err.data as { next_attempt_at?: string; code?: string } | undefined) : undefined;
      if (err instanceof ApiError && err.status === 409 && data?.code === 'imported') {
        // The certificate became an upload since the page loaded: ask now.
        setPending({ cert: { ...cert, source: 'imported' }, replace: true, early: null });
      } else if (err instanceof ApiError && err.status === 409) {
        toast.push(data?.next_attempt_at
          ? t('certs.renewBlocked', { time: formatWhen(data.next_attempt_at, i18n.language) })
          : t('certs.renewNothing', { host }), 'info');
      } else {
        const msg = errMessage(err, '');
        if (msg) toast.error(`${t('certs.renewFailed', { host })}: ${describeReason(t, msg, 'cert').text}`);
      }
    } finally {
      setBusy('');
      onDone();
    }
  }, [t, i18n.language, toast, onDone, reload, startFollowUp, currentNow]);

  const renew = useCallback((cert: RenewTarget) => {
    const replace = isImported(cert);
    const early = renewEarlyDays(cert);
    if (replace || early !== null) {
      setPending({ cert, replace, early });
      return;
    }
    void run(cert, false);
  }, [run]);

  const confirm = () => {
    if (!pending) return;
    const { cert, replace } = pending;
    setPending(null);
    void run(cert, replace);
  };

  const message = pending
    ? [pending.replace ? t('certs.replaceText', { host: pending.cert.host }) : '',
      pending.early !== null ? t('certs.renewEarlyText', { count: pending.early }) : '']
      .filter(Boolean).join('\n\n')
    : '';

  const dialog = createElement(ConfirmDialog, {
    open: pending !== null,
    onClose: () => setPending(null),
    onConfirm: confirm,
    title: pending?.replace ? t('certs.replaceTitle') : t('certs.renewEarlyTitle', { host: pending?.cert.host ?? '' }),
    message,
    confirmLabel: pending?.replace ? t('certs.replaceConfirm') : t('certs.renewConfirm'),
  });

  return { renew, busy, renewed, dialog };
}

/** Saves blob under filename through a temporary link. */
function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** What the certificate download offers: the PEM full chain or key, or a ZIP without or with the key. */
export type CertificateDownloadPart = 'fullchain' | 'key' | 'zip' | 'zip-key';

/**
 * Download of the certificate serving a domain. The full chain and the ZIP
 * without key save right away; anything with the private key only after a
 * confirmation. Render dialog once.
 */
export function useCertificateDownload() {
  const { t } = useTranslation();
  const toast = useToast();
  const [keyFor, setKeyFor] = useState<{ domainId: number; host: string; part: 'key' | 'zip-key' } | null>(null);
  const [loading, setLoading] = useState(false);

  const fetchAndSave = useCallback(async (domainId: number, part: CertificateDownloadPart) => {
    try {
      const { blob, filename } = part === 'zip' || part === 'zip-key'
        ? await api.exportDomainCertificateZip(domainId, part === 'zip-key')
        : await api.downloadDomainCertificate(domainId, part);
      saveBlob(blob, filename);
    } catch (err) {
      const msg = errMessage(err, '');
      if (msg) toast.error(`${t('certs.downloadFailed')}: ${describeReason(t, msg, 'cert').text}`);
    }
  }, [t, toast]);

  const download = useCallback((domainId: number, host: string, part: CertificateDownloadPart) => {
    if (part === 'key' || part === 'zip-key') setKeyFor({ domainId, host, part });
    else void fetchAndSave(domainId, part);
  }, [fetchAndSave]);

  const zip = keyFor?.part === 'zip-key';
  const dialog = createElement(ConfirmDialog, {
    open: keyFor !== null,
    onClose: () => setKeyFor(null),
    onConfirm: async () => {
      if (!keyFor) return;
      setLoading(true);
      await fetchAndSave(keyFor.domainId, keyFor.part);
      setLoading(false);
      setKeyFor(null);
    },
    title: zip ? t('certs.exportZipKeyTitle') : t('certs.downloadKeyTitle'),
    message: t('certs.downloadKeyText', { host: keyFor?.host ?? '' }),
    confirmLabel: zip ? t('certs.exportZipKeyConfirm') : t('certs.downloadKeyConfirm'),
    loading,
  });

  return { download, dialog };
}
