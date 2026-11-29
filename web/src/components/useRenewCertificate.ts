import { useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api, ApiError } from '../lib/api';
import { formatWhen } from '../lib/certificates';
import { describeReason } from '../lib/reasons';
import { useToast, errMessage } from './toast-context';

/**
 * "Renew now" for one certificate host, with the result as a toast in plain
 * words. busy is the host being renewed ('' when idle); onDone runs after every
 * attempt so the caller reloads what it shows.
 */
export function useRenewCertificate(onDone: () => void) {
  const { t, i18n } = useTranslation();
  const toast = useToast();
  const [busy, setBusy] = useState('');

  const renew = useCallback(async (host: string) => {
    setBusy(host);
    try {
      const res = await api.renewCertificate(host);
      if (res.done) toast.success(t('certs.renewDone', { host }));
      else toast.push(t('certs.renewRunning', { host }), 'info');
    } catch (err) {
      const data = err instanceof ApiError ? (err.data as { next_attempt_at?: string } | undefined) : undefined;
      if (err instanceof ApiError && err.status === 409) {
        toast.push(data?.next_attempt_at
          ? t('certs.renewBlocked', { time: formatWhen(data.next_attempt_at, i18n.language) })
          : t('certs.renewNothing', { host }), 'info');
      } else {
        const msg = errMessage(err, '');
        if (msg) toast.error(`${t('certs.renewFailed', { host })}: ${describeReason(t, msg).text}`);
      }
    } finally {
      setBusy('');
      onDone();
    }
  }, [t, i18n.language, toast, onDone]);

  return { renew, busy };
}
