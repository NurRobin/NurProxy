import { useTranslation } from 'react-i18next';
import type { CertificateState } from '../lib/types';
import { certStateLabel, daysLeft, isStagingLeftover, isUntrusted, type CertificateView } from '../lib/certificates';
import { cn } from '../lib/cn';

const TONE: Record<CertificateState, { badge: string; dot: string; pulse?: boolean }> = {
  valid: { badge: 'bg-success-soft text-success-fg', dot: 'bg-success' },
  expiring: { badge: 'bg-warning-soft text-warning-fg', dot: 'bg-warning' },
  expired: { badge: 'bg-danger-soft text-danger-fg', dot: 'bg-danger' },
  failed: { badge: 'bg-danger-soft text-danger-fg', dot: 'bg-danger' },
  backoff: { badge: 'bg-danger-soft text-danger-fg', dot: 'bg-danger' },
  missing: { badge: 'bg-warning-soft text-warning-fg', dot: 'bg-warning' },
  pending: { badge: 'bg-info-soft text-info-fg', dot: 'bg-info', pulse: true },
  none: { badge: 'bg-surface-2 text-fg-muted', dot: 'bg-fg-faint' },
};

/**
 * State of a certificate as a pill. compact: the state alone (tables, rows);
 * otherwise a valid or expiring certificate also says how long it has left.
 * A staging certificate gets a second "Staging" pill: valid but untrusted;
 * left over on a production instance the pill is red, because it is a problem.
 * A valid self-signed one reads "Not trusted" in yellow instead of "Valid";
 * in any other state it gets that as a second pill.
 */
export default function CertificateChip({ cert, compact = false }: { cert?: CertificateView; compact?: boolean }) {
  const { t } = useTranslation();
  if (!cert) return <span className="text-xs text-fg-faint">—</span>;
  const untrusted = isUntrusted(cert);
  const replaceValid = untrusted && cert.state === 'valid';
  const tone = replaceValid ? TONE.expiring : TONE[cert.state] ?? TONE.none;
  const days = daysLeft(cert);
  // Left over on production, a staging certificate is a problem: no green "Valid" next to it.
  const stagingOnly = isStagingLeftover(cert) && cert.state === 'valid' && !untrusted;
  const withDays = !compact && days !== null && days >= 0 && (cert.state === 'valid' || cert.state === 'expiring');
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      {!stagingOnly && (
        <span title={replaceValid ? t('certs.notTrustedTitle') : undefined}
          className={cn('inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium', tone.badge)}>
          <span className={cn('h-1.5 w-1.5 rounded-full', tone.dot, tone.pulse && 'animate-pulse')} aria-hidden="true" />
          {replaceValid ? t('certs.notTrusted') : certStateLabel(t, cert)}
          {withDays && <span className="font-normal opacity-80">· {days === 0 ? t('certs.today') : t('certs.inDays', { count: days })}</span>}
        </span>
      )}
      {untrusted && !replaceValid && (
        <span title={t('certs.notTrustedTitle')}
          className="inline-flex items-center whitespace-nowrap rounded-full bg-warning-soft px-2 py-0.5 text-xs font-medium text-warning-fg">
          {t('certs.notTrusted')}
        </span>
      )}
      {cert.staging && (
        <span title={t('certs.stagingTitle')}
          className={cn('inline-flex items-center whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium',
            isStagingLeftover(cert) ? 'bg-danger-soft text-danger-fg' : 'bg-warning-soft text-warning-fg')}>
          {t('certs.staging')}
        </span>
      )}
    </span>
  );
}
