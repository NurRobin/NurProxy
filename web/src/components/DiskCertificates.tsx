import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { CircleCheck } from 'lucide-react';
import { api } from '../lib/api';
import type { CertCandidate, CertCandidates } from '../lib/types';
import { formatDay } from '../lib/certificates';
import { describeReason } from '../lib/reasons';
import Button from './Button';
import { useToast, errMessage } from './toast-context';

/** Whether this candidate is the certificate the domain now serves. */
function inUse(c: CertCandidate, adoptedFrom?: string): boolean {
  return !!adoptedFrom && adoptedFrom === `${c.agent_name}:${c.cert_path}`;
}

/**
 * Certificates the agents found on their hosts for this domain (#80). Using
 * one asks the agent to upload that bundle; NurProxy then serves and later
 * renews it instead of ordering a duplicate. Renders nothing when no agent
 * reports a matching certificate.
 */
export default function DiskCertificates({ domainId, adoptedFrom, holdUntil, reloadKey, onChanged, onOffers }: {
  domainId: number;
  /** "agent:path" of the adopted certificate in use, from the certificate info. */
  adoptedFrom?: string;
  /** Issuance waits for an adoption until then; offers "order a new one instead". */
  holdUntil?: string;
  reloadKey?: number;
  onChanged: () => void;
  /** Told whether the panel shows anything (and with it its own "issue instead" action). */
  onOffers?: (shown: boolean) => void;
}) {
  const { t, i18n } = useTranslation();
  const toast = useToast();
  const [data, setData] = useState<CertCandidates | null>(null);
  const [adopting, setAdopting] = useState('');
  const [issuing, setIssuing] = useState(false);

  const load = useCallback(() => {
    api.getCertCandidates(domainId).then(setData).catch(() => setData(null));
  }, [domainId]);
  useEffect(() => { load(); }, [load, reloadKey]);

  // Agents rescan their disks every few minutes. Ask the serving agent for a
  // fresh scan once per domain and look again when its report is in.
  const servingAgent = data?.serving_agent_id ?? '';
  useEffect(() => {
    if (!servingAgent) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    api.detectAgent(servingAgent)
      .then(() => { if (!cancelled) timer = setTimeout(load, 5000); })
      .catch(() => {
        // An older or disconnected agent rescans on its own schedule.
      });
    return () => { cancelled = true; clearTimeout(timer); };
  }, [servingAgent, load]);

  const shown = !!data && (data.candidates.length > 0 || data.hints.length > 0);
  useEffect(() => { onOffers?.(shown); }, [shown, onOffers]);

  if (!data || !shown) return null;

  const adopt = async (c: CertCandidate) => {
    setAdopting(c.fingerprint ?? '');
    try {
      const res = await api.adoptCertificate(domainId, c.fingerprint ?? '', c.agent_id);
      toast.success(t('domains.diskCertAdopted', { date: formatDay(res.expires_at, i18n.language) }));
      if (res.warning) toast.push(describeReason(t, res.warning, 'cert').text, 'info');
      load();
      onChanged();
    } catch (err) {
      toast.error(`${t('domains.diskCertAdoptFailed')}: ${describeReason(t, errMessage(err, ''), 'cert').text}`);
    } finally {
      setAdopting('');
    }
  };

  const issueNow = async () => {
    setIssuing(true);
    try {
      await api.issueCertificateNow(domainId);
      toast.success(t('domains.diskCertIssuing'));
      load();
      onChanged();
    } catch (err) {
      toast.error(errMessage(err, t('domains.diskCertIssueFailed')));
    } finally {
      setIssuing(false);
    }
  };

  return (
    <section className="space-y-2" aria-labelledby={`disk-certs-${domainId}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id={`disk-certs-${domainId}`} className="text-sm font-medium text-fg">{t('certs.disk.title')}</h3>
        {holdUntil && (
          <Button size="sm" variant="ghost" loading={issuing} disabled={adopting !== ''} onClick={issueNow}>
            {t('certs.disk.issueInstead')}
          </Button>
        )}
      </div>
      <ul className="divide-y divide-border rounded-lg border border-border">
        {data.candidates.map((c) => {
          const used = inUse(c, adoptedFrom);
          return (
            <li key={`${c.agent_id}-${c.fingerprint}`} className="flex flex-wrap items-start justify-between gap-3 p-3">
              <div className="min-w-0 flex-1 space-y-0.5 text-xs">
                <p className="break-words text-sm text-fg">{(c.names ?? []).join(', ')}</p>
                <p className="text-fg-muted">
                  {t('certs.disk.meta', { agent: c.agent_name, source: c.source, date: formatDay(c.not_after, i18n.language) })}
                  {c.issuer ? ` · ${c.issuer}` : ''}
                </p>
                <p className="truncate font-mono text-fg-faint" title={c.cert_path}>{c.cert_path}</p>
                {!c.adoptable && !used && c.reason && <p className="text-warning-fg">{describeReason(t, c.reason, 'cert').text}</p>}
              </div>
              {used ? (
                <span className="inline-flex h-8 items-center gap-1.5 text-sm font-medium text-success-fg">
                  <CircleCheck className="h-4 w-4" aria-hidden="true" />{t('certs.disk.inUse')}
                </span>
              ) : (
                <Button size="sm" variant={c.serving && c.adoptable ? 'primary' : 'secondary'}
                  disabled={!c.adoptable || (adopting !== '' && adopting !== c.fingerprint)}
                  title={!c.adoptable && c.reason ? describeReason(t, c.reason, 'cert').text : undefined}
                  loading={adopting === c.fingerprint} onClick={() => adopt(c)}>
                  {t('certs.disk.use')}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
      {data.hints.map((h) => (
        <p key={`${h.agent_id}-${h.path}`} className="text-xs text-fg-faint" title={h.error}>
          {t('certs.disk.hint', { agent: h.agent_name, path: h.path })}
        </p>
      ))}
    </section>
  );
}
