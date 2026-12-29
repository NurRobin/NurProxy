import { useId, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronDown } from 'lucide-react';
import { clockTime, streamMissing } from '../lib/attention';
import type { Agent, AgentConnection } from '../lib/types';
import { formatDateTime, formatRelativeTime } from '../lib/utils';
import { formatSpan, OFFLINE_WARN_SECONDS } from '../lib/offlineStart';
import { cn } from '../lib/cn';
import Callout from './Callout';

/** From this many reconnects in 24 h the count is shown in the line itself, not only in the details. */
const FLAPPING_RECONNECTS = 10;

/**
 * The agent's stream in one line ("Connected since 14:20"), the rest
 * (address family, proxy, reconnects, last confirmed push) behind a toggle.
 * Laid out like the other detail rows, but without their truncation so the
 * details can open below.
 */
export function AgentConnectionRow({ agent }: { agent: Agent }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const detailsId = useId();
  const c = agent.connection;
  if (!c) return null;
  const stale = agent.status === 'offline';
  const flapping = c.reconnects_24h >= FLAPPING_RECONNECTS;
  const tone = c.stream_connected ? 'ok' : 'warning';
  const label = t(c.stream_connected ? 'agentConnection.connected' : 'agentConnection.disconnected', { time: clockTime(c.since) });
  return (
    <div className="grid grid-cols-[minmax(0,8rem)_minmax(0,1fr)] gap-3">
      <dt className="text-fg-muted">{t('agentConnection.label')}</dt>
      <dd className="min-w-0 text-fg">
        <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
          <span className="inline-flex items-center gap-1.5" title={formatDateTime(c.since)}>
            <span className={cn('h-1.5 w-1.5 rounded-full', stale ? 'bg-fg-faint' : tone === 'ok' ? 'bg-success' : 'bg-warning')} aria-hidden="true" />
            <span className={stale ? 'text-fg-muted' : tone === 'ok' ? 'text-fg' : 'text-warning-fg'}>{label}</span>
          </span>
          {flapping && !stale && (
            <span className="text-warning-fg">· {t('agentConnection.reconnects', { count: c.reconnects_24h })}</span>
          )}
          <button
            type="button"
            aria-expanded={open}
            aria-controls={detailsId}
            onClick={() => setOpen((v) => !v)}
            className="inline-flex min-h-6 items-center gap-0.5 rounded text-xs font-medium text-fg-muted hover:text-fg"
          >
            {t('agentConnection.details')}
            <ChevronDown className={cn('h-3.5 w-3.5 transition-transform', open && 'rotate-180')} aria-hidden="true" />
          </button>
        </span>
        {open && <ConnectionDetails id={detailsId} c={c} />}
      </dd>
    </div>
  );
}

function ConnectionDetails({ id, c }: { id: string; c: AgentConnection }) {
  const { t } = useTranslation();
  const line = (label: string, value: ReactNode) => (
    <div>
      <dt className="inline text-fg-muted">{label}:</dt>{' '}
      <dd className="inline whitespace-nowrap text-fg">{value}</dd>
    </div>
  );
  return (
    <dl id={id} className="mt-1.5 space-y-0.5 rounded-lg border border-border bg-surface-2 px-2.5 py-1.5 text-xs">
      {c.stream_connected && line(
        t('agentConnection.address'),
        <>
          {c.family ? t(`agentConnection.family.${c.family}`) : '—'}
          {c.via_proxy && <span title={t('agentConnection.viaProxyHint')}> · {t('agentConnection.viaProxy')}</span>}
        </>,
      )}
      {line(
        c.reconnects_since ? t('agentConnection.reconnectsSince', { time: clockTime(c.reconnects_since) }) : t('agentConnection.reconnects24h'),
        c.reconnects_24h,
      )}
      {line(
        t('agentConnection.lastAck'),
        c.last_ack_at ? <span title={formatDateTime(c.last_ack_at)}>{formatRelativeTime(c.last_ack_at)}</span> : t('agentConnection.noAck'),
      )}
    </dl>
  );
}

/**
 * The agent restarted while the orchestrator was unreachable and served its
 * last applied state until it got through. Changes made meanwhile reached it
 * only then.
 */
export function OfflineStartCallout({ agent }: { agent: Agent }) {
  const { t, i18n } = useTranslation();
  const o = agent.offline_start;
  if (!o) return null;
  const long = o.served_seconds >= OFFLINE_WARN_SECONDS;
  return (
    <div className="mt-4">
      <Callout tone={long ? 'warning' : 'info'} title={t('agentConnection.offlineStartTitle')}>
        <span title={formatDateTime(o.since)}>
          {t('agentConnection.offlineStartBody', {
            time: clockTime(o.since),
            duration: formatSpan(o.served_seconds, i18n.resolvedLanguage || 'en'),
            reconnected: formatRelativeTime(o.reported_at),
          })}
        </span>
        {long && <> {t('agentConnection.offlineStartLong')}</>}
      </Callout>
    </div>
  );
}

/** "Heartbeat arrives, stream does not", with what it means; nothing while the stream is fine. */
export function StreamMissingCallout({ agent }: { agent: Agent }) {
  const { t } = useTranslation();
  if (!streamMissing(agent) || !agent.connection) return null;
  return (
    <div className="mt-4">
      <Callout tone="warning" title={t('agentConnection.streamMissingTitle')}>
        {t('agentConnection.streamMissingBody', { time: clockTime(agent.connection.since) })}
      </Callout>
    </div>
  );
}
