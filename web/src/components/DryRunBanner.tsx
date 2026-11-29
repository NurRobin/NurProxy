import { useLayoutEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { FlaskConical, TriangleAlert } from 'lucide-react';
import { useAttention, caFailure } from '../lib/attention';
import { describeReason } from '../lib/reasons';

// DryRunBanner renders a persistent strip across the top of the dashboard while
// the orchestrator runs in sandbox mode (#93), so an operator can never mistake a
// dry-run instance — where DNS/ACME calls are simulated — for a live one. It
// stays out of the way (and renders nothing) on a normal instance.
//
// It reads /health from the shared attention poll, so the CA line appears and
// clears without a reload.
//
// Its height is published as the CSS variable --banner-h on <html>, so shells
// can size full-height layouts (min-h / sidebars / fixed toolbars) to the space
// below the banner instead of overflowing the viewport by its height.
/** "14:20" today, otherwise "28.11., 14:20": a point in time, not "12m ago" that goes stale on screen. */
function clockTime(iso: string) {
  const d = new Date(iso);
  const sameDay = d.toDateString() === new Date().toDateString();
  return sameDay
    ? d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleString(undefined, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
}

export default function DryRunBanner() {
  const { t } = useTranslation();
  const { health } = useAttention();
  const ref = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const root = document.documentElement;
    const el = ref.current;
    if (!el) {
      root.style.setProperty('--banner-h', '0px');
      return;
    }
    const update = () => root.style.setProperty('--banner-h', `${el.offsetHeight}px`);
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => { ro.disconnect(); root.style.setProperty('--banner-h', '0px'); };
  }, [health]);

  if (!health) return null;

  // ACME-CA unreachable (#91): the orchestrator's egress to the CA is broken —
  // every issuance/renewal fails while agents keep serving. Surfacing it here
  // stops it from masquerading as per-domain issuance flakiness.
  const caCheck = caFailure(health);
  const caSince = health.since?.acme_ca;
  const caReason = caCheck ? describeReason(t, caCheck) : undefined;

  const parts: string[] = [];
  if (health.dns_dry_run) parts.push(t('banner.dns'));
  if (health.acme_dry_run) parts.push(t('banner.acme'));
  if (health.discovery_dry_run) parts.push(t('banner.discovery'));
  const dryRun = parts.length > 0;

  if (!dryRun && !caCheck) return null;

  const line = 'flex items-center justify-center gap-2 border-b px-4 py-1 text-xs font-medium';
  return (
    <div ref={ref}>
      {dryRun && (
        <div role="status" className={`${line} border-warning-border bg-warning-soft text-warning-fg`}>
          <FlaskConical className="h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" />
          {/* One line; which subsystems are simulated is in the tooltip. */}
          <span className="truncate" title={t('banner.dryRunDetail', { scope: parts.join(t('banner.and')) })}>{t('banner.testMode')}</span>
        </div>
      )}
      {caCheck && (
        <div role="alert" className={`${line} border-danger-border bg-danger-soft text-danger-fg`}>
          <TriangleAlert className="h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" />
          <span className="min-w-0 truncate" title={caCheck}>
            {t('banner.caDown')}
            {caSince && <> · {t('banner.since', { time: clockTime(caSince) })}</>}
            {caReason?.text && <> · {caReason.text}</>}
          </span>
        </div>
      )}
    </div>
  );
}
