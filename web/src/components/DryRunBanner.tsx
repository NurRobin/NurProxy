import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { TriangleAlert } from 'lucide-react';
import { api } from '../lib/api';
import { usePolling } from '../lib/usePolling';

// Re-checked about once a minute, so the CA banner appears and clears without a reload.
const HEALTH_POLL_MS = 60_000;

// DryRunBanner renders a persistent strip across the top of the dashboard while
// the orchestrator runs in sandbox mode (#93), so an operator can never mistake a
// dry-run instance — where DNS/ACME calls are simulated — for a live one. It
// stays out of the way (and renders nothing) on a normal instance.
//
// Its height is published as the CSS variable --banner-h on <html>, so shells
// can size full-height layouts (min-h / sidebars / fixed toolbars) to the space
// below the banner instead of overflowing the viewport by its height.
export default function DryRunBanner() {
  const { t } = useTranslation();
  const [health, setHealth] = useState<{ dns_dry_run?: boolean; acme_dry_run?: boolean; discovery_dry_run?: boolean; checks?: Record<string, string> } | null>(null);
  const ref = useRef<HTMLDivElement>(null);

  const fetchHealth = useCallback(async () => {
    try { setHealth(await api.health()); }
    catch { /* best-effort: keep the last answer; outages show in the health summary */ }
  }, []);
  usePolling(fetchHealth, HEALTH_POLL_MS);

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
  const caCheck = health.checks?.acme_ca;
  const caDown = !!caCheck && caCheck !== 'ok';

  const parts: string[] = [];
  if (health.dns_dry_run) parts.push(t('banner.dns'));
  if (health.acme_dry_run) parts.push(t('banner.acme'));
  if (health.discovery_dry_run) parts.push(t('banner.discovery'));
  const dryRun = parts.length > 0;

  if (!dryRun && !caDown) return null;

  return (
    <div ref={ref}>
      {dryRun && (
        <div
          role="status"
          className="flex items-center justify-center gap-2 border-b border-warning-border bg-warning-soft px-4 py-1.5 text-center text-xs font-medium text-warning-fg"
        >
          <TriangleAlert className="h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" />
          <span>{t('banner.dryRun', { scope: parts.join(t('banner.and')) })}</span>
        </div>
      )}
      {caDown && (
        <div
          role="alert"
          className="flex items-center justify-center gap-2 border-b border-danger-border bg-danger-soft px-4 py-1.5 text-center text-xs font-medium text-danger-fg"
        >
          <TriangleAlert className="h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" />
          <span>{t('banner.caUnreachable')} <span className="font-mono">{caCheck}</span></span>
        </div>
      )}
    </div>
  );
}
