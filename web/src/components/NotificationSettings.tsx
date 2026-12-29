import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { CheckCircle2, ChevronRight, XCircle } from 'lucide-react';
import { api, ApiError, type WebhookConfig, type WebhookDelivery } from '../lib/api';
import { clockTime, refreshAttention } from '../lib/attention';
import { cn } from '../lib/cn';
import Button from './Button';
import { Checkbox, Field, Input, PasswordInput, Select } from './Field';
import LoadError from './LoadError';
import SettingsSection, { FieldError, SaveFooter } from './SettingsSection';
import { useToast, errMessage } from './toast-context';

type Format = WebhookConfig['format'];
const FORMATS: Format[] = ['generic', 'ntfy', 'discord', 'slack'];

const PLACEHOLDERS: Record<Format, string> = {
  generic: 'https://example.com/hooks/nurproxy',
  ntfy: 'https://ntfy.sh/my-nurproxy-alerts',
  discord: 'https://discord.com/api/webhooks/…',
  slack: 'https://hooks.slack.com/services/…',
};

// Every audit action the dashboard offers as a checkbox, grouped by what it is
// about. Actions configured through the API that are not listed here are kept
// as they are on save.
//
// One checkbox may stand for several actions that only make sense together (a
// backend going down and coming back); its label key is the first action.
const EVENT_GROUPS: { id: string; events: (string | string[])[] }[] = [
  { id: 'agents', events: ['status_change', 'caddy_state', ['tunnel_down', 'tunnel_recovered'], 'upgrade_failed'] },
  { id: 'servers', events: [['backend_down', 'backend_recovered']] },
  { id: 'failover', events: ['failover', 'failover_all_down'] },
  { id: 'certs', events: ['issue_failed', 'renew_failed', 'cert_rate_limited', 'cert_ca_unreachable', 'cert_issued', 'renewed'] },
  { id: 'dns', events: ['dns_create_failed', 'dns_update_failed', 'dns_takeover'] },
  { id: 'config', events: ['apply_failed', 'route_push_failed', ['config_push_failed', 'config_push_recovered'], 'drifted', 'drift_detected'] },
  { id: 'changes', events: ['adopt', 'delete'] },
];
const actionsOf = (entry: string | string[]) => (Array.isArray(entry) ? entry : [entry]);
const ENTRIES = EVENT_GROUPS.flatMap((g) => g.events.map(actionsOf));
const CATALOG = ENTRIES.flat();

function sameSet(a: Set<string>, b: Set<string>) {
  return a.size === b.size && [...a].every((x) => b.has(x));
}

interface Saved {
  url: string;
  format: Format;
  events: Set<string>;
  secretSet: boolean;
  dashboardUrl: string;
}

type TestResult = { ok: true } | { ok: false; error: string } | null;

/**
 * Settings card for the outbound webhook: where alerts go, in which format,
 * which events, plus a test that reports the receiver's real answer.
 */
export default function NotificationSettings({ id, onDirtyChange }: { id?: string; onDirtyChange?: (dirty: boolean) => void }) {
  const { t } = useTranslation();
  const toast = useToast();
  const [config, setConfig] = useState<WebhookConfig | null>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [saved, setSaved] = useState<Saved>({ url: '', format: 'generic', events: new Set(), secretSet: false, dashboardUrl: '' });
  const [dashboardUrl, setDashboardUrl] = useState('');
  const [url, setUrl] = useState('');
  const [format, setFormat] = useState<Format>('generic');
  const [events, setEvents] = useState<Set<string>>(new Set());
  const [secret, setSecret] = useState('');
  const [clearSecret, setClearSecret] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<TestResult>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  // The latest delivery, kept apart from the form so refreshing it never touches unsaved edits.
  const [delivery, setDelivery] = useState<WebhookDelivery | null>(null);

  const apply = useCallback((c: WebhookConfig) => {
    const ev = new Set(c.events);
    setConfig(c);
    setDelivery(c.last_delivery ?? null);
    setSaved({ url: c.url, format: c.format, events: ev, secretSet: c.secret_set, dashboardUrl: c.dashboard_url ?? '' });
    setUrl(c.url); setFormat(c.format); setEvents(new Set(ev)); setDashboardUrl(c.dashboard_url ?? '');
    setSecret(''); setClearSecret(false);
  }, []);

  const load = useCallback(async () => {
    try { apply(await api.getWebhook()); setLoadError(null); }
    catch (err) { setLoadError(err); }
  }, [apply]);

  useEffect(() => { load(); }, [load]);

  // Recover by itself after an outage, like the rest of the Settings page.
  useEffect(() => {
    if (!loadError) return;
    const timer = window.setInterval(() => { void load(); }, 5000);
    return () => window.clearInterval(timer);
  }, [loadError, load]);

  const refreshDelivery = useCallback(() => {
    api.getWebhook().then((c) => setDelivery(c.last_delivery ?? null)).catch(() => { /* the next poll tries again */ });
  }, []);
  const loadedOk = !!config;
  useEffect(() => {
    if (!loadedOk) return;
    const timer = window.setInterval(refreshDelivery, 30000);
    return () => window.clearInterval(timer);
  }, [loadedOk, refreshDelivery]);

  // Actions stored via the API that have no checkbox here; kept on save.
  const extras = useMemo(() => [...saved.events].filter((e) => !CATALOG.includes(e)), [saved.events]);

  const dirty = url.trim() !== saved.url || format !== saved.format || !sameSet(events, saved.events) || secret !== '' || clearSecret
    || dashboardUrl.trim() !== saved.dashboardUrl;
  useEffect(() => { onDirtyChange?.(dirty); }, [dirty, onDirtyChange]);
  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange]);

  function toggle(actions: string[], on: boolean) {
    setEvents((prev) => {
      const next = new Set(prev);
      for (const action of actions) { if (on) next.add(action); else next.delete(action); }
      return next;
    });
  }

  function validateUrl(value: string): string {
    const v = value.trim();
    if (!v) return '';
    try {
      const u = new URL(v);
      if ((u.protocol === 'https:' || u.protocol === 'http:') && u.host) return '';
    } catch { /* fall through */ }
    return t('settings.notifUrlInvalid');
  }

  // Server-side field errors come back as {"error", "field"}.
  function fieldOf(err: unknown): string | undefined {
    if (err instanceof ApiError && err.status === 400) {
      return (err.data as { field?: string } | undefined)?.field;
    }
    return undefined;
  }

  async function handleSave() {
    const urlError = validateUrl(url);
    if (urlError) { setErrors({ webhook_url: urlError }); return; }
    const linkError = validateUrl(dashboardUrl);
    if (linkError) { setErrors({ dashboard_url: linkError }); return; }
    setErrors({});
    setSaving(true);
    try {
      const chosen = [...CATALOG.filter((e) => events.has(e)), ...extras];
      const defaults = new Set(config?.default_events ?? []);
      // Matching the defaults is stored as "follow the defaults", so actions
      // added to them by a later NurProxy version are delivered too.
      const eventsValue = sameSet(new Set(chosen), defaults) ? '' : chosen.length === 0 ? 'none' : chosen.join(',');
      await api.updateSetting('webhook_url', url.trim());
      await api.updateSetting('webhook_format', format);
      await api.updateSetting('webhook_events', eventsValue);
      if (secret !== '') await api.updateSetting('webhook_secret', secret);
      else if (clearSecret) await api.updateSetting('webhook_secret', '');
      if (dashboardUrl.trim() !== saved.dashboardUrl) await api.updateSetting('dashboard_url', dashboardUrl.trim().replace(/\/+$/, ''));
      apply(await api.getWebhook());
      toast.success(t('settings.notifSaved'));
    } catch (err) {
      const field = fieldOf(err);
      if (field) setErrors({ [field]: errMessage(err) });
      else toast.error(errMessage(err, t('settings.saveFailedGeneric')));
    } finally {
      setSaving(false);
    }
  }

  async function handleTest() {
    setTestResult(null);
    const urlError = validateUrl(url);
    if (!url.trim()) { setErrors({ webhook_url: t('settings.notifTestNeedsUrl') }); return; }
    if (urlError) { setErrors({ webhook_url: urlError }); return; }
    setErrors({});
    setTesting(true);
    try {
      const res = await api.testWebhook({ url: url.trim(), format, secret: secret || undefined });
      setTestResult(res.delivered ? { ok: true } : { ok: false, error: res.error ?? '' });
      // A test that got through ends a failing delivery state.
      if (res.delivered) { refreshDelivery(); void refreshAttention(); }
    } catch (err) {
      const field = fieldOf(err);
      if (field) setErrors({ [field]: errMessage(err) });
      else setTestResult({ ok: false, error: errMessage(err) });
    } finally {
      setTesting(false);
    }
  }

  const enabled = saved.url !== '' && saved.events.size > 0;
  const isDefault = !!config && sameSet(events, new Set(config.default_events));
  // Counted as the checkboxes show it: a pair of actions behind one box is one event.
  const selected = ENTRIES.filter((actions) => actions.some((x) => events.has(x))).length + extras.filter((x) => events.has(x)).length;
  const eventsSummary = events.size === 0
    ? t('settings.notifNoEvents')
    : isDefault
      ? t('settings.notifEventsDefault', { count: selected })
      : t('settings.notifEventsCount', { count: selected, total: ENTRIES.length + extras.length });
  // "On" would be a lie while the receiver refuses what is sent.
  const failing = enabled && delivery?.ok === false ? delivery : null;
  const chipTone = failing ? 'border-danger-border bg-danger-soft text-danger-fg' : enabled ? 'border-success-border bg-success-soft text-success-fg' : 'border-border text-fg-muted';
  const statusChip = config && (
    <span className={cn('inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium', chipTone)}>
      <span className={cn('h-1.5 w-1.5 rounded-full', failing ? 'bg-danger' : enabled ? 'bg-success' : 'bg-fg-faint')} aria-hidden="true" />
      {failing ? t('settings.notifDelivery.failed') : enabled ? t('settings.notifOn') : t('settings.notifOff')}
    </span>
  );

  return (
    <SettingsSection
      id={id}
      title={t('settings.notifTitle')}
      help="notifications"
      action={statusChip}
      footer={config ? (
        <>
          {testResult && (
            <span role="status" className={cn('mr-auto inline-flex min-w-0 items-center gap-1.5 text-xs', testResult.ok ? 'text-success-fg' : 'text-danger-fg')}>
              {testResult.ok ? <CheckCircle2 className="h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" /> : <XCircle className="h-3.5 w-3.5 flex-shrink-0" aria-hidden="true" />}
              <span className="break-words">{testResult.ok ? (dirty ? t('settings.notifTestOkUnsaved') : t('settings.notifTestOk')) : t('settings.notifTestFailed', { error: testResult.error })}</span>
            </span>
          )}
          <Button variant="secondary" onClick={handleTest} loading={testing} className="max-sm:h-10">{t('settings.notifTest')}</Button>
          <SaveFooter dirty={dirty} saving={saving} onSave={handleSave} />
        </>
      ) : undefined}
    >
      {!!loadError && <LoadError error={loadError} onRetry={load} what={t('settings.notifTitle')} />}
      {!config && !loadError && <p className="text-sm text-fg-muted">{t('common.loading')}</p>}
      {config && (
        <>
          {failing && (
            <p role="status" className="break-words text-sm text-danger-fg">
              {[
                clockTime(failing.at),
                failing.error,
                failing.failed_count ? t('settings.notifDelivery.missed', { count: failing.failed_count }) : '',
              ].filter(Boolean).join(' · ')}
            </p>
          )}
          <div className="grid gap-4 sm:grid-cols-[12rem_minmax(0,1fr)]">
            <Field label={t('settings.notifService')} htmlFor="notif-format">
              <Select id="notif-format" value={format} onChange={(e) => { setFormat(e.target.value as Format); setTestResult(null); }}>
                {FORMATS.map((f) => <option key={f} value={f}>{t(`settings.notifFormat.${f}`)}</option>)}
              </Select>
            </Field>
            <Field label={t('settings.notifUrl')} htmlFor="notif-url" hint={format === 'discord' || format === 'slack' ? t(`settings.notifUrlHint.${format}`) : undefined}>
              <Input
                id="notif-url"
                type="url"
                inputMode="url"
                value={url}
                onChange={(e) => { setUrl(e.target.value); setTestResult(null); setErrors((p) => ({ ...p, webhook_url: '' })); }}
                onBlur={() => setErrors((p) => ({ ...p, webhook_url: validateUrl(url) }))}
                placeholder={PLACEHOLDERS[format]}
                aria-invalid={!!errors.webhook_url}
                aria-describedby={errors.webhook_url ? 'notif-url-error' : undefined}
                className="font-mono text-sm placeholder:font-sans"
              />
              <FieldError id="notif-url-error">{errors.webhook_url}</FieldError>
            </Field>
          </div>

          {format === 'generic' && (
            <Field label={t('settings.notifSecret')} htmlFor="notif-secret" hint={t('settings.notifSecretHint')} className="max-w-sm">
              <PasswordInput
                id="notif-secret"
                value={secret}
                onChange={(e) => { setSecret(e.target.value); setClearSecret(false); }}
                placeholder={saved.secretSet && !clearSecret ? t('settings.notifSecretStored') : t('common.optional')}
                autoComplete="off"
                data-1p-ignore
                data-lpignore="true"
                aria-invalid={!!errors.webhook_secret}
              />
              <FieldError>{errors.webhook_secret}</FieldError>
              {saved.secretSet && !clearSecret && !secret && (
                <button type="button" className="mt-1.5 text-xs font-medium text-fg-muted underline hover:text-fg" onClick={() => setClearSecret(true)}>
                  {t('settings.notifSecretRemove')}
                </button>
              )}
            </Field>
          )}

          <Field label={t('settings.notifDashboardUrl')} htmlFor="notif-dashboard-url" hint={errors.dashboard_url ? undefined : t('settings.notifDashboardUrlHint')} className="max-w-md">
            <Input
              id="notif-dashboard-url"
              type="url"
              inputMode="url"
              value={dashboardUrl}
              onChange={(e) => { setDashboardUrl(e.target.value); setErrors((p) => ({ ...p, dashboard_url: '' })); }}
              onBlur={() => setErrors((p) => ({ ...p, dashboard_url: validateUrl(dashboardUrl) }))}
              placeholder={window.location.origin}
              aria-invalid={!!errors.dashboard_url}
              className="font-mono text-sm placeholder:font-sans"
            />
            <FieldError>{errors.dashboard_url}</FieldError>
          </Field>

          {/* The event list is long and the defaults suit most setups, so it
              stays folded behind a summary of what is selected. */}
          <details className="group rounded-lg border border-border">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-3 py-2.5 text-sm">
              <span className="flex items-center gap-2 font-medium text-fg">
                <ChevronRight className="h-4 w-4 text-fg-muted transition-transform group-open:rotate-90" aria-hidden="true" />
                {t('settings.notifEvents')}
              </span>
              <span className={cn('text-xs', events.size === 0 ? 'text-warning-fg' : 'text-fg-muted')}>{eventsSummary}</span>
            </summary>
            <fieldset className="border-t border-border px-3 pb-3 pt-2">
              <legend className="sr-only">{t('settings.notifEvents')}</legend>
              {!isDefault && config.default_events.length > 0 && (
                <div className="mb-1 flex justify-end">
                  <button type="button" className="text-xs font-medium text-fg-muted underline hover:text-fg" onClick={() => setEvents(new Set(config.default_events))}>
                    {t('settings.notifUseDefaults')}
                  </button>
                </div>
              )}
              <div className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
                {EVENT_GROUPS.map((g) => (
                  <div key={g.id}>
                    <p className="mb-0.5 text-xs font-semibold uppercase tracking-wide text-fg-faint">{t(`settings.notifGroup.${g.id}`)}</p>
                    {g.events.map(actionsOf).map((actions) => (
                      <Checkbox key={actions[0]} label={t(`settings.notifEvent.${actions[0]}`)} checked={actions.some((x) => events.has(x))} onChange={(e) => toggle(actions, e.target.checked)} />
                    ))}
                  </div>
                ))}
              </div>
            </fieldset>
          </details>
        </>
      )}
    </SettingsSection>
  );
}
