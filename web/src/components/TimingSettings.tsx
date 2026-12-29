import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronRight } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { serverErrorText } from '../lib/server-errors';
import { effectiveSetting, failoverAfter, followStored, failoverTimingsShown, retentionChoices, secondsValid, SECONDS_RANGE, sessionChoices } from '../lib/settings-timing';
import { Checkbox, Field, Input, Select } from './Field';
import SettingsSection, { FieldError, SaveFooter } from './SettingsSection';
import { useToast } from './toast-context';

interface TimingProps {
  /** GET /settings as key → value. */
  stored: Record<string, string>;
  /** GET /system setting_defaults; undefined on an orchestrator that does not send them. */
  defaults?: Record<string, string>;
  /** Called after a save with the keys that changed. */
  onSaved: (changed: Record<string, string>) => void;
  onDirtyChange: (dirty: boolean) => void;
}

/** The API's {"error", "field"} answer for a refused setting. */
function fieldError(err: unknown): { field: string; message: string } | undefined {
  if (!(err instanceof ApiError) || err.status !== 400) return undefined;
  const data = err.data as { error?: string; field?: string } | undefined;
  return data?.field ? { field: data.field, message: data.error ?? '' } : undefined;
}

function useDirty(dirty: boolean, onDirtyChange: (dirty: boolean) => void) {
  useEffect(() => { onDirtyChange(dirty); }, [dirty, onDirtyChange]);
  useEffect(() => () => onDirtyChange(false), [onDirtyChange]);
}

/**
 * "Sessions": how long a login lasts, next to "sign out everywhere". The
 * duration is only offered when the orchestrator says what it is right now.
 */
export function SessionSection({ id, stored, defaults, onSaved, onDirtyChange, action }: TimingProps & { id: string; action: ReactNode }) {
  const { t } = useTranslation();
  const toast = useToast();
  const saved = effectiveSetting('session_expiry_hours', stored, defaults);
  const [value, setValue] = useState(saved ?? '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  // Follow the loaded value until the viewer edits it.
  const [seen, setSeen] = useState(saved);
  if (seen !== saved) {
    setSeen(saved);
    if (value === (seen ?? '')) setValue(saved ?? '');
  }
  const dirty = saved !== undefined && value !== saved;
  useDirty(dirty, onDirtyChange);

  if (saved === undefined) return <SettingsSection id={id} title={t('settings.sessions')} action={action} />;

  const label = (hours: number) => (hours % 24 === 0 && hours >= 48
    ? t('settings.session.days', { count: hours / 24 })
    : t('settings.session.hours', { count: hours }));

  async function save() {
    setSaving(true); setError('');
    try {
      await api.updateSetting('session_expiry_hours', value);
      onSaved({ session_expiry_hours: value });
      toast.success(t('settings.session.saved'));
    } catch (err) {
      const refused = fieldError(err);
      if (refused) setError(serverErrorText(t, refused.message));
      else toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric')));
    } finally {
      setSaving(false);
    }
  }

  return (
    <SettingsSection id={id} title={t('settings.sessions')} action={action} footer={<SaveFooter dirty={dirty} saving={saving} onSave={save} />}>
      <Field label={t('settings.session.label')} htmlFor="session-hours" className="max-w-xs">
        <Select id="session-hours" value={value} onChange={(e) => { setValue(e.target.value); setError(''); }} aria-invalid={!!error} className="w-40">
          {sessionChoices(Number(saved)).map((h) => <option key={h} value={String(h)}>{label(h)}</option>)}
        </Select>
        <FieldError>{error}</FieldError>
      </Field>
    </SettingsSection>
  );
}

/**
 * "Activity log": how long audit entries are kept. Shown only when the
 * orchestrator says what the value is right now (it has retention).
 */
export function AuditRetentionSection({ id, stored, defaults, onSaved, onDirtyChange }: TimingProps & { id: string }) {
  const { t } = useTranslation();
  const toast = useToast();
  const saved = effectiveSetting('audit_retention_days', stored, defaults);
  const [value, setValue] = useState(saved ?? '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [seen, setSeen] = useState(saved);
  if (seen !== saved) {
    setSeen(saved);
    if (value === (seen ?? '')) setValue(saved ?? '');
  }
  const dirty = saved !== undefined && value !== saved;
  useDirty(dirty, onDirtyChange);

  if (saved === undefined) return null;

  async function save() {
    setSaving(true); setError('');
    try {
      await api.updateSetting('audit_retention_days', value);
      onSaved({ audit_retention_days: value });
      toast.success(t('settings.auditRetention.saved'));
    } catch (err) {
      const refused = fieldError(err);
      if (refused) setError(serverErrorText(t, refused.message));
      else toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric')));
    } finally {
      setSaving(false);
    }
  }

  return (
    <SettingsSection id={id} title={t('settings.auditRetention.title')} footer={<SaveFooter dirty={dirty} saving={saving} onSave={save} />}>
      <Field label={t('settings.auditRetention.label')} htmlFor="audit-retention" hint={error ? undefined : t('settings.auditRetention.hint')} className="max-w-md">
        <Select id="audit-retention" value={value} onChange={(e) => { setValue(e.target.value); setError(''); }} aria-invalid={!!error} className="w-40">
          {retentionChoices(Number(saved)).map((d) => (
            <option key={d} value={String(d)}>{d === 0 ? t('settings.auditRetention.unlimited') : t('settings.session.days', { count: d })}</option>
          ))}
        </Select>
        <FieldError>{error}</FieldError>
      </Field>
    </SettingsSection>
  );
}

const SYNC_KEYS = ['reconciler_interval', 'agent_offline_timeout', 'failover_grace', 'failover_failback', 'failover_failback_delay', 'failover_settle'] as const;
type SyncKey = typeof SYNC_KEYS[number];
type Values = Record<SyncKey, string>;

/**
 * "Reconcile": how often the orchestrator compares, when an agent counts as
 * offline, and (folded, only where failover exists) the failover timings. One
 * Save covers the card.
 */
export function SyncSection({ id, stored, defaults, onSaved, onDirtyChange, hasBackups }: TimingProps & { id: string; hasBackups: boolean }) {
  const { t } = useTranslation();
  const toast = useToast();
  const baseline = useMemo(() => {
    const out = {} as Values;
    for (const k of SYNC_KEYS) out[k] = effectiveSetting(k, stored, defaults) ?? '';
    return out;
  }, [stored, defaults]);
  const [values, setValues] = useState<Values>(baseline);
  const [errors, setErrors] = useState<Partial<Record<SyncKey, string>>>({});
  const [saving, setSaving] = useState(false);
  const [seen, setSeen] = useState(baseline);
  // Saving another section hands over a new `stored` object with the same
  // timings: only a stored value that really changed moves a field, and never
  // one the viewer is editing.
  if (SYNC_KEYS.some((k) => seen[k] !== baseline[k])) {
    setSeen(baseline);
    setValues(followStored(SYNC_KEYS, values, seen, baseline, defaults));
  }

  const set = (key: SyncKey, value: string) => {
    setValues((prev) => ({ ...prev, [key]: value }));
    setErrors((prev) => ({ ...prev, [key]: '' }));
  };
  // An emptied field means "back to the default", shown as its placeholder.
  const wanted = (key: SyncKey) => values[key].trim() || defaults?.[key] || '';
  const changed = SYNC_KEYS.filter((k) => wanted(k) !== baseline[k]);
  const dirty = changed.length > 0;
  useDirty(dirty, onDirtyChange);

  // Checked while typing, like before: the interval has a floor the API enforces too.
  const intervalProblem = useMemo(() => {
    const raw = values.reconciler_interval.trim();
    if (raw === baseline.reconciler_interval) return '';
    const n = Number(raw);
    if (raw === '' || !Number.isInteger(n) || n < 5) return t('settings.intervalInvalid');
    return n > 86400 ? t('settings.intervalTooLarge') : '';
  }, [values.reconciler_interval, baseline.reconciler_interval, t]);

  async function save() {
    if (intervalProblem) return;
    // The API's limits, said in the UI language before it has to refuse.
    const invalid = changed.filter((k) => !secondsValid(k, wanted(k)));
    if (invalid.length > 0) {
      setErrors(Object.fromEntries(invalid.map((k) => [k, t('settings.offlineTimeout.range', { min: SECONDS_RANGE[k][0], max: SECONDS_RANGE[k][1] })])));
      return;
    }
    setSaving(true); setErrors({});
    const done: Record<string, string> = {};
    try {
      for (const key of changed) {
        await api.updateSetting(key, wanted(key));
        done[key] = wanted(key);
      }
      toast.success(t(changed.length === 1 && changed[0] === 'reconciler_interval' ? 'settings.intervalSaved' : 'settings.offlineTimeout.saved'));
    } catch (err) {
      const refused = fieldError(err);
      if (refused && (SYNC_KEYS as readonly string[]).includes(refused.field)) {
        setErrors({ [refused.field]: serverErrorText(t, refused.message) });
      } else toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric')));
    } finally {
      // What was stored before a refusal stays stored; the refused input stays in its field.
      if (Object.keys(done).length > 0) onSaved(done);
      setSaving(false);
    }
  }

  const onEnter = (e: { key: string }) => { if (e.key === 'Enter' && dirty && !intervalProblem) void save(); };
  const seconds = (key: SyncKey, label: string, extra: { min?: number; disabled?: boolean; hint?: string } = {}) => {
    const error = (key === 'reconciler_interval' && intervalProblem) || errors[key];
    return (
      <Field label={label} htmlFor={`sync-${key}`} hint={error ? undefined : extra.hint}>
        <Input
          id={`sync-${key}`}
          type="number"
          inputMode="numeric"
          className="w-40"
          value={values[key]}
          placeholder={defaults?.[key]}
          min={extra.min ?? 0}
          max={86400}
          disabled={extra.disabled}
          onChange={(e) => set(key, e.target.value)}
          onKeyDown={onEnter}
          aria-invalid={!!error}
          aria-describedby={error ? `sync-${key}-error` : undefined}
        />
        <FieldError id={`sync-${key}-error`}>{error}</FieldError>
      </Field>
    );
  };

  // Without a known value there is nothing honest to prefill (older orchestrator).
  const offlineKnown = baseline.agent_offline_timeout !== '';
  const failoverShown = offlineKnown && failoverTimingsShown(hasBackups, stored, defaults);
  const failbackOn = wanted('failover_failback') !== 'false';
  const after = failoverAfter(wanted('agent_offline_timeout'), wanted('failover_grace'));
  const failoverError = (['failover_grace', 'failover_failback', 'failover_failback_delay', 'failover_settle'] as const).some((k) => !!errors[k]);

  return (
    <SettingsSection
      id={id}
      title={t('settings.reconciler')}
      help="reconciler"
      footer={<SaveFooter dirty={dirty} saving={saving} onSave={save} disabled={!!intervalProblem} />}
    >
      <div className="grid gap-4 sm:grid-cols-2 sm:max-w-xl">
        {seconds('reconciler_interval', t('settings.intervalSeconds'), { min: 5 })}
        {offlineKnown && seconds('agent_offline_timeout', t('settings.offlineTimeout.label'), { min: 10 })}
      </div>
      {failoverShown && (
        // Opened by itself only to show a refused value.
        <details className="group rounded-lg border border-border" open={failoverError || undefined}>
          <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-3 py-2.5 text-sm">
            <span className="flex items-center gap-2 font-medium text-fg">
              <ChevronRight className="h-4 w-4 text-fg-muted transition-transform group-open:rotate-90" aria-hidden="true" />
              {t('settings.failover.title')}
            </span>
            {after !== undefined && <span className="text-xs text-fg-muted">{t('settings.failover.after', { seconds: after })}</span>}
          </summary>
          <div className="grid gap-4 border-t border-border px-3 pb-3 pt-3 sm:grid-cols-2">
            {seconds('failover_grace', t('settings.failover.grace'), { hint: t('settings.failover.graceHint') })}
            {seconds('failover_settle', t('settings.failover.settle'), { hint: t('settings.failover.settleHint') })}
            <div className="sm:col-span-2">
              <Checkbox
                label={t('settings.failover.failback')}
                checked={failbackOn}
                onChange={(e) => set('failover_failback', e.target.checked ? 'true' : 'false')}
              />
              <FieldError>{errors.failover_failback}</FieldError>
            </div>
            {seconds('failover_failback_delay', t('settings.failover.failbackDelay'), { disabled: !failbackOn })}
          </div>
        </details>
      )}
    </SettingsSection>
  );
}
