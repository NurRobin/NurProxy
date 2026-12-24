import { useCallback, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api, ApiError } from './api';
import {
  maintenanceForm, maintenanceProblem, maintenanceUpdate,
  type MaintenanceForm, type MaintenanceView,
} from './maintenance';
import { errMessage } from '../components/toast-context';

/** The maintenance draft of the open domain, as DomainMaintenancePanel shows it. */
export interface MaintenanceDraft {
  view: MaintenanceView | null;
  form: MaintenanceForm | null;
  loadError: string;
  /** What the API refused on the last save, by field; cleared by the next edit. */
  fieldErrors: Record<string, string>;
  saving: boolean;
  dirty: boolean;
  problem: ReturnType<typeof maintenanceProblem>;
  change: (next: Partial<MaintenanceForm>) => void;
  retry: () => void;
  /** Saves the changes. Throws what the API answered, after filling fieldErrors. */
  save: () => Promise<MaintenanceView | null>;
}

/**
 * Loads and holds a domain's maintenance settings for the domain dialog. The
 * draft lives with the dialog, not with the panel: the panel unmounts on every
 * tab change, and the dialog has to know about unsaved edits.
 */
export function useDomainMaintenance(): MaintenanceDraft & { open: (domainId: number | null) => void } {
  const { t } = useTranslation();
  const [view, setView] = useState<MaintenanceView | null>(null);
  const [form, setForm] = useState<MaintenanceForm | null>(null);
  const [loadError, setLoadError] = useState('');
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  // The time the end time is checked against, taken on each edit: render
  // must not read the clock.
  const [checkedAt, setCheckedAt] = useState(0);
  // A new object per open(), so answers for an earlier one are dropped.
  const target = useRef<{ id: number } | null>(null);

  const open = useCallback((domainId: number | null) => {
    const current = domainId === null ? null : { id: domainId };
    target.current = current;
    setView(null);
    setForm(null);
    setLoadError('');
    setFieldErrors({});
    setSaving(false);
    if (!current) return;
    api.getDomainMaintenance(current.id)
      .then((v) => {
        if (target.current !== current) return;
        setView(v);
        setForm(maintenanceForm(v));
      })
      .catch((err) => { if (target.current === current) setLoadError(errMessage(err, t('maintenance.loadFailed'))); });
  }, [t]);

  const update = view && form ? maintenanceUpdate(view, form) : {};
  const dirty = Object.keys(update).length > 0;
  const problem = view && form && dirty ? maintenanceProblem(view, form, checkedAt) : '';

  function change(next: Partial<MaintenanceForm>) {
    setForm((f) => f && { ...f, ...next });
    setFieldErrors({});
    setCheckedAt(Date.now());
  }

  async function save() {
    const current = target.current;
    if (!current || !dirty || problem) return null;
    setSaving(true);
    try {
      const v = await api.updateDomainMaintenance(current.id, update);
      if (target.current === current) {
        setView(v);
        setForm(maintenanceForm(v));
      }
      return v;
    } catch (err) {
      const refused = maintenanceFieldError(err);
      if (refused && target.current === current) setFieldErrors(refused);
      throw err;
    } finally {
      if (target.current === current) setSaving(false);
    }
  }

  return {
    view, form, loadError, fieldErrors, saving, dirty, problem, change, save, open,
    retry: () => open(target.current?.id ?? null),
  };
}

/** The refused field and its message when the API named one, else null. */
export function maintenanceFieldError(err: unknown): Record<string, string> | null {
  const data = err instanceof ApiError ? (err.data as { error?: string; field?: string } | undefined) : undefined;
  return data?.field && data.error ? { [data.field]: data.error } : null;
}
