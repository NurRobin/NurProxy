import { useCallback, useState, useSyncExternalStore } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from './api';
import type { MaintenanceForm, MaintenanceView } from './maintenance';
import {
  createMaintenanceDraft, EMPTY_MAINTENANCE_DRAFT,
  type MaintenanceDraftState, type MaintenanceDraftStore,
} from './maintenance-draft';
import { errMessage } from '../components/toast-context';

/** The maintenance draft of the open domain, as DomainMaintenancePanel shows it. */
export interface MaintenanceDraft extends Omit<MaintenanceDraftState, 'loadError'> {
  loadError: string;
  change: (next: Partial<MaintenanceForm>) => void;
  retry: () => void;
  /** Saves this draft to its own domain, also after the dialog moved on to another one. */
  save: () => Promise<MaintenanceView | null>;
}

const noSubscription = () => () => {};
const emptyState = () => EMPTY_MAINTENANCE_DRAFT;

/**
 * Loads and holds a domain's maintenance settings for the domain dialog. The
 * draft lives with the dialog, not with the panel: the panel unmounts on every
 * tab change, and the dialog has to know about unsaved edits.
 */
export function useDomainMaintenance(): MaintenanceDraft & { open: (domainId: number | null) => void } {
  const { t } = useTranslation();
  const [draft, setDraft] = useState<MaintenanceDraftStore | null>(null);
  const state = useSyncExternalStore(draft?.subscribe ?? noSubscription, draft?.getState ?? emptyState);

  const open = useCallback((domainId: number | null) => {
    const next = domainId === null ? null : createMaintenanceDraft(domainId, api);
    setDraft(next);
    void next?.load();
  }, []);

  return {
    ...state,
    loadError: state.loadError === null ? '' : errMessage(state.loadError, t('maintenance.loadFailed')),
    change: (next) => draft?.change(next),
    retry: () => void draft?.load(),
    save: async () => draft?.save() ?? null,
    open,
  };
}
