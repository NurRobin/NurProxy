import {
  maintenanceForm, maintenanceProblem, maintenanceUpdate,
  type MaintenanceForm, type MaintenanceUpdate, type MaintenanceView,
} from './maintenance.ts';

/** The API calls a draft needs. */
export interface MaintenanceApi {
  getDomainMaintenance: (id: number) => Promise<MaintenanceView>;
  updateDomainMaintenance: (id: number, update: MaintenanceUpdate) => Promise<MaintenanceView>;
}

export interface MaintenanceDraftState {
  view: MaintenanceView | null;
  form: MaintenanceForm | null;
  /** What the last load failed with, else null. */
  loadError: unknown;
  /** What the API refused on the last save, by field; cleared by the next edit. */
  fieldErrors: Record<string, string>;
  saving: boolean;
  dirty: boolean;
  problem: ReturnType<typeof maintenanceProblem>;
}

export const EMPTY_MAINTENANCE_DRAFT: MaintenanceDraftState = {
  view: null, form: null, loadError: null, fieldErrors: {}, saving: false, dirty: false, problem: '',
};

/**
 * The maintenance settings of one domain while its dialog is open. A draft
 * belongs to its domain for good: opening another domain makes a new draft, so
 * a late answer or a save still running can only ever concern this one.
 */
export interface MaintenanceDraftStore {
  readonly domainId: number;
  getState: () => MaintenanceDraftState;
  subscribe: (listener: () => void) => () => void;
  load: () => Promise<void>;
  change: (next: Partial<MaintenanceForm>) => void;
  /** Saves the changes; null when there is nothing to save. Throws what the API answered, after filling fieldErrors. */
  save: () => Promise<MaintenanceView | null>;
}

export function createMaintenanceDraft(domainId: number, api: MaintenanceApi, now: () => number = Date.now): MaintenanceDraftStore {
  let state = EMPTY_MAINTENANCE_DRAFT;
  const listeners = new Set<() => void>();
  const set = (next: Partial<MaintenanceDraftState>) => {
    state = { ...state, ...next };
    for (const listener of listeners) listener();
  };
  const loaded = (view: MaintenanceView) => set({ view, form: maintenanceForm(view), dirty: false, problem: '' });

  return {
    domainId,
    getState: () => state,
    subscribe(listener) {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    async load() {
      set(EMPTY_MAINTENANCE_DRAFT);
      try {
        loaded(await api.getDomainMaintenance(domainId));
      } catch (err) {
        set({ loadError: err });
      }
    },
    change(next) {
      if (!state.view || !state.form) return;
      const form = { ...state.form, ...next };
      const dirty = Object.keys(maintenanceUpdate(state.view, form)).length > 0;
      set({ form, dirty, fieldErrors: {}, problem: dirty ? maintenanceProblem(state.view, form, now()) : '' });
    },
    async save() {
      if (!state.view || !state.form || !state.dirty || state.problem) return null;
      set({ saving: true });
      try {
        const view = await api.updateDomainMaintenance(domainId, maintenanceUpdate(state.view, state.form));
        loaded(view);
        return view;
      } catch (err) {
        const refused = maintenanceFieldError(err);
        if (refused) set({ fieldErrors: refused });
        throw err;
      } finally {
        set({ saving: false });
      }
    },
  };
}

/** The refused field and its message when the API named one, else null. */
export function maintenanceFieldError(err: unknown): Record<string, string> | null {
  const data = (err as { data?: { error?: unknown; field?: unknown } } | null)?.data;
  return data && typeof data.field === 'string' && data.field && typeof data.error === 'string' && data.error
    ? { [data.field]: data.error } : null;
}
