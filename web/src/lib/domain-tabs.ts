export type EditTab = 'general' | 'headers' | 'routes' | 'access' | 'failover' | 'certificate' | 'advanced';
export const EDIT_TABS: EditTab[] = ['general', 'headers', 'routes', 'access', 'failover', 'certificate', 'advanced'];

/** The drafts of the domain dialog that are saved apart from the form tabs. */
export interface DraftsDirty {
  maintenance: boolean;
  backups: boolean;
  errorPage: boolean;
  access: boolean;
  headers: boolean;
}

/** Every tab of the domain dialog with an unsaved edit, in tab order. */
export function unsavedTabs(formTabs: readonly EditTab[], drafts: DraftsDirty): EditTab[] {
  return EDIT_TABS.filter((tab) => formTabs.includes(tab)
    || (tab === 'general' && drafts.maintenance)
    || (tab === 'failover' && drafts.backups)
    || (tab === 'advanced' && drafts.errorPage)
    || (tab === 'access' && drafts.access)
    || (tab === 'headers' && drafts.headers));
}
