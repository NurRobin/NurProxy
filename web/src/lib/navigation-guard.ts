/** Query parameters that open a dialog: a link that changes one swaps or closes the form behind it. */
const DIALOG_PARAMS = ['edit', 'new'];

/**
 * Whether a navigation would throw away a dirty form: the rules are listed at
 * UnsavedGuardProvider.
 */
export function leavesEdits(
  current: { pathname: string; search: string },
  next: { pathname: string; search: string },
  action: string,
): boolean {
  if (current.pathname !== next.pathname) return true;
  if (current.search === next.search) return false;
  if (action === 'POP') return true;
  if (action !== 'PUSH') return false;
  const from = new URLSearchParams(current.search);
  const to = new URLSearchParams(next.search);
  return DIALOG_PARAMS.some((key) => from.get(key) !== to.get(key));
}
