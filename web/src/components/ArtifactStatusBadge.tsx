import { useTranslation } from 'react-i18next';
import type { ArtifactApplyState } from '../lib/types';
import { cn } from '../lib/cn';

type ShownState = ArtifactApplyState | 'inactive';

// Maps a config artifact to one status out of a single vocabulary: Live,
// Applying, Drifted, Apply failed, Inactive. Separate from the entity
// StatusBadge because these are config-lifecycle states, not entity-lifecycle
// states. "Applying" is a change NurProxy stored that the agent has not
// confirmed yet. "Inactive" folds in the enabled flag (e.g. an nginx vhost
// without its sites-enabled link): an artifact that applied fine but is switched
// off on the host is not "live". Each state pairs a dot with a label so meaning
// never relies on color.
const META: Record<ShownState, { badge: string; dot: string; pulse: boolean }> = {
  live: { badge: 'bg-success-soft text-success-fg', dot: 'bg-success', pulse: false },
  applying: { badge: 'bg-info-soft text-info-fg', dot: 'bg-info', pulse: true },
  drifted: { badge: 'bg-warning-soft text-warning-fg', dot: 'bg-warning', pulse: true },
  apply_failed: { badge: 'bg-danger-soft text-danger-fg', dot: 'bg-danger', pulse: false },
  inactive: { badge: 'border border-border-strong bg-surface-2 text-fg-muted', dot: 'bg-fg-faint', pulse: false },
};

/** artifactShownState resolves the one status an artifact is shown with. */
function artifactShownState(state: ArtifactApplyState, enabled = true): ShownState {
  return state === 'live' && !enabled ? 'inactive' : state;
}

export default function ArtifactStatusBadge({
  state,
  enabled = true,
  className,
}: {
  state: ArtifactApplyState;
  /** When false, a live artifact shows as Inactive. */
  enabled?: boolean;
  className?: string;
}) {
  const { t } = useTranslation();
  const shown = artifactShownState(state, enabled);
  const m = META[shown] ?? META.live;
  return (
    <span className={cn('inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium', m.badge, className)}>
      <span className={`h-1.5 w-1.5 rounded-full ${m.dot} ${m.pulse ? 'animate-pulse' : ''}`} />
      {t(`config.state.${shown}`)}
    </span>
  );
}
