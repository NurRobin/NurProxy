import { cn } from '../lib/cn';
import type { NavBadgeInfo } from './navBadges';

const TONE = {
  danger: 'bg-danger-soft text-danger-fg',
  warning: 'bg-warning-soft text-warning-fg',
  neutral: 'bg-surface-2 text-fg-muted ring-1 ring-border-strong',
} as const;

// Solid fills for the small corner badge on icons, where a soft fill would vanish.
const SOLID = {
  danger: 'bg-danger text-white',
  warning: 'bg-warning text-[oklch(0.22_0.03_60)]',
  neutral: 'bg-fg-muted text-bg',
} as const;

/**
 * Count next to a nav label (`pill`) or on the corner of a nav icon (`corner`,
 * the parent must be `relative`). The label goes to assistive tech and the tooltip.
 */
export default function NavBadge({ badge, variant = 'pill' }: { badge?: NavBadgeInfo; variant?: 'pill' | 'corner' }) {
  if (!badge) return null;
  const shown = typeof badge.count === 'number' && badge.count > 99 ? '99+' : badge.count;
  return (
    <span
      title={badge.label}
      className={cn(
        'text-center font-semibold tabular-nums',
        variant === 'pill'
          ? cn('min-w-6 rounded-full px-1.5 py-0.5 text-xs', TONE[badge.tone])
          : cn('pointer-events-none absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full px-1 text-[10px] leading-none', SOLID[badge.tone]),
      )}
    >
      <span aria-hidden="true">{shown}</span>
      <span className="sr-only">{badge.label}</span>
    </span>
  );
}
