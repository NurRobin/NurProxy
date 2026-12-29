import type { ReactNode } from 'react';
import { Info, TriangleAlert, CircleCheck, CircleX, AlignLeft, type LucideIcon } from 'lucide-react';

type Tone = 'info' | 'warning' | 'success' | 'danger' | 'neutral';

const tones: Record<Tone, string> = {
  info: 'border-info-border bg-info-soft text-info-fg',
  warning: 'border-warning-border bg-warning-soft text-warning-fg',
  success: 'border-success-border bg-success-soft text-success-fg',
  danger: 'border-danger-border bg-danger-soft text-danger-fg',
  neutral: 'border-border bg-surface-2 text-fg-muted',
};

// Distinct icon shape per tone so meaning doesn't rely on color alone.
const icons: Record<Tone, LucideIcon> = {
  info: Info,
  warning: TriangleAlert,
  success: CircleCheck,
  danger: CircleX,
  neutral: AlignLeft,
};

// Links inside a callout take the callout's own text color (which has enough
// contrast on the soft background) and are told apart by an underline and
// weight, not by the accent color, which fails contrast on warning-soft.
const linkStyles =
  '[&_a]:font-semibold [&_a]:text-current [&_a]:underline [&_a]:decoration-current/60 [&_a]:underline-offset-2 ' +
  '[&_a:hover]:decoration-current [&_a:hover]:decoration-2';

export default function Callout({ tone = 'info', title, children }: { tone?: Tone; title?: ReactNode; children?: ReactNode }) {
  const Icon = icons[tone];
  return (
    <div className={`flex gap-3 rounded-xl border px-4 py-3 text-sm leading-5 ${tones[tone]} ${linkStyles}`}>
      {/* The icon box is one text line tall, so the icon centres on the first line. */}
      <span className="flex h-5 flex-shrink-0 items-center">
        <Icon className="h-4 w-4" aria-hidden="true" />
      </span>
      <div className="min-w-0 max-w-[75ch] text-pretty">
        {title && <p className="font-semibold">{title}</p>}
        {children && <div className={title ? 'mt-0.5' : ''}>{children}</div>}
      </div>
    </div>
  );
}
