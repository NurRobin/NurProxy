import { cn } from '../lib/cn';

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'danger-ghost';
export type ButtonSize = 'sm' | 'md';

// Every variant carries a 1px border (transparent where none is visible) so all
// variants of one size have the same height, and md matches the 38px inputs.
// Disabled buttons get an explicit muted look instead of opacity: a faded
// accent button reads as a "soft" variant, not as switched off. Pointer events
// stay on so a `title` explaining why it is disabled still shows.
const base =
  'inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg border font-medium transition-colors ' +
  'disabled:cursor-not-allowed disabled:border-border disabled:bg-surface-2 disabled:text-fg-faint disabled:shadow-none';

const variants: Record<ButtonVariant, string> = {
  primary: 'border-transparent bg-accent text-accent-fg hover:bg-accent-hover',
  secondary: 'border-border-strong bg-surface text-fg hover:bg-surface-2',
  ghost: 'border-transparent text-fg-muted hover:bg-surface-2 hover:text-fg disabled:border-transparent disabled:bg-transparent',
  danger: 'border-transparent bg-danger text-white hover:brightness-110',
  'danger-ghost': 'border-danger-border text-danger-fg hover:bg-danger-soft',
};

const sizes: Record<ButtonSize, string> = {
  sm: 'h-8 px-3 text-sm',
  md: 'h-[38px] px-4 text-sm',
};

export function buttonClass(variant: ButtonVariant = 'primary', size: ButtonSize = 'md', extra = '') {
  return cn(base, variants[variant], sizes[size], extra);
}
