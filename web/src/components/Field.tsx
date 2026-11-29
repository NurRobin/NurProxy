import { Children, cloneElement, isValidElement, useId, useState, type ReactElement, type InputHTMLAttributes, type SelectHTMLAttributes, type TextareaHTMLAttributes, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Eye, EyeOff } from 'lucide-react';
import HelpTip from './HelpTip';
import { cn } from '../lib/cn';

export type ControlSize = 'sm' | 'md';

// Inputs sit one step darker than the card they are on (bg vs. surface) and use
// --border-input, so a field is recognisable without focus. md is 38px tall,
// the same as md buttons; sm is 32px like sm buttons. Text is 16px below the sm
// breakpoint so iOS does not zoom into a focused field.
const fieldBase =
  'block w-full rounded-lg border border-border-input bg-bg px-3 text-base text-fg placeholder:text-fg-faint transition-colors sm:text-sm ' +
  'focus:border-accent focus-visible:outline-none focus:ring-2 focus:ring-accent/30 ' +
  'disabled:cursor-not-allowed disabled:border-border disabled:bg-surface-2 disabled:text-fg-faint ' +
  'aria-[invalid=true]:border-danger';

const heights: Record<ControlSize, string> = {
  sm: 'h-8',
  md: 'h-[38px]',
};

type SizeProp = { controlSize?: ControlSize };

export function Input({ className, controlSize = 'md', ...rest }: InputHTMLAttributes<HTMLInputElement> & SizeProp) {
  return <input className={cn(fieldBase, heights[controlSize], className)} {...rest} />;
}

/** Password/secret input with a built-in show/hide toggle (consistent SVG eye). */
export function PasswordInput({ className, ...rest }: Omit<InputHTMLAttributes<HTMLInputElement>, 'type'> & SizeProp) {
  const { t } = useTranslation();
  const [show, setShow] = useState(false);
  const label = show ? t('common.hidePassword') : t('common.showPassword');
  return (
    <div className="relative">
      <Input type={show ? 'text' : 'password'} className={cn('pr-11', className)} {...rest} />
      <button
        type="button"
        onClick={() => setShow((v) => !v)}
        aria-label={label}
        aria-pressed={show}
        title={label}
        className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-lg text-fg-muted transition-colors hover:text-fg"
      >
        {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
      </button>
    </div>
  );
}

export function Textarea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={cn(fieldBase, 'py-2', className)} {...rest} />;
}

/**
 * Styled native select: the browser arrow is replaced by a themed chevron
 * (`.np-select` in index.css) and the text starts at the same 12px inset as
 * inputs.
 */
export function Select({ className, controlSize = 'md', children, ...rest }: SelectHTMLAttributes<HTMLSelectElement> & SizeProp & { children: ReactNode }) {
  return (
    <select className={cn(fieldBase, heights[controlSize], 'np-select appearance-none pr-9', className)} {...rest}>
      {children}
    </select>
  );
}

interface FieldProps {
  label: string;
  htmlFor?: string;
  hint?: ReactNode;
  /** Slug in the wiki glossary this term links to. */
  help?: string;
  children: ReactNode;
  className?: string;
}

// Form controls a Field links its label to (function declarations are hoisted).
const CONTROLS = new Set<unknown>(['input', 'select', 'textarea', Input, PasswordInput, Textarea, Select]);

/**
 * A labelled field row with an optional inline help affordance and hint text.
 * The label is tied to its control: `htmlFor` when given, otherwise the first
 * Input/PasswordInput/Select/Textarea child without an id gets a generated one.
 * The hint is linked as the control's description.
 */
export function Field({ label, htmlFor, hint, help, children, className }: FieldProps) {
  const autoId = useId();
  const hintId = `${autoId}-hint`;
  type ControlProps = { id?: string; 'aria-describedby'?: string };
  const list = Children.toArray(children);
  const at = list.findIndex((c) => isValidElement(c) && CONTROLS.has(c.type));
  const control = at >= 0 ? (list[at] as ReactElement<ControlProps>) : null;
  const controlId = control ? (control.props.id ?? htmlFor ?? autoId) : htmlFor;
  const content = control
    ? list.map((c, i) => (i !== at ? c : cloneElement(control, {
      id: controlId,
      'aria-describedby': [control.props['aria-describedby'], hint ? hintId : undefined].filter(Boolean).join(' ') || undefined,
    })))
    : children;
  return (
    <div className={className}>
      <div className="mb-1.5 flex items-center gap-1.5">
        <label htmlFor={controlId} className="text-sm font-medium text-fg">
          {label}
        </label>
        {help && <HelpTip term={help} />}
      </div>
      {content}
      {hint && <p id={hintId} className="mt-1.5 text-xs text-fg-faint">{hint}</p>}
    </div>
  );
}

/**
 * Checkbox with its label as the hit area. The box is vertically centred on the
 * first text line, and a disabled checkbox dims its label instead of fading the
 * whole row.
 */
export function Checkbox({ className, label, hint, disabled, ...rest }: InputHTMLAttributes<HTMLInputElement> & { label: ReactNode; hint?: ReactNode }) {
  return (
    <label
      className={cn(
        'flex min-h-8 items-start gap-2.5 py-1 text-sm',
        disabled ? 'cursor-not-allowed text-fg-faint' : 'cursor-pointer text-fg',
      )}
    >
      <input
        type="checkbox"
        disabled={disabled}
        className={cn('mt-0.5 h-4 w-4 flex-shrink-0 rounded', disabled && 'cursor-not-allowed', className)}
        {...rest}
      />
      <span className="min-w-0">
        {label}
        {hint && <span className="mt-0.5 block text-xs text-fg-muted">{hint}</span>}
      </span>
    </label>
  );
}
