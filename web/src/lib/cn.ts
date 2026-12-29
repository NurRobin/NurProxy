import { twMerge } from 'tailwind-merge';

type ClassValue = string | false | null | undefined;

/**
 * Joins class lists and lets later Tailwind utilities override earlier ones
 * (`cn('w-full py-2', 'w-auto')` → `py-2 w-auto`). Plain string concatenation
 * leaves both classes in place, and whichever Tailwind emits last wins, which
 * silently drops caller overrides.
 */
export function cn(...parts: ClassValue[]): string {
  return twMerge(parts.filter(Boolean).join(' '));
}
