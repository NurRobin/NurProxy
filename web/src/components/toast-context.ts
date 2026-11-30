import { createContext, useContext } from 'react';
import { ApiError, UnauthorizedError } from '../lib/api';

export type ToastVariant = 'error' | 'success' | 'info';

export interface ToastRecord {
  id: number;
  message: string;
  variant: ToastVariant;
  at: string; // ISO timestamp
}

export interface ToastAction {
  label: string;
  onClick: () => void;
}

export interface ToastOptions {
  action?: ToastAction;
  /** Override the auto-dismiss duration in ms. */
  duration?: number;
}

/**
 * Actions only. The value is referentially stable for the provider's lifetime,
 * so pages can list `toast` in hook dependencies without refetching every time
 * a toast appears.
 */
export interface ToastContextValue {
  push: (message: string, variant?: ToastVariant, opts?: ToastOptions) => void;
  error: (message: string) => void;
  success: (message: string) => void;
}

/** Notification-centre state; changes on every toast, so kept apart. */
export interface ToastHistoryValue {
  /** Recent notifications (newest first), retained after the transient toast fades. */
  history: ToastRecord[];
  /** Count of unseen errors since the notification center was last opened. */
  unseen: number;
  markSeen: () => void;
  clearHistory: () => void;
}

export const ToastContext = createContext<ToastContextValue | null>(null);
export const ToastHistoryContext = createContext<ToastHistoryValue | null>(null);

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}

export function useToastHistory(): ToastHistoryValue {
  const ctx = useContext(ToastHistoryContext);
  if (!ctx) throw new Error('useToastHistory must be used within ToastProvider');
  return ctx;
}

/** Pulls a readable message out of an API error (strips the "API error 500:" prefix). */
export function errMessage(err: unknown, fallback = 'Something went wrong'): string {
  // Session expiry is handled globally (the app returns to the login screen) —
  // return an empty message so the toast layer drops it instead of toasting.
  if (err instanceof UnauthorizedError) return '';
  // The API answers errors as {"error": "..."}; show that text, not the JSON.
  if (err instanceof ApiError) {
    const data = err.data as { error?: unknown } | undefined;
    if (data && typeof data.error === 'string' && data.error.trim()) return data.error.trim();
  }
  if (err instanceof Error) {
    return err.message.replace(/^API error \d+:\s*/, '').trim() || fallback;
  }
  return fallback;
}
