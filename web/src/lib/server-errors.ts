import type { TFunction } from 'i18next';
import { errMessage } from '../components/toast-context';

// Server error texts the dashboard knows, matched case-insensitively against
// the API's {"error"} message (or a provider's test message), mapped to locale
// keys under serverErrors.*.
const KNOWN: { match: RegExp; key: string }[] = [
  { match: /current password is incorrect/i, key: 'serverErrors.wrongCurrentPassword' },
  { match: /invalid credentials/i, key: 'serverErrors.wrongPassword' },
  { match: /too many failed login attempts/i, key: 'serverErrors.rateLimited' },
  { match: /invalid api token|invalid request headers|authentication error/i, key: 'serverErrors.invalidToken' },
  { match: /new password must be at least 8|password must be at least 8/i, key: 'serverErrors.passwordTooShort' },
  { match: /database is locked/i, key: 'serverErrors.databaseBusy' },
];

/**
 * Turns a server error (or its text) into the user's language when it is a
 * known one; anything else is shown as the server sent it, first letter
 * upper-case.
 */
export function serverErrorText(t: TFunction, err: unknown, fallback = ''): string {
  const raw = typeof err === 'string' ? err : errMessage(err, fallback);
  const known = KNOWN.find((k) => k.match.test(raw));
  if (known) return t(known.key);
  const s = raw.trim();
  return s ? s[0].toUpperCase() + s.slice(1) : fallback;
}
