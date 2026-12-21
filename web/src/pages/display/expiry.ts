// When a display's pairing expires, as the displays list and the screen both say it (design decision 5).
import { daysUntil, plural } from '../../lib/format';

/** From this many days before expiry, the list and the screen say when a display expires. */
export const EXPIRY_NOTICE_DAYS = 14;

/** "expires in 10 days" from 14 days before the token expires; null before then, or without a date. */
export function expiresIn(iso: string | null | undefined, now: number): string | null {
  const days = daysUntil(iso, now);
  if (days === null || days > EXPIRY_NOTICE_DAYS) return null;
  return `expires in ${plural(Math.max(days, 0), 'day')}`;
}
