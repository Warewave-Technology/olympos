// Shell quoting for commands the UI shows to be copied and pasted.

/** One POSIX shell word: as is when it has only safe characters, else in single quotes. */
export function shellQuote(s: string): string {
  if (/^[A-Za-z0-9._\-/=:@%+,]+$/.test(s)) return s;
  return `'${s.replace(/'/g, `'\\''`)}'`;
}
