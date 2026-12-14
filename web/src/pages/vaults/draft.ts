// The pure part of the draft of a secret (docs/design/vaults-v2.md, "In the draft (browser, live)"). A draft row
// holds a value only in React state: nothing here stores, logs or sends it. toItems builds the items of the one
// change request; the review step (Task 7) sends them.
import type { ChangeItemInput } from '../../api/types';

export type DraftOp = 'replace' | 'create' | 'delete';

export interface DraftRow {
  key: string;
  /** null: unchanged. */
  op: DraftOp | null;
  value: string;
  confirm: string;
  /** Send a trailing line break as typed instead of removing it. */
  keepNewline: boolean;
  /** Stable identity of the row in the editor (a new key's name changes while it is typed); not sent. */
  id?: number;
}

export type CheckLevel = 'ok' | 'warn' | 'block';
export type CheckId = 'key' | 'match' | 'length' | 'newline' | 'ends';
/** One live check of a draft row. `block` keeps the draft from going to review; `warn` only informs. */
export interface Check {
  id: CheckId;
  level: CheckLevel;
  text: string;
}

/** A new key name, as the API documents it for create items. */
export const KEY_NAME = /^[A-Za-z0-9_.-]{1,128}$/;

const squash = (s: string) => s.toLowerCase().replace(/[_.-]/g, '');
/** Equal after lower-casing and removing `_`, `-` and `.` (DB_PASSWORD and db_password). */
export function nearDuplicate(a: string, b: string): boolean {
  return squash(a) === squash(b);
}

/** The value toItems sends: one trailing `\n` removed unless the maker keeps it. */
export function sentValue(row: DraftRow): string {
  return !row.keepNewline && row.value.endsWith('\n') ? row.value.slice(0, -1) : row.value;
}

/** The live checks of a row; `existing` is every other key name the secret would hold (for a new key's name). */
export function draftChecks(row: DraftRow, existing: string[]): Check[] {
  if (row.op === null || row.op === 'delete') return [];
  const checks: Check[] = [];
  if (row.op === 'create') {
    const similar = existing.find((k) => k !== row.key && nearDuplicate(k, row.key));
    if (!KEY_NAME.test(row.key)) checks.push({ id: 'key', level: 'block', text: 'Letters, digits, _ . and - only, at most 128 characters' });
    else if (existing.includes(row.key)) checks.push({ id: 'key', level: 'block', text: 'Already a key of this secret' });
    else if (similar) checks.push({ id: 'key', level: 'warn', text: `Similar to ${similar}` });
    else checks.push({ id: 'key', level: 'ok', text: 'New key, no similar name' });
  }

  // nothing typed yet: one line says so, the others follow once there is a value
  if (row.value === '' && row.confirm === '') return [...checks, { id: 'length', level: 'block', text: 'Empty value' }];
  if (row.value !== row.confirm) checks.push({ id: 'match', level: 'block', text: row.confirm ? 'The entries do not match' : 'Type the value again under Confirm' });
  else checks.push({ id: 'match', level: 'ok', text: 'Both entries match' });

  const n = Array.from(sentValue(row)).length;
  checks.push(n === 0 ? { id: 'length', level: 'block', text: 'Empty value' } : { id: 'length', level: 'ok', text: n === 1 ? '1 character' : `${n} characters` });

  // a trailing line break has its own line; the "ends" line looks at the rest
  const newline = row.value.endsWith('\n');
  const rest = newline ? row.value.slice(0, -1) : row.value;
  if (newline) checks.push({ id: 'newline', level: 'warn', text: row.keepNewline ? 'Ends with a line break, which will be kept' : 'Ends with a line break, which will be removed' });
  if (rest !== rest.trim()) checks.push({ id: 'ends', level: 'warn', text: 'Starts or ends with a space or line break' });
  else if (!newline) checks.push({ id: 'ends', level: 'ok', text: 'No spaces or line breaks at the ends' });
  return checks;
}

/** A check of the row keeps the draft from going to review. */
export function blocks(row: DraftRow, existing: string[]): boolean {
  return draftChecks(row, existing).some((c) => c.level === 'block');
}

/** The rows that change something. */
export const changed = (rows: DraftRow[]) => rows.filter((r) => r.op !== null);

/** A row holds a value (typed in New value or Confirm). */
export const holdsValue = (rows: DraftRow[]) => rows.some((r) => r.value !== '' || r.confirm !== '');

/** The draft holds work a leave would lose: any change (a removal too) or a value. The leave guards are on. */
export const holdsWork = (rows: DraftRow[]) => changed(rows).length > 0 || holdsValue(rows);

/** The same row: by id when it has one, else the same object. */
export const sameRow = (a: DraftRow, b: DraftRow) => (a.id !== undefined ? a.id === b.id : a === b);

/** Every key name the secret would hold besides `row`: the existing keys and the other new keys of the draft. */
export function othersOf(row: DraftRow, rows: DraftRow[], keys: string[]): string[] {
  return [...keys, ...rows.filter((r) => r !== row && r.op === 'create').map((r) => r.key)];
}

/** One item per changed key, all on one path and one base version (0 creates the secret). */
export function toItems(rows: DraftRow[], mount: string, path: string, base: number): ChangeItemInput[] {
  return changed(rows).map((r) =>
    r.op === 'delete' ? { mount, path, key: r.key, op: 'delete', base_version: base } : { mount, path, key: r.key, op: r.op as DraftOp, value: sentValue(r), base_version: base },
  );
}

/** A secret path below its mount, as the server's NormalizePath: the trimmed path, or null when the server refuses it. */
export function validPath(p: string): string | null {
  const t = p.trim().replace(/^\/+|\/+$/g, '');
  if (t === '' || t.length > 512) return null;
  return t.split('/').every((s) => s !== '.' && s !== '..' && /^[A-Za-z0-9._-]+$/.test(s)) ? t : null;
}
