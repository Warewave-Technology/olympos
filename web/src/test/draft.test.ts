// The pure part of the secret draft (docs/design/vaults-v2.md, "In the draft (browser, live)"): the live checks of a
// row, near-duplicate key names, and the items one change request carries.
import { describe, expect, it } from 'vitest';
import { blocks, draftChecks, nearDuplicate, toItems, validPath, type DraftRow } from '../pages/vaults/draft';

const row = (p: Partial<DraftRow>): DraftRow => ({ key: 'db_password', op: 'replace', value: '', confirm: '', keepNewline: false, ...p });
const check = (r: DraftRow, id: string, existing: string[] = []) => draftChecks(r, existing).find((c) => c.id === id);

describe('draft checks', () => {
  it('a confirm that does not match blocks; a matching one passes', () => {
    const bad = row({ value: 's3cret-value', confirm: 's3cret-valu' });
    expect(check(bad, 'match')?.level).toBe('block');
    expect(blocks(bad, [])).toBe(true);
    const good = row({ value: 's3cret-value', confirm: 's3cret-value' });
    expect(check(good, 'match')).toMatchObject({ level: 'ok', text: 'Both entries match' });
    expect(check(good, 'length')).toMatchObject({ level: 'ok', text: '12 characters' });
    expect(check(good, 'ends')).toMatchObject({ level: 'ok', text: 'No spaces or line breaks at the ends' });
    expect(blocks(good, [])).toBe(false);
  });

  it('an empty value blocks', () => {
    expect(check(row({}), 'length')?.level).toBe('block');
  });

  it('"abc\\n" warns about the line break, and toItems sends "abc" unless keepNewline', () => {
    const r = row({ value: 'abc\n', confirm: 'abc\n' });
    expect(check(r, 'newline')).toMatchObject({ level: 'warn', text: 'Ends with a line break, which will be removed' });
    // the line break warning replaces the "no spaces" line
    expect(check(r, 'ends')).toBeUndefined();
    expect(check(r, 'length')?.text).toBe('3 characters');
    expect(blocks(r, [])).toBe(false);
    expect(toItems([r], 'kv/', 'app/db', 7)[0].value).toBe('abc');
    const kept = { ...r, keepNewline: true };
    expect(check(kept, 'newline')).toMatchObject({ level: 'warn', text: 'Ends with a line break, which will be kept' });
    expect(check(kept, 'length')?.text).toBe('4 characters');
    expect(toItems([kept], 'kv/', 'app/db', 7)[0].value).toBe('abc\n');
  });

  it('a multi-line value keeps its inner line breaks; only the trailing one goes, unless kept', () => {
    const PEM = '-----BEGIN X-----\nabc\n-----END X-----\n';
    const r = row({ value: PEM, confirm: PEM });
    expect(check(r, 'newline')?.level).toBe('warn');
    expect(check(r, 'ends')).toBeUndefined();
    expect(toItems([r], 'kv/', 'tls/x', 2)[0].value).toBe('-----BEGIN X-----\nabc\n-----END X-----');
    expect(toItems([{ ...r, keepNewline: true }], 'kv/', 'tls/x', 2)[0].value).toBe(PEM);
  });

  it('spaces at the ends warn without blocking', () => {
    const r = row({ value: ' abc ', confirm: ' abc ' });
    expect(check(r, 'ends')?.level).toBe('warn');
    expect(blocks(r, [])).toBe(false);
  });

  it('a new key named "bad key!" fails the name rule; an existing name blocks; a good one passes', () => {
    expect(check(row({ op: 'create', key: 'bad key!' }), 'key')?.level).toBe('block');
    expect(check(row({ op: 'create', key: 'x'.repeat(129) }), 'key')?.level).toBe('block');
    expect(check(row({ op: 'create', key: '' }), 'key')?.level).toBe('block');
    expect(check(row({ op: 'create', key: 'api_key' }), 'key', ['api_key'])?.level).toBe('block');
    expect(check(row({ op: 'create', key: 'webhook_secret' }), 'key', ['api_key'])).toMatchObject({ level: 'ok', text: 'New key, no similar name' });
    // replace and delete rows have no key check
    expect(check(row({ op: 'replace' }), 'key')).toBeUndefined();
    expect(draftChecks(row({ op: 'delete' }), [])).toEqual([]);
  });

  it('DB_PASSWORD and db_password are near-duplicates, and a near-duplicate new key warns', () => {
    expect(nearDuplicate('DB_PASSWORD', 'db_password')).toBe(true);
    expect(nearDuplicate('db-password', 'DB.PASSWORD')).toBe(true);
    expect(nearDuplicate('db_password', 'db_passwords')).toBe(false);
    const c = check(row({ op: 'create', key: 'db_password', value: 'v', confirm: 'v' }), 'key', ['DB_PASSWORD']);
    expect(c?.level).toBe('warn');
    expect(c?.text).toContain('DB_PASSWORD');
  });

  it('toItems builds create, replace and delete with one base version, and skips unchanged rows', () => {
    const rows: DraftRow[] = [
      row({ key: 'db_password', op: 'replace', value: 'new-pw', confirm: 'new-pw' }),
      row({ key: 'webhook_url', op: 'delete' }),
      row({ key: 'webhook_secret', op: 'create', value: 'whsec', confirm: 'whsec' }),
      row({ key: 'api_key', op: null }),
    ];
    expect(toItems(rows, 'secret/', 'shop/payments', 7)).toEqual([
      { mount: 'secret/', path: 'shop/payments', key: 'db_password', op: 'replace', value: 'new-pw', base_version: 7 },
      { mount: 'secret/', path: 'shop/payments', key: 'webhook_url', op: 'delete', base_version: 7 },
      { mount: 'secret/', path: 'shop/payments', key: 'webhook_secret', op: 'create', value: 'whsec', base_version: 7 },
    ]);
  });

  it('a new path follows the server rules', () => {
    expect(validPath('app/db')).toBe('app/db');
    expect(validPath('/app/db/')).toBe('app/db');
    for (const bad of ['', 'app//db', 'app/./db', 'app/../db', 'app/d b', 'app/db!', 'a'.repeat(513)]) expect(validPath(bad)).toBeNull();
  });
});
