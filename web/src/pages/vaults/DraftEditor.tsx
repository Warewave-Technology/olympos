// The draft of a secret (docs/design/vaults-v2-edit.html): a target strip that says where the change goes, the keys
// with Replace and Remove, new keys, and the sticky bar with Discard and Review. Changed rows are pinned above the
// unchanged keys on every page; the unchanged keys are filtered, sorted and paged with their state in the URL (k_).
// The rows, values included, live in the React state of the secret page (rows / setRows): never in the URL, storage,
// the query cache or a log. Value fields are masked, uncontrolled textareas (multi-line values keep their line breaks):
// React never writes the value into a DOM attribute or text node, and browsers and password managers do not save it.
import { useId, useLayoutEffect, useRef, useState, type Dispatch, type SetStateAction } from 'react';
import type { Environment, Vault } from '../../api/types';
import { secretRoute } from '../../router';
import { Badge, EmptyState } from '../../ui/kit';
import { EnvBadge, envTone } from '../../ui/EnvBadge';
import { CheckIcon, IconChevronDown, IconEye, IconEyeOff } from '../../ui/icons';
import { Select } from '../../ui/Select';
import { TABLE_SIZES, useSetSearch, useTableUrlState } from '../../ui/tableState';
import { blocks, changed, draftChecks, othersOf, sameRow, sentValue, validPath, type Check, type DraftRow } from './draft';
import { useScrubOnPageHide } from './useDraftGuards';
import { UrlFilterInput } from './KeysTable';
import { ProviderBadge, vaultWhere } from './VaultPage';

export interface DraftEditorProps {
  vault: Vault;
  environment: Environment;
  mount: string;
  /** The path below the mount; for a new secret, what the maker typed so far. */
  path: string;
  /** Given for a new secret: the path is typed in the target strip. */
  onPathChange?: (path: string) => void;
  /** The version the draft is based on (0 for a new secret), fixed when the draft started. */
  base: number;
  /** The secret's current version now, when it moved past `base` after the draft started. */
  moved?: number;
  /** The keys of the secret at the base version. */
  keys: string[];
  rows: DraftRow[];
  setRows: Dispatch<SetStateAction<DraftRow[]>>;
  /** Drop the draft: the owner of the rows clears them. */
  onDiscard: () => void;
  onReview: (rows: DraftRow[]) => void;
}

const DEFAULTS = { sort: 'key', dir: 'asc' as const, size: 25 };
const OP_SIGN = { create: '+', replace: '~', delete: '−' } as const;
const OP_CLASS = { create: 'add', replace: 'rep', delete: 'del' } as const;
const OP_NAME = { create: 'Added', replace: 'Replaced', delete: 'Removed' } as const;
const changes = (n: number) => (n === 1 ? '1 change' : `${n} changes`);

let lastId = 0;
const newRow = (key: string, op: DraftRow['op']): DraftRow => ({ id: ++lastId, key, op, value: '', confirm: '', keepNewline: false });

export function DraftEditor({ vault, environment, mount, path, onPathChange, base, moved, keys, rows, setRows, onDiscard, onReview }: DraftEditorProps) {
  const search = secretRoute.useSearch();
  const set = useSetSearch();
  const t = useTableUrlState('k_', DEFAULTS);
  const [view, setView] = useState<'all' | 'changed'>('all');
  /** The row just added: its first field takes the focus. */
  const [fresh, setFresh] = useState<number | null>(null);
  const isNew = onPathChange !== undefined;

  const pinned = changed(rows);
  const touched = new Set(pinned.filter((r) => r.op !== 'create').map((r) => r.key));
  const rest = keys.filter((k) => !touched.has(k));
  const q = (search.k_q ?? '').trim().toLowerCase();
  const dir = t.sort === 'key' ? t.dir : 'asc';
  const matching = rest.filter((k) => k.toLowerCase().includes(q)).sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }) * (dir === 'asc' ? 1 : -1));
  const pages = Math.max(1, Math.ceil(matching.length / t.size));
  const cur = Math.min(t.page, pages - 1);
  const visible = matching.slice(cur * t.size, cur * t.size + t.size);

  const n = pinned.length;
  const count = (op: DraftRow['op']) => pinned.filter((r) => r.op === op).length;
  const goodPath = validPath(path);
  const canReview = n > 0 && !pinned.some((r) => blocks(r, othersOf(r, rows, keys))) && (!isNew || goodPath !== null);
  const shown = goodPath ?? path.trim();
  const title = isNew && !shown ? `Change a new secret in ${mount}` : `Change ${mount}${shown}`;

  const add = (key: string, op: DraftRow['op']) => {
    const r = newRow(key, op);
    setFresh(r.id!);
    setRows((rs) => [...rs, r]);
  };
  const update = (row: DraftRow, patch: Partial<DraftRow>) => setRows((rs) => rs.map((r) => (sameRow(r, row) ? { ...r, ...patch } : r)));
  const undo = (row: DraftRow) => setRows((rs) => rs.filter((r) => !sameRow(r, row)));

  return (
    <>
      <div className={`target tone-${envTone(environment)}`}>
        <EnvBadge environment={environment} />
        <span className="mono">{vaultWhere(vault)}</span>
        <ProviderBadge vault={vault} />
        {isNew ? (
          <span className="inline-sm">
            <span className="path">{mount}</span>
            <input
              className="in mono target-path"
              aria-label="Path"
              placeholder="app/name"
              value={path}
              onChange={(e) => onPathChange(e.target.value)}
              aria-invalid={path.trim() !== '' && !goodPath}
              aria-describedby={path.trim() !== '' && !goodPath ? 'draft-path-err' : undefined}
              autoComplete="off"
              spellCheck={false}
            />
          </span>
        ) : (
          <span className="path">
            {mount}
            {path}
          </span>
        )}
        {isNew ? (
          <span className="muted small">new secret</span>
        ) : (
          <span className="muted small">
            based on <b className="mono strong">v{base}</b>
          </span>
        )}
        <Badge tone="info" className="target-end">
          Draft · not sent
        </Badge>
      </div>
      {isNew && path.trim() !== '' && !goodPath && (
        <div className="field-error draft-note" id="draft-path-err">
          Letters, digits, . _ and - between slashes, at most 512 characters, no empty, . or .. parts
        </div>
      )}
      {moved !== undefined && (
        <div className="field-error draft-note" role="status">
          {`This secret is now at v${moved}. Your draft started from v${base}, so the review will refuse it: discard it and start again from v${moved}.`}
        </div>
      )}

      <section className="card draft">
        <div className="draft-head">
          <div>
            <h2>{title}</h2>
            <div className="muted small draft-sub">
              Every change below goes into one request and is written as one version (all or nothing).
            </div>
          </div>
          <span className="inline-sm">
            <span className="pills" role="group" aria-label="Show">
              <button type="button" className="pill" aria-pressed={view === 'all'} onClick={() => setView('all')}>
                All · {rest.length + n}
              </button>
              <button type="button" className="pill" aria-pressed={view === 'changed'} onClick={() => setView('changed')}>
                Changed · {n}
              </button>
            </span>
            <UrlFilterInput value={search.k_q ?? ''} onChange={(v) => set({ k_q: v || undefined, k_page: undefined })} placeholder="Filter keys" label="Filter keys" width={200} />
            <button type="button" className="btn" onClick={() => add('', 'create')}>
              + Add key
            </button>
          </span>
        </div>

        <div className="draft-cols">
          <span />
          <button
            type="button"
            className="th-sort on"
            aria-label={`Key, sorted ${dir === 'asc' ? 'A to Z' : 'Z to A'}`}
            onClick={() => t.setSort({ id: 'key', dir: dir === 'asc' ? 'desc' : 'asc' })}
          >
            <span>Key</span>
            <IconChevronDown className={`th-sort-ico ${dir}`} />
          </button>
          <span>Change</span>
          <span />
        </div>

        {n > 0 && (
          <>
            <div className="draft-pin">{`Your ${changes(n)}, pinned to the top of every page`}</div>
            <ul className="draft-rows" aria-label="Your changes">
              {pinned.map((r) => (
                <ChangeRow key={r.id ?? `${r.op}:${r.key}`} row={r} others={othersOf(r, rows, keys)} focus={r.id === fresh} onChange={(p) => update(r, p)} onUndo={() => undo(r)} />
              ))}
            </ul>
          </>
        )}

        {view === 'changed' ? (
          n === 0 && <EmptyState title="No changes yet">Replace, remove or add a key; your changes show here.</EmptyState>
        ) : rest.length === 0 ? (
          n === 0 && <EmptyState title="No keys yet">{isNew ? 'A new secret starts empty. Add its first key above.' : 'This secret holds no keys. Add its first key above.'}</EmptyState>
        ) : matching.length === 0 ? (
          <EmptyState title="No key matches this filter">Clear the filter to see more keys.</EmptyState>
        ) : (
          <ul className="draft-rows" aria-label="Unchanged keys">
            {visible.map((k) => (
              <li key={k} className="krow same">
                <span className="op" aria-hidden="true">
                  ·
                </span>
                <span className="kn">{k}</span>
                <span className="dots">unchanged</span>
                <span className="inline-sm">
                  <button type="button" className="btn sm" aria-label={`Replace ${k}`} onClick={() => add(k, 'replace')}>
                    Replace
                  </button>
                  <button type="button" className="btn sm" aria-label={`Remove ${k}`} onClick={() => add(k, 'delete')}>
                    Remove
                  </button>
                </span>
              </li>
            ))}
          </ul>
        )}

        {view === 'all' && rest.length > 0 && (
          <Foot count={matching.length} total={rest.length} page={cur} pages={pages} size={t.size} onPage={t.setPage} onSize={t.setSize} />
        )}

        <div className="draft-bar">
          <span className="draft-sum">
            <b className="strong">{changes(n)}</b>{' '}
            <span className="muted">{`· ${count('create')} added · ${count('replace')} replaced · ${count('delete')} removed · values stay in this browser until you send`}</span>
          </span>
          <span className="inline-sm">
            <button type="button" className="btn" onClick={onDiscard}>
              Discard
            </button>
            <button type="button" className="btn pri" disabled={!canReview} onClick={() => onReview(pinned)}>
              Review {changes(n)}
            </button>
          </span>
        </div>
      </section>
    </>
  );
}

/** "1–25 of 40 unchanged keys", rows per page and the pager, as the footer of the data tables. */
function Foot({ count, total, page, pages, size, onPage, onSize }: { count: number; total: number; page: number; pages: number; size: number; onPage: (p: number) => void; onSize: (n: number) => void }) {
  const noun = count === 1 ? 'unchanged key' : 'unchanged keys';
  const from = page * size + 1;
  const to = Math.min(count, page * size + size);
  const showPager = count > Math.min(...TABLE_SIZES);
  return (
    <div className="dt-foot">
      <span className="dt-range" aria-live="polite">
        {count === 0 ? `0 of ${total} ${noun}` : `${from}–${to} of ${count} ${noun}`}
        {count !== total ? <span className="muted"> · filtered from {total}</span> : null}
      </span>
      {showPager && (
        <div className="dt-controls">
          <span className="inline-sm">
            <span className="muted small" aria-hidden="true">
              Rows
            </span>
            <Select<string> size="sm" inline aria-label="Rows per page" value={String(size)} onChange={(v) => onSize(Number(v))} options={TABLE_SIZES.map((s) => ({ value: String(s), label: String(s) }))} />
          </span>
          <nav className="inline-sm" aria-label="Unchanged keys pages">
            <button type="button" className="btn sm" onClick={() => onPage(page - 1)} disabled={page === 0} aria-label="Previous page">
              Previous
            </button>
            <span className="muted small" aria-current="page">
              Page {page + 1} of {pages}
            </span>
            <button type="button" className="btn sm" onClick={() => onPage(page + 1)} disabled={page >= pages - 1} aria-label="Next page">
              Next
            </button>
          </nav>
        </div>
      )}
    </div>
  );
}

/** A replaced, added or removed key: its value pair and checks, or the removal note, and Undo. */
function ChangeRow({ row, others, focus, onChange, onUndo }: { row: DraftRow; others: string[]; focus: boolean; onChange: (p: Partial<DraftRow>) => void; onUndo: () => void }) {
  const op = row.op!;
  const checks = draftChecks(row, others);
  const keyCheck = checks.filter((c) => c.id === 'key');
  const name = row.key || 'the new key';
  return (
    <li className={`krow ${OP_CLASS[op]}`}>
      <span className="op" title={OP_NAME[op]}>
        <span aria-hidden="true">{OP_SIGN[op]}</span>
        <span className="sr-only">{OP_NAME[op]}</span>
      </span>
      {op === 'create' ? (
        <div>
          <input className="in mono" aria-label="New key name" value={row.key} onChange={(e) => onChange({ key: e.target.value })} autoFocus={focus} autoComplete="off" spellCheck={false} />
          <Checks checks={keyCheck} />
        </div>
      ) : (
        <span className="kn">{row.key}</span>
      )}
      {op === 'delete' ? (
        <span className="krow-gone">Removed in the new version. Older versions keep it until destroyed.</span>
      ) : (
        <div>
          <div className="vpair">
            <ValueInput label="New value" name={`New value of ${name}`} current={row.value} keepNewline={row.keepNewline} onChange={(value) => onChange({ value })} focus={focus && op === 'replace'} />
            <ValueInput label="Confirm" name={`Confirm ${name}`} current={row.confirm} keepNewline={row.keepNewline} onChange={(confirm) => onChange({ confirm })} />
          </div>
          <Checks checks={checks.filter((c) => c.id !== 'key')} keep={row.keepNewline} onKeep={() => onChange({ keepNewline: !row.keepNewline })} />
        </div>
      )}
      <span>
        <button type="button" className="btn sm" aria-label={`Undo ${row.key || 'new key'}`} onClick={onUndo}>
          Undo
        </button>
      </span>
    </li>
  );
}

function Checks({ checks, keep, onKeep }: { checks: Check[]; keep?: boolean; onKeep?: () => void }) {
  if (checks.length === 0) return null;
  return (
    <div className="checks">
      {checks.map((c) => (
        <span key={c.id}>
          <CheckIcon ok={c.level !== 'block'} warn={c.level === 'warn'} />
          {c.text}
          {c.id === 'newline' && onKeep && (
            <>
              {': '}
              <button type="button" className="link-btn" onClick={onKeep}>
                {keep ? 'remove it' : 'keep it'}
              </button>
            </>
          )}
        </span>
      ))}
    </div>
  );
}

/** The browser masks a textarea itself (-webkit-text-security); else a summary covers a transparent text. */
const textSecurity = typeof CSS !== 'undefined' && typeof CSS.supports === 'function' && CSS.supports('-webkit-text-security', 'disc');
const lineCount = (v: string) => v.split('\n').length;

/**
 * A value in a masked, uncontrolled textarea with a show/hide toggle. Uncontrolled: React never writes the value into
 * the DOM (no value attribute, no text node); the browser holds it in the field and onInput hands it to the draft.
 * `current` is the row's value in React state: it restores the field once when it mounts again (back from the review),
 * through the value property only, and after a back/forward-cache restore (useScrubOnPageHide clears it on pagehide).
 * No name and no form, autocomplete off and the password-manager and grammar-checker opt-outs.
 */
function ValueInput({ label, name, current, keepNewline, onChange, focus }: { label: string; name: string; current: string; keepNewline: boolean; onChange: (v: string) => void; focus?: boolean }) {
  const [show, setShow] = useState(false);
  const ref = useRef<HTMLTextAreaElement>(null);
  const id = useId();
  // once, on mount: later values come from the field itself
  useLayoutEffect(() => {
    if (ref.current && current) ref.current.value = current;
  }, []);
  useScrubOnPageHide(ref, current);
  const masked = !show;
  // the summary counts what will be sent, as the row's checks do
  const sent = sentValue({ key: '', op: 'replace', value: current, confirm: '', keepNewline });
  const lines = lineCount(sent);
  const chars = Array.from(sent).length;
  return (
    <div>
      <label className="lbl" htmlFor={id}>
        {label}
      </label>
      <div className="vin">
        <span className="vin-field">
          <textarea
            ref={ref}
            id={id}
            className={`mono${masked ? ' masked' : ''}${masked && !textSecurity ? ' masked-cover' : ''}`}
            aria-label={name}
            rows={Math.min(lineCount(current), 12)}
            wrap="off"
            onInput={(e) => onChange(e.currentTarget.value)}
            autoComplete="off"
            data-1p-ignore=""
            data-lpignore="true"
            data-gramm="false"
            data-gramm_editor="false"
            data-enable-grammarly="false"
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            autoFocus={focus}
          />
          {masked && !textSecurity && current !== '' && (
            <span className="vin-summary" aria-hidden="true">
              {`${lines === 1 ? '1 line' : `${lines} lines`} · ${chars === 1 ? '1 character' : `${chars} characters`}`}
            </span>
          )}
        </span>
        <button type="button" className="btn sm" aria-label={show ? 'Hide value' : 'Show value'} onClick={() => setShow((v) => !v)}>
          {show ? <IconEyeOff /> : <IconEye />}
        </button>
      </div>
    </div>
  );
}
