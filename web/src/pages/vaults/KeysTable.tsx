// The keys of one secret (docs/design/vaults-v2-secret.html): key, value (always dots), the version Olympos last
// wrote the key in, when, and the request that did. All keys come in the one GET /vaults/{id}/secrets/{path}
// response, so the table filters, sorts and pages in the browser; its state lives in the URL under k_.
import { useEffect, useMemo, useState } from 'react';
import type { KeyInfo, SecretDetail } from '../../api/types';
import { dateTime } from '../../lib/format';
import { secretRoute, type KEY_CHANGED } from '../../router';
import { DataTable, useDebounced, type Column } from '../../ui/DataTable';
import { EmptyState, SecretValue } from '../../ui/kit';
import { Select, type SelectOption } from '../../ui/Select';
import { SpaLink } from '../../ui/SpaLink';
import { TABLE_SIZES, useSetSearch, useTableUrlState } from '../../ui/tableState';
import { writerLabel } from '../../ui/writer';
import { requestHref } from './RequestsTab';
import { ColumnChooser, toggled } from './SecretsTab';

const DAY = 86_400_000;
const DEFAULTS = { sort: 'key', dir: 'asc' as const, size: 25 };
type Changed = (typeof KEY_CHANGED)[number];
const CHANGED: { id: Changed | ''; label: string }[] = [
  { id: '', label: 'any time' },
  { id: 'last', label: 'in the last request' },
  { id: '7d', label: 'in the last 7 days' },
  { id: '30d', label: 'in the last 30 days' },
  { id: '90d', label: 'in the last 90 days' },
  { id: '180d', label: 'more than 180 days ago' },
];
const OPTIONAL = [
  { id: 'value', label: 'Value' },
  { id: 'version', label: 'Version' },
  { id: 'changed', label: 'Last changed' },
  { id: 'request', label: 'Request' },
];

interface KeyRow extends KeyInfo {
  /** maker → approver of the key's version, else imported or unknown (the key's source). */
  writer: string;
  /** Written by the request that last wrote the secret. */
  lastRequest: boolean;
  /** Not changed in 180 days: an Olympos write before then, or an imported key whose imported versions are older. */
  old: boolean;
}

function keyRows(s: SecretDetail, now: number): KeyRow[] {
  const byVersion = new Map(s.versions.map((v) => [v.version, v]));
  const lastRequestId = [...s.versions].sort((a, b) => b.version - a.version).find((v) => v.written_by.kind === 'olympos' && v.written_by.request_id)?.written_by.request_id;
  const baseline = byVersion.get(s.baseline_version)?.created_time;
  const cutoff = now - 180 * DAY;
  return s.key_info.map((k) => {
    const w = k.version !== null ? byVersion.get(k.version)?.written_by : undefined;
    return {
      ...k,
      writer: k.version !== null ? (w ? writerLabel(w) : 'Olympos') : k.source,
      lastRequest: !!lastRequestId && k.request_id === lastRequestId,
      old: k.changed_at ? Date.parse(k.changed_at) < cutoff : k.source === 'imported' && !!baseline && Date.parse(baseline) < cutoff,
    };
  });
}

function changedMatch(r: KeyRow, c: Changed, now: number): boolean {
  if (c === 'last') return r.lastRequest;
  if (c === '180d') return r.old;
  const days = Number(c.slice(0, -1));
  return !!r.changed_at && Date.parse(r.changed_at) >= now - days * DAY;
}

export function KeysTable({ secret, requestName }: { secret: SecretDetail; requestName: (id: string) => string }) {
  const search = secretRoute.useSearch();
  const set = useSetSearch();
  const t = useTableUrlState('k_', DEFAULTS);
  const [now] = useState(() => Date.now());
  const [hidden, setHidden] = useState<Set<string>>(() => new Set());
  const rows = useMemo(() => keyRows(secret, now), [secret, now]);
  /** A filter change starts again at the first page. */
  const setFilter = (patch: Record<string, string | undefined>) => set({ ...patch, k_page: undefined });

  const changed = search.k_changed;
  const version = search.k_version;
  const by = search.k_by;
  const active = !!(changed || version || by);
  const rowFilter = active ? (r: KeyRow) => (!changed || changedMatch(r, changed, now)) && (!version || String(r.version) === version) && (!by || r.writer === by) : undefined;

  const versionOptions: SelectOption[] = [{ value: '', label: 'any' }, ...[...new Set(rows.map((r) => r.version).filter((v): v is number => v !== null))].sort((a, b) => b - a).map((v) => ({ value: String(v), label: `v${v}` }))];
  const writers = [...new Set(rows.map((r) => r.writer))].sort();
  const byOptions: SelectOption[] = [{ value: '', label: 'anyone' }, ...writers.map((w) => ({ value: w, label: w }))];
  if (by && !writers.includes(by)) byOptions.push({ value: by, label: by });
  const counts = { last: rows.filter((r) => r.lastRequest).length, old: rows.filter((r) => r.old).length, imported: rows.filter((r) => r.source === 'imported').length };

  const requestText = (r: KeyRow) => (r.request_id ? requestName(r.request_id) : r.source === 'olympos' ? '' : r.source);
  const allColumns: Column<KeyRow>[] = [
    { id: 'key', header: 'Key', className: 'mono strong', sortValue: (r) => r.key, cell: (r) => r.key },
    { id: 'value', header: 'Value', cell: () => <SecretValue /> },
    { id: 'version', header: 'Version', className: 'mono', defaultDir: 'desc', sortValue: (r) => r.version, cell: (r) => (r.version !== null ? `v${r.version}` : '—') },
    { id: 'changed', header: 'Last changed', className: 'mono', defaultDir: 'desc', sortValue: (r) => r.changed_at, cell: (r) => dateTime(r.changed_at) },
    {
      id: 'request',
      header: 'Request',
      className: 'mono',
      sortValue: requestText,
      cell: (r) =>
        r.request_id ? (
          <SpaLink href={requestHref(r.request_id)}>{requestName(r.request_id)}</SpaLink>
        ) : r.source === 'olympos' ? (
          '—'
        ) : (
          <span className="muted">{r.source}</span>
        ),
    },
  ];
  const columns = allColumns.map((c) => ({ ...c, hidden: hidden.has(c.id) }));

  return (
    <section className="card">
      <div className="dt-bar">
        <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>Keys</h2>
        <UrlFilterInput value={search.k_q ?? ''} onChange={(q) => setFilter({ k_q: q || undefined })} placeholder="Filter keys" label="Filter keys" width={240} />
        <Select<Changed | ''> size="sm" inline prefix="Changed" aria-label="Changed" className={changed ? 'act' : undefined} value={changed ?? ''} options={CHANGED.map((c) => ({ value: c.id, label: c.label }))} onChange={(c) => setFilter({ k_changed: c || undefined })} />
        <Select size="sm" inline prefix="Version" aria-label="Version" className={version ? 'act' : undefined} value={version ?? ''} options={versionOptions} onChange={(v) => setFilter({ k_version: v || undefined })} />
        <Select size="sm" inline prefix="Written by" aria-label="Written by" className={by ? 'act' : undefined} value={by ?? ''} options={byOptions} onChange={(w) => setFilter({ k_by: w || undefined })} />
        <span className="dt-bar-end">
          <ColumnChooser columns={OPTIONAL} hidden={hidden} onToggle={(id) => setHidden((h) => toggled(h, id))} />
        </span>
      </div>
      <div className="pills dt-quick" role="group" aria-label="Quick filters">
        <span className="muted" style={{ fontSize: 12 }}>
          Quick:
        </span>
        <button type="button" className="pill" aria-pressed={changed === 'last'} onClick={() => setFilter({ k_changed: changed === 'last' ? undefined : 'last' })}>
          Changed in last request · {counts.last}
        </button>
        <button type="button" className="pill" aria-pressed={changed === '180d'} onClick={() => setFilter({ k_changed: changed === '180d' ? undefined : '180d' })}>
          Not changed in 180 days · {counts.old}
        </button>
        <button type="button" className="pill" aria-pressed={by === 'imported'} onClick={() => setFilter({ k_by: by === 'imported' ? undefined : 'imported' })}>
          Imported, never changed · {counts.imported}
        </button>
      </div>
      <DataTable
        label="Keys"
        what="keys"
        countNoun={(n) => (n === 1 ? 'key' : 'keys')}
        rows={rows}
        columns={columns}
        rowKey={(r) => r.key}
        filterText={search.k_q ?? ''}
        filterFn={(r, q) => r.key.toLowerCase().includes(q)}
        rowFilter={rowFilter}
        sort={{ id: t.sort, dir: t.dir }}
        onSortChange={t.setSort}
        page={t.page}
        onPageChange={t.setPage}
        size={t.size}
        onSizeChange={t.setSize}
        pageSizes={TABLE_SIZES}
        footNote="values are never shown, not even to admins"
        empty={<EmptyState title="No keys">This secret holds no keys in its current version.</EmptyState>}
        noMatch={<EmptyState title="No key matches these filters">Clear a filter to see more keys.</EmptyState>}
      />
    </section>
  );
}

/**
 * A text filter kept in a URL param: it shows what is typed at once and writes the param once typing pauses.
 * A change of the param from outside (back, a shared link) shows in the box.
 */
export function UrlFilterInput({ value, onChange, placeholder, label, width }: { value: string; onChange: (v: string) => void; placeholder: string; label: string; width: number }) {
  const [term, setTerm] = useState(value);
  const dq = useDebounced(term.trim(), 250);
  useEffect(() => {
    if (dq !== value) onChange(dq);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dq]);
  useEffect(() => {
    if (value !== dq) setTerm(value);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value]);
  return (
    <input
      type="search"
      className="in"
      placeholder={placeholder}
      aria-label={label}
      value={term}
      onChange={(e) => setTerm(e.target.value)}
      onKeyDown={(e) => {
        if (e.key === 'Escape' && term) {
          e.preventDefault();
          setTerm('');
        }
      }}
      autoComplete="off"
      spellCheck={false}
      style={{ width, maxWidth: '100%' }}
    />
  );
}
