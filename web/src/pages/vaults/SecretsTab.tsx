// The Secrets tab of a vault (docs/design/vaults-v2-browse.html): one page of GET /vaults/{id}/secrets at a time.
// Filters, sort and page live in the URL under the API's own names (q, mount, folder, status, changed_after,
// changed_before, sort, order, page, per_page), so a filtered list can be shared.
import { useEffect, useRef, useState } from 'react';
import { useRouter } from '@tanstack/react-router';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { SecretRow, SecretsPage, Vault } from '../../api/types';
import { useCan } from '../../auth/me';
import { date, dateTime } from '../../lib/format';
import { vaultRoute } from '../../router';
import { DataTable, useDebounced, type Column } from '../../ui/DataTable';
import { IconChevronDown } from '../../ui/icons';
import { Badge, EmptyState } from '../../ui/kit';
import { Select, type SelectOption } from '../../ui/Select';
import { SpaLink } from '../../ui/SpaLink';
import { crLabel } from '../../ui/status';
import { TABLE_SIZES, useSetSearch, useTableUrlState } from '../../ui/tableState';
import { writerLabel } from '../../ui/writer';
import { requestHref, useVaultRequests } from './RequestsTab';

const DEFAULTS = { sort: 'changed', dir: 'desc' as const, size: 25 };
const DAY = 86_400_000;
/** An instant d days before now, as RFC 3339 (the API reads YYYY-MM-DD as UTC midnight, which shifts the boundary). */
export const daysAgo = (d: number, now = Date.now()) => new Date(now - d * DAY).toISOString();

/** The page of one secret, or the draft of a new one in a mount. */
export function secretHref(vaultId: string, mount: string, path: string): string {
  return `/vaults/${encodeURIComponent(vaultId)}/secret?${new URLSearchParams({ mount, path }).toString()}`;
}
export function newSecretHref(vaultId: string, mount: string): string {
  return `/vaults/${encodeURIComponent(vaultId)}/secret?${new URLSearchParams({ mount, new: '1' }).toString()}`;
}

type Changed = 'any' | '1d' | '7d' | '30d' | '90d' | '180d' | 'custom';
const CHANGED: { id: Exclude<Changed, 'custom'>; label: string; after?: number; before?: number }[] = [
  { id: 'any', label: 'any time' },
  { id: '1d', label: 'in the last day', after: 1 },
  { id: '7d', label: 'in the last 7 days', after: 7 },
  { id: '30d', label: 'in the last 30 days', after: 30 },
  { id: '90d', label: 'in the last 90 days', after: 90 },
  { id: '180d', label: 'more than 180 days ago', before: 180 },
];
/** Which preset the URL's changed_after / changed_before are (to the day), else custom. */
function changedPreset(after: string | undefined, before: string | undefined, now: number): Changed {
  if (!after && !before) return 'any';
  const days = (x: string) => Math.round((now - Date.parse(x)) / DAY);
  for (const p of CHANGED) {
    if (p.after && after && !before && days(after) === p.after) return p.id;
    if (p.before && before && !after && days(before) === p.before) return p.id;
  }
  return 'custom';
}
function customLabel(after: string | undefined, before: string | undefined): string {
  if (after && before) return `${date(after)} – ${date(before)}`;
  return after ? `since ${date(after)}` : `before ${date(before)}`;
}

const STATUS_OPTIONS: SelectOption[] = [
  { value: '', label: 'any' },
  { value: 'waiting', label: 'Waiting' },
  { value: 'drift', label: 'Drift' },
  { value: 'never_changed', label: 'Never changed' },
];
const mono = (s: string) => <span className="mono">{s}</span>;

/** The columns the chooser can hide; Path always shows. */
const OPTIONAL = [
  { id: 'keys', label: 'Keys' },
  { id: 'version', label: 'Version' },
  { id: 'changed', label: 'Last changed' },
  { id: 'written_by', label: 'Last written by' },
  { id: 'status', label: 'Status' },
];

export function SecretsTab({ vault }: { vault: Vault }) {
  const router = useRouter();
  const search = vaultRoute.useSearch();
  const set = useSetSearch();
  const t = useTableUrlState('', DEFAULTS);
  const canMake = useCan('vault_make');
  const v2 = vault.kv_mounts.filter((m) => m.version === 2 && m.managed);
  const v1 = vault.kv_mounts.filter((m) => m.version === 1);
  const [now] = useState(() => Date.now());

  const filters = { q: search.q, mount: search.mount, folder: search.folder, status: search.status, changed_after: search.changed_after, changed_before: search.changed_before };
  const filtered = Object.values(filters).some(Boolean);
  const params = { ...filters, sort: t.sort, order: t.dir, page: t.page + 1, per_page: t.size };
  const q = useQuery({
    queryKey: ['vaults', vault.id, 'secrets', params],
    queryFn: ({ signal }) => api.get<SecretsPage>(`/vaults/${encodeURIComponent(vault.id)}/secrets`, params, signal),
    placeholderData: keepPreviousData,
  });
  const data = q.data;
  /** A filter change starts again at the first page. */
  const setFilter = (patch: Record<string, string | undefined>) => set({ ...patch, page: undefined });

  // The text filter writes q once typing pauses.
  const [term, setTerm] = useState(search.q ?? '');
  const dq = useDebounced(term.trim(), 250);
  useEffect(() => {
    if (dq !== (search.q ?? '')) setFilter({ q: dq || undefined });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dq]);

  // A waiting secret names its request by number once the vault's requests are loaded.
  const requests = useVaultRequests(vault.id).data?.items;
  const requestName = (id: string) => crLabel(requests?.find((c) => c.id === id) ?? { id });

  const [hidden, setHidden] = useState<Set<string>>(() => new Set());
  const allColumns: Column<SecretRow>[] = [
    {
      id: 'path',
      header: 'Path',
      sortValue: (r) => `${r.mount}${r.path}`,
      cell: (r) => {
        const full = `${r.mount}${r.path}`;
        const i = full.lastIndexOf('/');
        return (
          <SpaLink href={secretHref(vault.id, r.mount, r.path)} className="mono path-link">
            <span className="path-dir">{full.slice(0, i + 1)}</span>
            <span className="path-leaf">{full.slice(i + 1)}</span>
          </SpaLink>
        );
      },
    },
    { id: 'keys', header: 'Keys', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (r) => r.keys, cell: (r) => r.keys },
    { id: 'version', header: 'Version', className: 'mono', defaultDir: 'desc', sortValue: (r) => r.version, cell: (r) => `v${r.version}` },
    { id: 'changed', header: 'Last changed', className: 'mono', defaultDir: 'desc', sortValue: (r) => r.changed_at, cell: (r) => dateTime(r.changed_at) },
    {
      id: 'written_by',
      header: 'Last written by',
      sortValue: (r) => writerLabel(r.written_by),
      cell: (r) => (r.written_by.kind === 'outside' ? <Badge tone="warn">Outside Olympos</Badge> : writerLabel(r.written_by)),
    },
    {
      id: 'status',
      header: 'Status',
      sortValue: (r) => r.status,
      cell: (r) =>
        r.status === 'waiting' && r.open_request_id ? (
          <SpaLink href={requestHref(r.open_request_id)} style={{ textDecoration: 'none' }}>
            <Badge tone="warn">Waiting · {requestName(r.open_request_id)}</Badge>
          </SpaLink>
        ) : r.status === 'waiting' ? (
          <Badge tone="warn">Waiting</Badge>
        ) : r.status === 'drift' ? (
          <Badge tone="warn">Drift</Badge>
        ) : r.status === 'never_changed' ? (
          <Badge tone="mute">Never changed</Badge>
        ) : null,
    },
  ];
  const columns = allColumns.map((c) => ({ ...c, hidden: hidden.has(c.id) }));

  const mountOptions: SelectOption[] = [{ value: '', label: 'all' }, ...v2.map((m) => ({ value: m.path, label: mono(m.path), text: m.path }))];
  const folders = data?.folders ?? [];
  const folderOptions: SelectOption[] = [
    { value: '', label: 'all' },
    ...(search.folder && !folders.includes(search.folder) ? [search.folder] : []).concat(folders).map((f) => ({ value: f, label: mono(f), text: f })),
    ...(data?.folders_truncated ? [{ value: '__more', label: 'Only the first 500 folders are listed', disabled: true }] : []),
  ];
  const changed = changedPreset(search.changed_after, search.changed_before, now);
  const changedOptions: SelectOption<Changed>[] = [
    ...CHANGED.map((c) => ({ value: c.id, label: c.label })),
    ...(changed === 'custom' ? [{ value: 'custom' as const, label: customLabel(search.changed_after, search.changed_before) }] : []),
  ];
  const setChanged = (id: Changed) => {
    const p = CHANGED.find((c) => c.id === id);
    if (!p) return;
    setFilter({ changed_after: p.after ? daysAgo(p.after) : undefined, changed_before: p.before ? daysAgo(p.before) : undefined });
  };
  const toggleStatus = (s: 'waiting' | 'drift') => setFilter({ status: search.status === s ? undefined : s });

  const newMount = search.mount && v2.some((m) => m.path === search.mount) ? search.mount : v2[0]?.path;
  const defaultSort = t.sort === DEFAULTS.sort && t.dir === DEFAULTS.dir;

  return (
    <>
      <section className="card">
        <div className="dt-bar">
          <input
            type="search"
            className="in"
            placeholder="Filter by path or key name"
            aria-label="Filter secrets"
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
            style={{ width: 300, maxWidth: '100%' }}
          />
          <Select size="sm" inline prefix="Mount" aria-label="Mount" className={search.mount ? 'act' : undefined} value={search.mount ?? ''} options={mountOptions} onChange={(m) => setFilter({ mount: m || undefined, folder: undefined })} />
          <Select size="sm" inline prefix="Folder" aria-label="Folder" className={search.folder ? 'act' : undefined} searchable={folderOptions.length > 12} searchLabel="Find a folder" value={search.folder ?? ''} options={folderOptions} onChange={(f) => setFilter({ folder: f || undefined })} />
          <Select size="sm" inline prefix="Status" aria-label="Status" className={search.status ? 'act' : undefined} value={search.status ?? ''} options={STATUS_OPTIONS} onChange={(s) => setFilter({ status: s || undefined })} />
          <Select<Changed> size="sm" inline prefix="Changed" aria-label="Changed" className={changed !== 'any' ? 'act' : undefined} value={changed} options={changedOptions} onChange={setChanged} />
          <span className="dt-bar-end">
            <ColumnChooser columns={OPTIONAL} hidden={hidden} onToggle={(id) => setHidden((h) => toggled(h, id))} />
            {canMake && newMount && (
              <SpaLink href={newSecretHref(vault.id, newMount)} className="btn pri">
                New secret
              </SpaLink>
            )}
          </span>
        </div>
        {data && (
          <div className="pills dt-quick" role="group" aria-label="Quick filters">
            <span className="muted" style={{ fontSize: 12 }}>
              Quick:
            </span>
            <button type="button" className="pill" aria-pressed={search.status === 'waiting'} onClick={() => toggleStatus('waiting')}>
              Waiting · {data.counts.waiting}
            </button>
            <button type="button" className="pill" aria-pressed={search.status === 'drift'} onClick={() => toggleStatus('drift')}>
              Drift · {data.counts.drift}
            </button>
            <button type="button" className="pill" aria-pressed={changed === '180d'} onClick={() => setChanged(changed === '180d' ? 'any' : '180d')}>
              Not changed in 180 days · {data.counts.not_changed_180d}
            </button>
          </div>
        )}
        <DataTable
          label="Secrets"
          what="secrets"
          rows={data?.items}
          total={data?.total ?? 0}
          filtered={filtered}
          loading={q.isPending}
          error={q.error}
          onRetry={() => void q.refetch()}
          columns={columns}
          rowKey={(r) => `${r.mount}${r.path}`}
          sort={{ id: t.sort, dir: t.dir }}
          onSortChange={t.setSort}
          page={t.page}
          onPageChange={t.setPage}
          size={t.size}
          onSizeChange={t.setSize}
          pageSizes={TABLE_SIZES}
          onRowClick={(r) => router.history.push(secretHref(vault.id, r.mount, r.path))}
          rowLabel={(r) => `Open ${r.mount}${r.path}`}
          empty={<EmptyState title="No secrets indexed yet">Secrets written in Vault appear after the next index refresh (every 10 min).</EmptyState>}
          noMatch={<EmptyState title="No secret matches these filters">Clear a filter to see more secrets.</EmptyState>}
        />
      </section>
      <div className="muted" style={{ fontSize: 12 }}>
        {defaultSort && 'Sorted by last change, newest first. '}Filters and sort live in the URL, so a filtered list can be shared.
        {v1.length > 0 && ' KV v1 mounts are read-only and not listed.'}
      </div>
    </>
  );
}

/** The set with id added, or removed when it was there. */
export const toggled = (set: Set<string>, id: string) => (set.has(id) ? new Set([...set].filter((x) => x !== id)) : new Set([...set, id]));

/** Columns ▾: show or hide the optional columns of a table. */
export function ColumnChooser({ columns, hidden, onToggle }: { columns: { id: string; label: string }[]; hidden: Set<string>; onToggle: (id: string) => void }) {
  const ref = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const close = (e: Event) => {
      const d = ref.current;
      if (!d?.open) return;
      if (e instanceof KeyboardEvent ? e.key === 'Escape' : !d.contains(e.target as Node)) d.open = false;
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', close);
    };
  }, []);
  return (
    <details ref={ref} className="select sm inline col-chooser">
      <summary className="select-btn">
        <span className="select-value">Columns</span>
        <IconChevronDown className="select-chevron" />
      </summary>
      <div className="col-menu" role="group" aria-label="Columns">
        {columns.map((c) => (
          <label key={c.id}>
            <input type="checkbox" checked={!hidden.has(c.id)} onChange={() => onToggle(c.id)} /> {c.label}
          </label>
        ))}
      </div>
    </details>
  );
}
