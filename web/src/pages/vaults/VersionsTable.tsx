// The versions of one secret (docs/design/vaults-v2-secret.html): when each was written, by which request, maker →
// approver, the keys it changed (unknown for a write outside Olympos) and whether it is kept, soft-deleted or
// destroyed. Paged in the browser like the keys; its state lives in the URL under v_.
import type { ReactNode } from 'react';
import type { KeyChange, SecretVersion } from '../../api/types';
import { dateTime } from '../../lib/format';
import { secretRoute, type VERSION_STATES } from '../../router';
import { DataTable, type Column } from '../../ui/DataTable';
import { Badge, EmptyState, type Tone } from '../../ui/kit';
import { Select, type SelectOption } from '../../ui/Select';
import { SpaLink } from '../../ui/SpaLink';
import { TABLE_SIZES, useSetSearch, useTableUrlState } from '../../ui/tableState';
import { writerLabel } from '../../ui/writer';
import { UrlFilterInput } from './KeysTable';
import { requestHref } from './RequestsTab';

const DEFAULTS = { sort: 'version', dir: 'desc' as const, size: 25 };
type State = (typeof VERSION_STATES)[number];
const STATE: Record<State, { label: string; tone: Tone }> = {
  kept: { label: 'Kept', tone: 'ok' },
  soft_deleted: { label: 'Soft-deleted', tone: 'mute' },
  destroyed: { label: 'Destroyed', tone: 'mute' },
};
// (not VERSION_STATES: the router imports this module, so its values are not ready at load time)
const STATE_OPTIONS: SelectOption<State | ''>[] = [{ value: '', label: 'any' }, ...(Object.keys(STATE) as State[]).map((s) => ({ value: s, label: STATE[s].label }))];
const OP: Record<KeyChange['op'], string> = { replace: '~', create: '+', delete: '−' };

/** "~ db_password", "+ webhook_url  − legacy_token", or unknown when Olympos did not write the version. */
const keysChangedText = (k: KeyChange[] | null) => (k === null ? 'unknown' : k.map((c) => `${OP[c.op]} ${c.key}`).join('  '));

export function VersionsTable({ versions, current, requestName, action }: { versions: SecretVersion[]; current: number; requestName: (id: string) => string; action?: ReactNode }) {
  const search = secretRoute.useSearch();
  const set = useSetSearch();
  const t = useTableUrlState('v_', DEFAULTS);
  const setFilter = (patch: Record<string, string | undefined>) => set({ ...patch, v_page: undefined });

  const by = search.v_by;
  const state = search.v_state;
  const rowFilter = by || state ? (v: SecretVersion) => (!by || writerLabel(v.written_by) === by) && (!state || v.state === state) : undefined;
  const writers = [...new Set(versions.map((v) => writerLabel(v.written_by)))].sort();
  const byOptions: SelectOption[] = [{ value: '', label: 'anyone' }, ...writers.map((w) => ({ value: w, label: w }))];
  if (by && !writers.includes(by)) byOptions.push({ value: by, label: by });

  const requestOf = (v: SecretVersion) => (v.written_by.request_id ? requestName(v.written_by.request_id) : '');
  const columns: Column<SecretVersion>[] = [
    {
      id: 'version',
      header: 'Version',
      className: 'mono',
      defaultDir: 'desc',
      sortValue: (v) => v.version,
      cell: (v) => (
        <>
          v{v.version}
          {v.version === current && (
            <>
              {' '}
              <Badge tone="info">current</Badge>
            </>
          )}
        </>
      ),
    },
    { id: 'written', header: 'Written', className: 'mono', defaultDir: 'desc', sortValue: (v) => v.created_time, cell: (v) => dateTime(v.created_time) },
    {
      id: 'request',
      header: 'Request',
      className: 'mono',
      sortValue: requestOf,
      cell: (v) => (v.written_by.request_id ? <SpaLink href={requestHref(v.written_by.request_id)}>{requestName(v.written_by.request_id)}</SpaLink> : '—'),
    },
    {
      id: 'writer',
      header: 'Maker → approver',
      sortValue: (v) => writerLabel(v.written_by),
      cell: (v) => (v.written_by.kind === 'outside' ? <Badge tone="warn">Outside Olympos</Badge> : writerLabel(v.written_by)),
    },
    {
      id: 'keys_changed',
      header: 'Keys changed',
      className: 'mono',
      sortValue: (v) => keysChangedText(v.keys_changed),
      cell: (v) =>
        v.keys_changed === null ? (
          <span className="muted">unknown</span>
        ) : v.keys_changed.length === 0 ? (
          '—'
        ) : (
          v.keys_changed.map((c, i) => (
            <span key={`${c.op}${c.key}`}>
              {i > 0 && ' '}
              <span style={i > 0 ? { marginLeft: '1ch' } : undefined}>
                {OP[c.op]} {c.key}
              </span>
            </span>
          ))
        ),
    },
    { id: 'state', header: 'State', sortValue: (v) => STATE[v.state].label, cell: (v) => <Badge tone={STATE[v.state].tone}>{STATE[v.state].label}</Badge> },
  ];

  return (
    <section className="card">
      <div className="dt-bar">
        <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>Versions</h2>
        <span className="dt-bar-end">
          <Select size="sm" inline prefix="Written by" aria-label="Written by" className={by ? 'act' : undefined} value={by ?? ''} options={byOptions} onChange={(w) => setFilter({ v_by: w || undefined })} />
          <Select<State | ''> size="sm" inline prefix="State" aria-label="State" className={state ? 'act' : undefined} value={state ?? ''} options={STATE_OPTIONS} onChange={(s) => setFilter({ v_state: s || undefined })} />
          <UrlFilterInput value={search.v_q ?? ''} onChange={(q) => setFilter({ v_q: q || undefined })} placeholder="Filter by key or CR" label="Filter versions" width={200} />
          {action}
        </span>
      </div>
      <DataTable
        label="Versions"
        what="versions"
        rows={versions}
        columns={columns}
        rowKey={(v) => String(v.version)}
        filterText={search.v_q ?? ''}
        filterFn={(v, q) => requestOf(v).toLowerCase().includes(q) || (v.keys_changed ?? []).some((c) => c.key.toLowerCase().includes(q))}
        rowFilter={rowFilter}
        sort={{ id: t.sort, dir: t.dir }}
        onSortChange={t.setSort}
        page={t.page}
        onPageChange={t.setPage}
        size={t.size}
        onSizeChange={t.setSize}
        pageSizes={TABLE_SIZES}
        empty={<EmptyState title="No versions">Vault reports no versions of this secret.</EmptyState>}
        noMatch={<EmptyState title="No version matches these filters">Clear a filter to see more versions.</EmptyState>}
      />
    </section>
  );
}
