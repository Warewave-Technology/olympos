// The Subjects and Accounts tabs of a NATS cluster (no mockups: the data-table pattern, state in the URL).
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { QueueAccount, QueueCluster, QueueSubject } from '../../api/types';
import { ibytes } from '../../lib/format';
import { queueClusterRoute } from '../../router';
import { DataTable, type Column } from '../../ui/DataTable';
import { Badge, EmptyState } from '../../ui/kit';
import { count } from '../../ui/queues';
import { Select } from '../../ui/Select';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';
import { useAccounts } from './ConnectionsTab';
import { queueClusterKey } from './QueueClusterPage';

const isInbox = (x: QueueSubject) => x.subject.startsWith('_INBOX.');

interface SubjectList {
  items: QueueSubject[];
  collected_at: string | null;
  per_connection: number;
}

export function SubjectsTab({ c }: { c: QueueCluster }) {
  const search = queueClusterRoute.useSearch();
  const set = useSetSearch();
  const t = useTableUrlState('', { sort: 'subject', dir: 'asc', size: 25 });
  const q = useQuery({ queryKey: [...queueClusterKey(c.id), 'subjects'], queryFn: () => api.get<SubjectList>(`/queues/clusters/${c.id}/subjects`) });
  const rows = q.data?.items;
  const accounts = useMemo(() => [...new Set((rows ?? []).map((x) => x.account))].sort(), [rows]);
  const kind = search.kind === 'stream' || search.kind === 'subscription' ? search.kind : undefined;
  // Reply inboxes (_INBOX.…, one per client for requests) hide unless asked for: they are many and say little.
  const inboxes = search.state === 'inboxes';
  const inboxCount = (rows ?? []).filter(isInbox).length;
  const filtering = !!(search.account || kind || (!inboxes && inboxCount > 0));
  const rowFilter = useMemo(
    () => (filtering ? (x: QueueSubject) => (!search.account || x.account === search.account) && (!kind || x.kind === kind) && (inboxes || !isInbox(x)) : undefined),
    [filtering, search.account, kind, inboxes],
  );
  const columns: Column<QueueSubject>[] = [
    { id: 'subject', header: 'Subject', className: 'mono', sortValue: (x) => x.subject, searchText: (x) => `${x.subject} ${x.stream ?? ''} ${x.queue_group ?? ''} ${x.clients.join(' ')}`, cell: (x) => x.subject },
    { id: 'account', header: 'Account', className: 'mono', sortValue: (x) => x.account, cell: (x) => x.account },
    {
      id: 'kind',
      header: 'Kind',
      sortValue: (x) => `${x.kind} ${x.stream ?? x.queue_group ?? ''}`,
      cell: (x) =>
        x.kind === 'stream' ? (
          <>
            Stream <span className="mono">{x.stream}</span>
          </>
        ) : x.queue_group ? (
          <>
            Subscription · queue group <span className="mono">{x.queue_group}</span>
          </>
        ) : (
          'Subscription'
        ),
    },
    { id: 'connections', header: 'Connections', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (x) => (x.kind === 'stream' ? null : x.connections), cell: (x) => (x.kind === 'stream' ? '—' : x.connections) },
    {
      id: 'clients',
      header: 'Clients',
      className: 'wrap',
      cell: (x) =>
        x.kind === 'stream' ? (
          <span className="muted">stored by the stream</span>
        ) : (
          <>
            {x.clients.map((n, i) => (
              <span key={i}>
                {i > 0 && ', '}
                {n ? <span className="mono">{n}</span> : <span className="muted">unnamed</span>}
              </span>
            ))}
            {x.connections > x.clients.length && <span className="muted"> +{x.connections - x.clients.length}</span>}
          </>
        ),
    },
  ];
  return (
    <section className="card">
      <div className="dt-bar">
        <UrlFilterInput value={search.q ?? ''} onChange={(v) => set({ q: v || undefined, page: undefined })} placeholder="Filter subjects, streams or clients" label="Filter subjects" width={260} />
        {accounts.length > 1 && (
          <Select size="sm" inline prefix="Account" aria-label="Account" className={search.account ? 'act' : undefined} value={search.account ?? ''} options={[{ value: '', label: 'any' }, ...accounts.map((a) => ({ value: a, label: a }))]} onChange={(v) => set({ account: v || undefined, page: undefined })} />
        )}
        <Select
          size="sm"
          inline
          prefix="Kind"
          aria-label="Kind"
          className={kind ? 'act' : undefined}
          value={kind ?? ''}
          options={[
            { value: '', label: 'streams and subscriptions' },
            { value: 'stream', label: 'stream subjects' },
            { value: 'subscription', label: 'subscriptions' },
          ]}
          onChange={(v) => set({ kind: v || undefined, page: undefined })}
        />
      </div>
      {inboxCount > 0 && (
        <div className="pills dt-quick" role="group" aria-label="Quick filters">
          <button type="button" className="pill" aria-pressed={inboxes} onClick={() => set({ state: inboxes ? undefined : 'inboxes', page: undefined })}>
            Show reply inboxes · {inboxCount}
          </button>
        </div>
      )}
      <DataTable
        label="Subjects"
        what="subjects"
        rows={rows}
        loading={q.isPending}
        error={q.isError && !rows ? q.error : undefined}
        onRetry={() => void q.refetch()}
        columns={columns}
        rowKey={(x) => `${x.kind}/${x.account}/${x.subject}/${x.stream ?? x.queue_group ?? ''}`}
        filterText={search.q ?? ''}
        rowFilter={rowFilter}
        sort={{ id: t.sort, dir: t.dir }}
        onSortChange={t.setSort}
        page={t.page}
        onPageChange={t.setPage}
        size={t.size}
        onSizeChange={t.setSize}
        resetKey={`${search.account}|${kind}|${inboxes}`}
        empty={<EmptyState title="No subjects">No stream has a subject and no connection subscribes in the latest collection.</EmptyState>}
        noMatch={<EmptyState title="No subject matches">Clear the filter or choose any.</EmptyState>}
        footNote={`From the latest collection; at most ${q.data?.per_connection ?? 32} subscriptions are kept per connection. To see who receives one published subject, use Who receives a subject? on Connections`}
      />
    </section>
  );
}

export function AccountsTab({ c }: { c: QueueCluster }) {
  const t = useTableUrlState('', { sort: 'name', dir: 'asc', size: 25 });
  const q = useAccounts(c.id);
  const columns: Column<QueueAccount>[] = [
    {
      id: 'name',
      header: 'Account',
      sortValue: (a) => a.name,
      cell: (a) => (
        <>
          <span className="mono">{a.name}</span> {a.system && <Badge tone="mute">System</Badge>}
        </>
      ),
    },
    { id: 'connections', header: 'Connections', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (a) => a.connections, cell: (a) => count(a.connections) },
    { id: 'subscriptions', header: 'Subscriptions', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (a) => a.subscriptions, cell: (a) => count(a.subscriptions) },
    { id: 'streams', header: 'Streams', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (a) => a.streams, cell: (a) => a.streams },
    { id: 'consumers', header: 'Consumers', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (a) => a.consumers, cell: (a) => a.consumers },
    { id: 'stored', header: 'Stored · file / memory', className: 'mono', defaultDir: 'desc', sortValue: (a) => a.file_bytes + a.memory_bytes, cell: (a) => (a.streams ? `${ibytes(a.file_bytes)} / ${ibytes(a.memory_bytes)}` : '—') },
    { id: 'msgs', header: 'Msgs sent / received', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (a) => a.sent_msgs + a.received_msgs, cell: (a) => `${count(a.sent_msgs)} / ${count(a.received_msgs)}` },
    { id: 'slow', header: 'Slow consumers', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (a) => a.slow_consumers, cell: (a) => a.slow_consumers },
  ];
  return (
    <section className="card">
      <DataTable
        label="Accounts"
        what="accounts"
        rows={q.data?.items}
        loading={q.isPending}
        error={q.isError && !q.data ? q.error : undefined}
        onRetry={() => void q.refetch()}
        columns={columns}
        rowKey={(a) => a.name}
        sort={{ id: t.sort, dir: t.dir }}
        onSortChange={t.setSort}
        page={t.page}
        onPageChange={t.setPage}
        size={t.size}
        onSizeChange={t.setSize}
        empty={<EmptyState title="No accounts">The servers listed no account in the latest collection.</EmptyState>}
        footNote="Connections, subscriptions and messages are summed over the servers (since each started); stored bytes over the account's streams"
      />
    </section>
  );
}
