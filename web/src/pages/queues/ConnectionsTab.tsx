// Connections of a NATS cluster (docs/design/queues-connections.html): "Who receives a subject?" and the connections
// table, paged on the server, with each client IP matched to its pod. There is no ack-pending column: ack pending
// belongs to consumers (docs/design/queues-nats.md, Changes 1).
import { useState, type FormEvent } from 'react';
import { keepPreviousData, useMutation, useQuery } from '@tanstack/react-query';
import { api, ApiError, errorMessage } from '../../api/client';
import type { ItemList, QueueAccount, QueueCluster, QueueConnection, QueueConnectionPage, QueueSubjectLookup } from '../../api/types';
import { age, ibytes, plural } from '../../lib/format';
import { queueClusterRoute } from '../../router';
import { DataTable, type Column } from '../../ui/DataTable';
import { Badge, EmptyState, sentence, useNow } from '../../ui/kit';
import { count, KIND_LABEL, PodCell } from '../../ui/queues';
import { Select } from '../../ui/Select';
import { TABLE_SIZES, useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';
import { queueClusterKey } from './QueueClusterPage';

export function useAccounts(id: string) {
  return useQuery({ queryKey: [...queueClusterKey(id), 'accounts'], queryFn: () => api.get<ItemList<QueueAccount>>(`/queues/clusters/${id}/accounts`) });
}

/** Why a subject cannot be looked up, checked before the server is asked (it checks again). */
export function subjectProblem(s: string): string | null {
  if (!s.trim()) return 'Enter a subject.';
  if (/[*>]/.test(s)) return 'A literal subject only: no * or > wildcards. NATS matches a published subject, not a pattern.';
  if (s.length > 255) return 'At most 255 characters.';
  if (s.split('.').some((t) => t === '')) return 'No empty token: no leading, trailing or double dot.';
  if (/[^\x21-\x7e]/.test(s)) return 'Printable ASCII characters, without spaces.';
  return null;
}

function SubjectLookup({ c }: { c: QueueCluster }) {
  const accountsQ = useAccounts(c.id);
  // The account with the most connections first: the one a lookup most likely means.
  const accounts = (accountsQ.data?.items ?? []).filter((a) => !a.system).sort((a, b) => b.connections - a.connections || a.name.localeCompare(b.name));
  const [subject, setSubject] = useState('');
  const [account, setAccount] = useState('');
  const [problem, setProblem] = useState<string | null>(null);
  const acc = account || accounts[0]?.name || '';
  const m = useMutation({ mutationFn: (body: { subject: string; account: string }) => api.post<QueueSubjectLookup>(`/queues/clusters/${c.id}/subject-lookup`, body) });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const p = subjectProblem(subject);
    setProblem(p);
    if (p || !acc) return;
    m.mutate({ subject: subject.trim(), account: acc });
  };
  const err = m.error;
  const fieldErr = err instanceof ApiError ? Object.values(err.fields).join(' ') : '';
  const r = m.data;
  return (
    <section className="card pad" aria-labelledby="lookup-t">
      <h2 id="lookup-t" className="section-title">
        Who receives a subject?
      </h2>
      <form className="inline wrap-gap" onSubmit={submit} noValidate>
        <input
          className="in mono"
          aria-label="Subject"
          placeholder="orders.created.eu"
          value={subject}
          onChange={(e) => {
            setSubject(e.target.value);
            setProblem(null);
          }}
          aria-invalid={!!problem}
          aria-describedby={problem ? 'lookup-err' : undefined}
          autoComplete="off"
          spellCheck={false}
          style={{ width: 320, maxWidth: '100%' }}
        />
        <Select size="sm" inline prefix="Account" aria-label="Account" value={acc} options={accounts.map((a) => ({ value: a.name, label: a.name }))} onChange={setAccount} disabled={accounts.length === 0} />
        <button type="submit" className="btn pri" disabled={m.isPending || !acc}>
          {m.isPending ? 'Looking up…' : 'Look up'}
        </button>
      </form>
      {problem && (
        <p id="lookup-err" className="field-error" role="alert">
          {problem}
        </p>
      )}
      {err && !problem && (
        <p className="field-error" role="alert">
          {fieldErr || sentence(errorMessage(err))}
        </p>
      )}
      {r && !m.isPending && <LookupResult r={r} />}
      <p className="note" style={{ marginBottom: 0 }}>
        Asks every server of the cluster for its own matching subscriptions (<span className="mono">/subsz?subs=true&amp;test=&lt;subject&gt;&amp;acc=&lt;account&gt;</span>), and adds the streams whose subjects match. The subject must be
        literal, without <span className="mono">*</span> or <span className="mono">&gt;</span>. Nothing is published or received. At most 10 lookups a minute.
      </p>
    </section>
  );
}

function LookupResult({ r }: { r: QueueSubjectLookup }) {
  const rows = [
    ...r.streams.map((s) => ({ key: `s-${s.name}`, matched: s.matched_by, kind: <>{KIND_LABEL[s.kind]} <span className="mono">{s.name}</span></>, who: `→ ${plural(s.consumers, 'consumer')}`, n: '—' })),
    ...r.subscriptions.map((s) => ({
      key: `c-${s.server}-${s.cid}-${s.matched_by}`,
      matched: s.matched_by,
      kind: s.queue_group ? (
        <>
          Subscription · queue group <span className="mono">{s.queue_group}</span>
        </>
      ) : (
        <>Subscription</>
      ),
      who: (
        <>
          {s.client_name || (s.known ? <span className="muted">unnamed</span> : <span className="muted">a connection not in the latest collection</span>)}
          {s.known && (
            <div className="small">
              <PodCell pod={s.pod} /> <span className="muted mono">· {s.ip} · {s.server}</span>
            </div>
          )}
        </>
      ),
      n: count(s.msgs),
    })),
  ];
  return (
    <div className="stack-sm" style={{ marginTop: 12 }}>
      <p className="muted small" style={{ margin: 0 }} role="status">
        <span className="mono">{r.subject}</span> in <span className="mono">{r.account}</span>: {plural(r.streams.length, 'stream')}, {plural(r.subscriptions.length, 'subscription')}. Asked {plural(r.servers_asked, 'server')}
        {r.servers_answered < r.servers_asked ? `, ${r.servers_answered} answered: the result may be incomplete` : ', all answered'}.
      </p>
      {rows.length === 0 ? (
        <EmptyState title="Nothing receives this subject">No stream stores it and no connection subscribes to it in this account. A message published to it now would be dropped.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table className="t" aria-label="Who receives the subject">
            <thead>
              <tr>
                <th scope="col">Matched by</th>
                <th scope="col">Kind</th>
                <th scope="col">Who</th>
                <th scope="col" className="num">
                  Msgs received
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((x) => (
                <tr key={x.key}>
                  <td className="mono">{x.matched}</td>
                  <td>{x.kind}</td>
                  <td className="wrap">{x.who}</td>
                  <td className="num mono">{x.n}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

const DEFAULTS = { sort: 'pending_bytes', dir: 'desc' as const, size: 25 };
const STATES = [
  { value: '', label: 'any' },
  { value: 'pending', label: 'pending bytes' },
  { value: 'unnamed', label: 'no client name' },
  { value: 'slow', label: 'slow consumer' },
];

export function ConnectionsTab({ c }: { c: QueueCluster }) {
  const search = queueClusterRoute.useSearch();
  const set = useSetSearch();
  const t = useTableUrlState('', DEFAULTS);
  const now = useNow(30_000);
  const accountsQ = useAccounts(c.id);
  const params = { q: search.q, account: search.account, server: search.server, state: search.state, sort: t.sort, order: t.dir, page: t.page + 1, per_page: t.size };
  const q = useQuery({
    queryKey: [...queueClusterKey(c.id), 'connections', params],
    queryFn: ({ signal }) => api.get<QueueConnectionPage>(`/queues/clusters/${c.id}/connections`, params, signal),
    placeholderData: keepPreviousData,
  });
  const columns: Column<QueueConnection>[] = [
    { id: 'name', header: 'Client name', sortValue: (x) => x.name, cell: (x) => (x.name ? <span className="mono">{x.name}</span> : <span className="muted">unnamed</span>) },
    {
      id: 'ip',
      header: 'IP',
      className: 'mono',
      sortValue: (x) => x.ip,
      cell: (x) => (
        <>
          {x.ip}
          <div className="muted small" title="The NATS server the client is connected to">
            on {x.server}
          </div>
        </>
      ),
    },
    { id: 'pod', header: 'Pod', sortValue: (x) => x.pod?.name ?? '', cell: (x) => <PodCell pod={x.pod} /> },
    { id: 'account', header: 'Account', className: 'mono', sortValue: (x) => x.account, cell: (x) => x.account },
    { id: 'subscriptions', header: 'Subs', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (x) => x.subscriptions, cell: (x) => count(x.subscriptions) },
    { id: 'pending_bytes', header: 'Pending bytes', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (x) => x.pending_bytes, cell: (x) => ibytes(x.pending_bytes) },
    { id: 'in_msgs', header: 'Msgs in / out', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (x) => x.in_msgs, cell: (x) => `${count(x.in_msgs)} / ${count(x.out_msgs)}` },
    {
      id: 'state',
      header: 'State',
      cell: (x) =>
        x.state === 'closed' ? (
          <span title={x.reason}>
            <Badge tone="crit">Slow consumer</Badge>
            <div className="muted small">closed {x.closed_at ? `${age(x.closed_at, now)} ago` : ''}</div>
          </span>
        ) : (
          <span className="inline-sm wrap-gap">
            {x.pending_bytes > 0 && <Badge tone="warn">Pending bytes</Badge>}
            {!x.name && <Badge tone="mute">No client name</Badge>}
          </span>
        ),
    },
  ];
  const d = q.data;
  const slow = search.state === 'slow';
  return (
    <>
      <SubjectLookup c={c} />
      <section className="card">
        <div className="dt-bar">
          <h2 className="section-title" style={{ margin: 0 }}>
            Connections
          </h2>
          <UrlFilterInput value={search.q ?? ''} onChange={(v) => set({ q: v || undefined, page: undefined })} placeholder="Filter by client, IP or pod" label="Filter connections" width={240} />
          <Select
            size="sm"
            inline
            prefix="Account"
            aria-label="Account"
            className={search.account ? 'act' : undefined}
            value={search.account ?? ''}
            options={[{ value: '', label: 'any' }, ...(accountsQ.data?.items ?? []).map((a) => ({ value: a.name, label: a.name }))]}
            onChange={(v) => set({ account: v || undefined, page: undefined })}
          />
          <Select size="sm" inline prefix="Server" aria-label="Server" className={search.server ? 'act' : undefined} value={search.server ?? ''} options={[{ value: '', label: 'any' }, ...c.servers.map((s) => ({ value: s.name, label: s.name }))]} onChange={(v) => set({ server: v || undefined, page: undefined })} />
          <Select size="sm" inline prefix="State" aria-label="State" className={search.state ? 'act' : undefined} value={search.state ?? ''} options={STATES} onChange={(v) => set({ state: v || undefined, page: undefined })} />
        </div>
        <DataTable
          label="Connections"
          what="connections"
          rows={d?.items}
          total={d?.total}
          filtered={!!(search.q || search.account || search.server || search.state)}
          loading={q.isPending}
          error={q.isError && !d ? q.error : undefined}
          onRetry={() => void q.refetch()}
          columns={columns}
          rowKey={(x) => `${x.server_pod}/${x.cid}`}
          sort={{ id: t.sort, dir: t.dir }}
          onSortChange={t.setSort}
          page={t.page}
          onPageChange={t.setPage}
          size={t.size}
          onSizeChange={t.setSize}
          pageSizes={TABLE_SIZES}
          empty={<EmptyState title="No connections">No client is connected to these servers in the latest collection.</EmptyState>}
          noMatch={
            slow ? (
              <EmptyState title="No slow consumer">No server closed a connection as a slow consumer among its recently closed ones.</EmptyState>
            ) : (
              <EmptyState title="No connection matches">Clear the filter or choose any.</EmptyState>
            )
          }
          footNote={d && d.clients_total > d.total && !(search.q || search.account || search.server || search.state) ? `Olympos keeps ${count(d.total)} of ${count(d.clients_total)} connections` : undefined}
        />
        <div className="card-foot">
          Pod comes from matching the client IP to the pods the agent knows in this cluster. Ack pending belongs to consumers and is on the stream page. Usernames, JWTs and authorized subjects are never read.
          {slow && ' Slow consumer: connections a server closed because the client did not read fast enough, from its recently closed connections (read without an account).'}
        </div>
      </section>
    </>
  );
}
