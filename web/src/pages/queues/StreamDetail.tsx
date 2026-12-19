// One stream (docs/design/queues-stream.html): the chart of a consumer's pending and ack pending over the time range,
// with markers; the stream's configuration; its consumers. A stream without consumers charts its messages.
import { useMemo } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { QueueAttention, QueueCluster, QueueConsumer, QueueHistory, QueueStreamDetail } from '../../api/types';
import { age, dateTime, ibytes } from '../../lib/format';
import { queueClusterRoute } from '../../router';
import { DataTable } from '../../ui/DataTable';
import { EmptyState, ErrorState, Loading, useNow } from '../../ui/kit';
import { ChartLegend, LineChart, scaleFor, type ChartMarker, type ChartSeries } from '../../ui/LineChart';
import { clientsOrWaiting, count, KIND_LABEL, maxAge, pct, RANGE_LABEL, RANGE_MS, type QueueRange } from '../../ui/queues';
import { Select } from '../../ui/Select';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';
import { consumerColumns, filterSubjectsText, filterTotal } from './ConsumersTab';
import { queueClusterKey } from './QueueClusterPage';
import { limitText, StreamNotes } from './StreamsTab';

const DEFAULTS = { sort: 'pending', dir: 'desc' as const, size: 25 };

export function StreamDetail({ c, account, name, range }: { c: QueueCluster; account: string; name: string; range: QueueRange }) {
  const search = queueClusterRoute.useSearch();
  const set = useSetSearch();
  const now = useNow(10_000);
  const q = useQuery({
    queryKey: [...queueClusterKey(c.id), 'stream', account, name],
    queryFn: () => api.get<QueueStreamDetail>(`/queues/clusters/${c.id}/stream`, { account, name }),
  });
  const s = q.data;
  const t = useTableUrlState('c_', DEFAULTS);
  const consumers = s?.consumer_list;
  // The consumer on the chart: the one in the URL, else the one with the most pending.
  const chosen = useMemo(() => {
    if (!consumers?.length) return undefined;
    return consumers.find((x) => x.name === search.consumer) ?? [...consumers].sort((a, b) => b.pending - a.pending || a.name.localeCompare(b.name))[0];
  }, [consumers, search.consumer]);
  const kind = search.c_kind === 'pull' || search.c_kind === 'push' ? search.c_kind : undefined;
  const rowFilter = useMemo(() => (kind ? (x: QueueConsumer) => x.kind === kind : undefined), [kind]);

  return (
    <>
      <div className="crumbs">
        <Link to="/queues/$id" params={{ id: c.id }} search={{ tab: 'streams', range: search.range }}>
          Streams
        </Link>{' '}
        / <span className="mono strong">{name}</span>
      </div>
      {q.isPending ? (
        <Loading label="Loading the stream…" />
      ) : q.isError && !s ? (
        <ErrorState what={`stream ${name}`} error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <>
          <Diagnoses items={s!.attention.filter((a) => !a.consumer)} />
          <HistoryCard c={c} s={s!} consumer={chosen} range={range} now={now} />
          <section className="card pad">
            <h2 className="section-title inline wrap-gap">
              <span>
                {KIND_LABEL[s!.kind]} <span className="mono">{s!.name}</span>
              </span>
              <StreamNotes s={s!} c={c} kind />
            </h2>
            <dl className="dl">
              <dt>Subjects</dt>
              <dd className="mono wrap">
                {s!.subjects.join(', ') || '—'}
                {s!.subjects_total > s!.subjects.length && ` (+${s!.subjects_total - s!.subjects.length} more)`}
              </dd>
              <dt>Account</dt>
              <dd className="mono">{s!.account}</dd>
              <dt>Replicas</dt>
              <dd>
                {s!.replicas} · leader <span className="mono">{s!.leader || '—'}</span>
                {s!.replicas > 1 && (s!.replicas_current === null ? ', the leader did not answer' : s!.replicas_current === s!.replicas ? ', all current' : `, ${s!.replicas_current} of ${s!.replicas} current`)}
                {s!.leader_since && <span className="muted"> · leader since {dateTime(s!.leader_since)}</span>}
              </dd>
              <dt>Storage</dt>
              <dd>{s!.storage || '—'}</dd>
              <dt>Retention</dt>
              <dd>
                {s!.retention || '—'} · discard {s!.discard || '—'}
                {s!.dropped_1h !== null && s!.discard === 'old' && <span className="muted"> · first sequence moved {count(s!.dropped_1h)} in the last hour</span>}
              </dd>
              <dt>Messages</dt>
              <dd className="mono">
                {count(s!.messages)}
                {s!.max_msgs ? ` of ${count(s!.max_msgs)}` : ''}
              </dd>
              <dt>Bytes</dt>
              <dd className="mono">
                {ibytes(s!.bytes)}
                {s!.max_bytes ? ` of ${ibytes(s!.max_bytes)}` : ''}
              </dd>
              <dt>Max age</dt>
              <dd className="mono">{maxAge(s!.max_age_seconds)}</dd>
              <dt>Limit</dt>
              <dd>{limitText(s!)}</dd>
              <dt>First · last seq</dt>
              <dd className="mono">
                {s!.first_seq.toLocaleString('en-US')} · {s!.last_seq.toLocaleString('en-US')}
              </dd>
              <dt>Dedup window</dt>
              <dd className="mono">{s!.dedup_window_seconds ? maxAge(s!.dedup_window_seconds) : '—'}</dd>
              {s!.mirror && (
                <>
                  <dt>Mirror of</dt>
                  <dd className="mono">{s!.mirror}</dd>
                </>
              )}
              {s!.sources.length > 0 && (
                <>
                  <dt>Sources</dt>
                  <dd className="mono wrap">{s!.sources.join(', ')}</dd>
                </>
              )}
              {s!.created && (
                <>
                  <dt>Created</dt>
                  <dd>{dateTime(s!.created)}</dd>
                </>
              )}
            </dl>
          </section>
          <section className="card">
            <div className="dt-bar">
              <h2 className="section-title" style={{ margin: 0 }}>
                Consumers
              </h2>
              <UrlFilterInput value={search.c_q ?? ''} onChange={(v) => set({ c_q: v || undefined, c_page: undefined })} placeholder="Filter consumers" label="Filter consumers" width={220} />
              <Select
                size="sm"
                inline
                prefix="Type"
                aria-label="Consumer type"
                className={kind ? 'act' : undefined}
                value={kind ?? ''}
                options={[
                  { value: '', label: 'pull and push' },
                  { value: 'pull', label: 'pull' },
                  { value: 'push', label: 'push' },
                ]}
                onChange={(v) => set({ c_kind: v || undefined, c_page: undefined })}
              />
            </div>
            <DataTable
              label="Consumers of the stream"
              what="consumers"
              rows={consumers}
              columns={consumerColumns(now, false)}
              rowKey={(x) => x.name}
              filterText={search.c_q ?? ''}
              rowFilter={rowFilter}
              sort={{ id: t.sort, dir: t.dir }}
              onSortChange={t.setSort}
              page={t.page}
              onPageChange={t.setPage}
              size={t.size}
              onSizeChange={t.setSize}
              resetKey={kind}
              onRowClick={(x) => set({ consumer: x.name })}
              rowLabel={(x) => `Chart ${x.name}`}
              rowCurrent={(x) => x.name === chosen?.name}
              empty={<EmptyState title="No consumers">Nothing reads this stream yet; the chart shows its messages.</EmptyState>}
              noMatch={<EmptyState title="No consumer matches">Clear the filter.</EmptyState>}
              footNote="Click a consumer to chart it"
            />
          </section>
        </>
      )}
    </>
  );
}

const TOKENS = { crit: 'var(--crit-fg)', mute: 'var(--fg-muted)', info: 'var(--link)' };

function HistoryCard({ c, s, consumer, range, now }: { c: QueueCluster; s: QueueStreamDetail; consumer: QueueConsumer | undefined; range: QueueRange; now: number }) {
  const navigate = useNavigate({ from: '/queues/$id' });
  const params = consumer ? { kind: 'consumer', account: s.account, stream: s.name, consumer: consumer.name } : { kind: 'stream', account: s.account, stream: s.name };
  const h = useQuery({
    queryKey: [...queueClusterKey(c.id), 'history', params, range],
    queryFn: ({ signal }) => api.get<QueueHistory>(`/queues/clusters/${c.id}/history`, { ...params, from: new Date(Date.now() - RANGE_MS[range]).toISOString() }, signal),
  });
  const series = useMemo((): ChartSeries[] => {
    const pts = h.data?.points ?? [];
    const val = (k: string) => pts.filter((p) => p.values[k] !== undefined).map((p) => ({ t: new Date(p.at).getTime(), v: p.values[k] }));
    if (!consumer) return [{ id: 'messages', label: 'messages', points: val('messages'), color: TOKENS.info }];
    const pending = val('pending');
    const ack = val('ack_pending');
    const scale = scaleFor(Math.max(0, ...ack.map((p) => p.v)), Math.max(0, ...pending.map((p) => p.v)));
    return [
      { id: 'pending', label: 'pending', points: pending, color: TOKENS.crit },
      { id: 'ack', label: 'ack pending', points: ack, color: TOKENS.mute, dashed: true, scale },
    ];
  }, [h.data, consumer]);
  const markers: ChartMarker[] = (h.data?.markers ?? []).map((m) => ({ t: new Date(m.at).getTime(), text: m.kind === 'ack_pending_max' ? `${m.text}, acks stop` : m.text, tone: m.kind === 'ack_pending_max' ? 'crit' : 'info' }));
  const to = h.data ? new Date(h.data.to).getTime() : now;
  const from = h.data ? new Date(h.data.from).getTime() : now - RANGE_MS[range];
  const empty = series.every((x) => x.points.length === 0);
  return (
    <section className="card pad">
      <div className="spread">
        <h2 className="section-title" style={{ margin: 0 }}>
          {consumer ? (
            <>
              <span className="mono">{consumer.name}</span> · pending and ack pending
            </>
          ) : (
            <>Messages in the stream</>
          )}
        </h2>
        <span className="inline wrap-gap">
          {consumer && s.consumer_list.length > 1 && (
            <Select size="sm" inline prefix="Consumer" aria-label="Consumer on the chart" value={consumer.name} options={s.consumer_list.map((x) => ({ value: x.name, label: x.name }))} onChange={(v) => void navigate({ search: (p) => ({ ...p, consumer: v }), replace: true })} />
          )}
          <ChartLegend series={series} />
        </span>
      </div>
      {h.isPending ? (
        <Loading label="Loading the history…" />
      ) : h.isError && !h.data ? (
        <ErrorState what="the history" error={h.error} onRetry={() => void h.refetch()} />
      ) : empty ? (
        <EmptyState title="No values in this range">The collector has not stored a sample in the last {RANGE_LABEL[range]}. Choose a longer range.</EmptyState>
      ) : (
        <LineChart
          from={from}
          to={to}
          series={series}
          markers={markers}
          gap={Math.max((h.data!.step_seconds || 30) * 2500, 95_000)}
          label={consumer ? `Pending and ack pending of ${consumer.name}, last ${RANGE_LABEL[range]}` : `Messages in ${s.name}, last ${RANGE_LABEL[range]}`}
        />
      )}
      {consumer && <FilterSubjects x={consumer} />}
      {consumer && <ConsumerFacts x={consumer} now={now} hourly={h.data?.resolution === 'hourly'} />}
      {consumer && <Diagnoses items={consumer.attention} />}
    </section>
  );
}

/** The findings of the diagnoses about the stream or the charted consumer, one note each. */
function Diagnoses({ items }: { items: QueueAttention[] }) {
  if (items.length === 0) return null;
  return (
    <>
      {items.map((a) => (
        <p key={`${a.rule}/${a.consumer ?? ''}`} className={`note${a.severity === 'crit' ? ' crit' : a.severity === 'warn' ? ' warn' : ''}`} role="status" style={{ marginBottom: 0 }}>
          <b>{a.title}.</b> {a.detail}
        </p>
      ))}
    </>
  );
}

/** The subjects the charted consumer reads; the collector keeps 16, and says how many more there are. */
function FilterSubjects({ x }: { x: QueueConsumer }) {
  const shown = x.filter_subjects ?? [];
  const more = filterTotal(x) - shown.length;
  return (
    <p className="note" style={{ marginBottom: 0 }}>
      <b>{filterTotal(x) === 1 ? 'Filter subject' : 'Filter subjects'}:</b>{' '}
      {shown.length === 0 ? (
        filterSubjectsText(x)
      ) : (
        <>
          <span className="mono wrap">{shown.join(', ')}</span>
          {more > 0 && ` (${more} more not read: the collector keeps the first ${shown.length})`}
        </>
      )}
    </p>
  );
}

/** What the numbers say now, then what the diagnoses conclude from them. */
function ConsumerFacts({ x, now, hourly }: { x: QueueConsumer; now: number; hourly: boolean }) {
  const parts = [
    `Ack pending ${count(x.ack_pending)}${x.max_ack_pending ? ` of max ${count(x.max_ack_pending)}${x.max_ack_pending && x.ack_pending >= x.max_ack_pending ? ' (at the max: NATS sends nothing new until some are acked or time out)' : ''}` : ''}`,
    `pending ${count(x.pending)}`,
    `last delivery ${x.last_delivery ? `${age(x.last_delivery, now)} ago` : 'never'}`,
    `last ack ${x.last_ack ? `${age(x.last_ack, now)} ago` : 'never'}`,
    clientsOrWaiting(x),
  ];
  return (
    <p className="note" style={{ marginBottom: 0 }}>
      {parts.join(' · ')}.{hourly && ' Over this range the chart shows the highest value of each hour.'}
      {x.kind === 'pull' && ' NATS does not say which connections a pull consumer serves; waiting is its open pull requests.'}
      {x.redelivered > 0 && ` ${count(x.redelivered)} redelivered (${pct((x.redelivered / Math.max(1, x.delivered)) * 100)} of deliveries).`}
    </p>
  );
}
