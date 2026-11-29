// Process baseline (docs/design/runtime-security.md › Process baseline):
// each workload's state on the sensors page. Learning shows the days left;
// after an image change a workload relearns for 24 h.
import type { RuntimeBaseline } from '../api/types';
import { age, relDateTime, shortDigest, timeLeft } from '../lib/format';
import { DataTable, type Column } from './DataTable';
import { Badge, EmptyState } from './kit';
import { useRuntimeBaselines } from './runtime';

function StateBadge({ b }: { b: RuntimeBaseline }) {
  if (b.state === 'active') return <Badge tone="ok">Active</Badge>;
  return (
    <Badge tone="info">
      {b.state === 'relearning' ? 'Relearning (new image)' : 'Learning'} · {timeLeft(b.learn_until)}
    </Badge>
  );
}

export function BaselinesCard({ cluster, show }: { cluster?: string; show: boolean }) {
  const q = useRuntimeBaselines(cluster);
  if (!show) return null;
  const columns: Column<RuntimeBaseline>[] = [
    { id: 'cluster', header: 'Cluster', sortValue: (b) => b.cluster_name, className: 'mono', cell: (b) => b.cluster_name },
    {
      id: 'workload',
      header: 'Workload',
      sortValue: (b) => `${b.namespace}/${b.workload_kind}/${b.workload_name}`,
      searchText: (b) => `${b.cluster_name} ${b.namespace} ${b.workload_kind} ${b.workload_name}`,
      cell: (b) => (
        <>
          <div className="mono">{b.namespace}</div>
          <div className="muted small">
            {b.workload_kind} {b.workload_name}
          </div>
        </>
      ),
    },
    { id: 'image', header: 'Image', className: 'mono muted', cell: (b) => <span title={b.image_digest}>{shortDigest(b.image_digest)}</span> },
    { id: 'state', header: 'State', sortValue: (b) => (b.state === 'active' ? 1 : 0), cell: (b) => <StateBadge b={b} /> },
    { id: 'pairs', header: 'Programs learned', align: 'num', sortValue: (b) => b.pairs, defaultDir: 'desc', cell: (b) => b.pairs },
    {
      id: 'detected',
      header: 'New since',
      align: 'num',
      sortValue: (b) => b.detected,
      defaultDir: 'desc',
      cell: (b) => (b.detected ? <span className="warn-fg">{b.detected}</span> : <span className="muted">0</span>),
    },
    { id: 'since', header: 'Since', sortValue: (b) => b.started_at, cell: (b) => <span title={relDateTime(b.started_at)}>{age(b.started_at)} ago</span> },
  ];
  return (
    <section className="card" aria-labelledby="bl-t" id="baselines">
      <div className="card-head">
        <div>
          <h2 id="bl-t">Process baseline</h2>
          <div className="desc">
            Each workload learns which programs it runs, per image. After that, a program it did not run while learning opens a <i>New process (baseline)</i> incident (Medium), once. A new image relearns for
            24 h.
          </div>
        </div>
      </div>
      <DataTable
        label="Process baseline"
        what="workloads"
        rows={q.data?.baselines}
        loading={q.isPending}
        error={q.isError ? q.error : undefined}
        onRetry={() => q.refetch()}
        columns={columns}
        rowKey={(b) => b.cluster_id + b.namespace + b.workload_kind + b.workload_name}
        pageSize={25}
        initialSort={{ id: 'state', dir: 'asc' }}
        empty={<EmptyState title="No workloads yet">The agent sends the programs a workload starts; they appear here within a minute.</EmptyState>}
      />
    </section>
  );
}
