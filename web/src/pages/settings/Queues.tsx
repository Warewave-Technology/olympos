import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ItemList, QueueWorkload } from '../../api/types';
import { Badge, CopyButton, EmptyState, Modal } from '../../ui/kit';
import type { RefreshKeys } from '../../ui/RefreshControl';
import { DataTable } from '../../ui/DataTable';
import { SettingsLayout } from './SettingsLayout';

/** What Refresh re-reads on Settings › Queues: the workloads the agents found. */
export const QUEUES_SETTINGS_REFRESH_KEYS = [['queue-workloads']] as const satisfies RefreshKeys;

/** The ten monitoring paths the agent reads (docs/security-model.md › Queues). */
export const MONITOR_PATHS = ['/varz', '/connz', '/routez', '/gatewayz', '/leafz', '/subsz', '/accountz', '/accstatz', '/jsz', '/healthz'] as const;

const GENERIC_ANNOTATION = `metadata:
  annotations:
    olympos.io/queue: nats
    olympos.io/queue-monitor-port: "8222"   # optional, default 8222
    olympos.io/queue-name: orders-bus      # optional, shown in Olympos`;

/** The kubectl command that adds a candidate's annotation. */
export function annotateCommand(w: QueueWorkload): string {
  const port = w.monitor_port !== 8222 && w.monitor_port > 0 ? ` olympos.io/queue-monitor-port=${w.monitor_port}` : '';
  return `kubectl -n ${w.namespace} annotate ${w.kind.toLowerCase()} ${w.name} olympos.io/queue=nats${port}`;
}

function StatusCell({ w }: { w: QueueWorkload }) {
  if (w.status === 'not_monitored')
    return (
      <div>
        <Badge tone="info">Not monitored</Badge>
        <div className="muted small">by image + port</div>
      </div>
    );
  if (w.problem)
    return (
      <div title={w.problem}>
        <Badge tone="warn">Not read</Badge>
        <div className="muted small">{w.monitor_port ? `port ${w.monitor_port} refused` : 'port is not a number'}</div>
        <span className="sr-only">{w.problem}</span>
      </div>
    );
  return (
    <div>
      <Badge tone="ok">Monitored</Badge>
      <div className="muted small">by annotation</div>
    </div>
  );
}

function AnnotationDialog({ w, onClose }: { w: QueueWorkload | null; onClose: () => void }) {
  if (!w) return null;
  const cmd = annotateCommand(w);
  return (
    <Modal
      open
      onClose={onClose}
      size="wide"
      eyebrow="Show annotation"
      title={`Monitor ${w.kind} ${w.name}`}
      description={
        <>
          Olympos reads nothing from <span className="mono">{w.namespace}</span> until the workload carries this annotation. The agent picks it up within a minute.
        </>
      }
    >
      <div className="stack-sm" style={{ gap: 14 }}>
        <div>
          <span className="lbl">On the {w.kind} (metadata, not the pod template)</span>
          <pre className="code" aria-label="Annotation" tabIndex={0}>
            {w.annotation ?? ''}
          </pre>
        </div>
        <div>
          <span className="lbl">Or with kubectl</span>
          <pre className="code scroll" aria-label="kubectl command" tabIndex={0}>
            {cmd}
          </pre>
          <CopyButton text={cmd} label="Copy command" className="btn sm" />
        </div>
      </div>
    </Modal>
  );
}

export function QueuesSettingsPage() {
  const q = useQuery({ queryKey: ['queue-workloads'], queryFn: () => api.get<ItemList<QueueWorkload>>('/queues/workloads') });
  const [text, setText] = useState('');
  const [showing, setShowing] = useState<QueueWorkload | null>(null);

  return (
    <SettingsLayout current="queues" sub="Queues · NATS the agents found, and the annotation that turns reading on" refresh={{ queryKeys: QUEUES_SETTINGS_REFRESH_KEYS, pageId: 'settings-queues' }}>
      <section className="card" aria-labelledby="qw-t">
        <div className="card-head">
          <div>
            <h2 id="qw-t">NATS found in your clusters</h2>
            <div className="muted small">
              The agents list workloads that run a <span className="mono">nats</span> image and declare a monitoring port. Only annotated ones are read.
            </div>
          </div>
          <span>
            <label className="sr-only" htmlFor="qw-q">
              Search NATS workloads
            </label>
            <input id="qw-q" type="search" className="in search-sm" placeholder="Search cluster, namespace, workload…" value={text} onChange={(e) => setText(e.target.value)} />
          </span>
        </div>
        <DataTable
          label="NATS workloads"
          what="NATS workloads"
          rows={q.data?.items}
          loading={q.isPending}
          error={q.isError ? q.error : undefined}
          onRetry={() => q.refetch()}
          rowKey={(w) => `${w.cluster_id}/${w.namespace}/${w.kind}/${w.name}`}
          filterText={text}
          initialSort={{ id: 'where', dir: 'asc' }}
          empty={
            <EmptyState title="No NATS found yet">
              No agent has reported a StatefulSet or Deployment that runs a <span className="mono">nats</span> image with a monitoring port, or that carries <span className="mono">olympos.io/queue: nats</span>. Annotate the workload as shown below; it appears here within a minute.
            </EmptyState>
          }
          columns={[
            {
              id: 'where',
              header: 'Cluster › namespace',
              sortValue: (w) => `${w.cluster_name}/${w.namespace}/${w.name}`,
              searchText: (w) => `${w.cluster_name} ${w.namespace} ${w.name} ${w.display_name} ${w.image}`,
              cell: (w) => (
                <div>
                  <span className="mono">{w.cluster_name}</span>
                  <div className="muted small mono">› {w.namespace}</div>
                </div>
              ),
            },
            {
              id: 'workload',
              header: 'Workload · image',
              sortValue: (w) => w.name,
              cell: (w) => (
                <div>
                  <span className="mono">
                    {w.kind} {w.name}
                  </span>
                  <div className="muted small">
                    <span className="mono">{w.image || 'image unknown'}</span>
                    {w.display_name !== w.name && <> · shown as {w.display_name}</>}
                  </div>
                </div>
              ),
            },
            { id: 'port', header: 'Port', align: 'num', sortValue: (w) => w.monitor_port, cell: (w) => (w.monitor_port ? <span className="mono">{w.monitor_port}</span> : <span className="muted">invalid</span>) },
            {
              id: 'pods',
              header: 'Ready',
              align: 'num',
              sortValue: (w) => (w.status === 'monitored' ? w.pods_ready : -1),
              cell: (w) =>
                w.status === 'monitored' ? (
                  <span className="mono" title={`${w.pods_ready} of ${w.pods} pods ready; ${w.replicas} expected`}>
                    {w.pods_ready}/{w.replicas}
                  </span>
                ) : (
                  <span className="muted">not read</span>
                ),
            },
            { id: 'status', header: 'Status', sortValue: (w) => (w.status === 'monitored' ? (w.problem ? 1 : 0) : 2), cell: (w) => <StatusCell w={w} /> },
            {
              id: 'actions',
              header: 'Actions',
              srOnlyHeader: true,
              align: 'actions',
              cell: (w) =>
                w.status === 'not_monitored' ? (
                  <button type="button" className="btn sm" onClick={() => setShowing(w)} aria-label={`Show annotation for ${w.kind} ${w.name} in ${w.cluster_name} › ${w.namespace}`}>
                    Show annotation
                  </button>
                ) : null,
            },
          ]}
        />
        <div className="card-spacer" />
      </section>

      <section className="card pad-lg stack-sm" aria-labelledby="qa-t">
        <h2 id="qa-t">Add a NATS cluster</h2>
        <div className="muted small">Put this on the StatefulSet (or Deployment) that runs NATS, not on a Service. The agent picks it up within a minute.</div>
        <pre className="code" aria-label="Annotation example" tabIndex={0}>
          {GENERIC_ANNOTATION}
        </pre>
        <div className="note" role="note">
          The agent reads each pod’s monitoring port from inside the cluster: <b>GET only</b>, these 10 paths only (<span className="mono">{MONITOR_PATHS.join(' ')}</span>), never <span className="mono">auth</span>, never ports 4222, 6222 or 7422. Olympos never connects as a NATS client and holds no NATS credential. If NATS pods restrict ingress, allow the agent’s namespace to port 8222 only.
        </div>
      </section>

      <AnnotationDialog w={showing} onClose={() => setShowing(null)} />
    </SettingsLayout>
  );
}
