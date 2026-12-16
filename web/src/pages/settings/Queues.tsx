import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { Channel, ItemList, QueueAlertSetting, QueueCollection, QueueWorkload } from '../../api/types';
import { aria, Badge, CopyButton, EmptyState, ErrorState, Field, fieldError, FormError, Loading, Modal } from '../../ui/kit';
import type { RefreshKeys } from '../../ui/RefreshControl';
import { DataTable, type Column } from '../../ui/DataTable';
import { AlertDialog, draftParams, useChannels, valuesDraft, type AlertDraft } from '../queues/AlertsTab';
import { SettingsLayout } from './SettingsLayout';

const alertSettingsKey = ['queue-alert-settings'] as const;
const collectionKey = ['queue-collection'] as const;

/** What Refresh re-reads on Settings › Queues: the workloads the agents found, the default alerts and the collection settings. */
export const QUEUES_SETTINGS_REFRESH_KEYS = [['queue-workloads'], alertSettingsKey, collectionKey, ['channels']] as const satisfies RefreshKeys;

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
          The agent reads each pod’s monitoring port from inside the cluster: <b>GET only</b>, these 10 paths only (<span className="mono">{MONITOR_PATHS.join(' ')}</span>), never <span className="mono">auth</span>, never ports 4222, 6222, 7422, 7222, 1883 or 8883. Olympos never connects as a NATS client and holds no NATS credential. If NATS pods restrict ingress, allow the agent’s namespace to port 8222 only.
        </div>
      </section>

      <DefaultAlerts />
      <CollectionCard />

      <AnnotationDialog w={showing} onClose={() => setShowing(null)} />
    </SettingsLayout>
  );
}

function channelNames(channels: Channel[] | undefined, ids: string[]): string {
  return ids.map((id) => channels?.find((c) => c.id === id)?.name ?? 'a channel that no longer exists').join(', ');
}

/** Default alerts (settings-queues.html): thresholds and channels, changed by an operator with scope all. */
function DefaultAlerts() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: alertSettingsKey, queryFn: () => api.get<{ alerts: QueueAlertSetting[]; can_edit: boolean }>('/queues/alert-settings') });
  const channels = useChannels();
  const [editing, setEditing] = useState<QueueAlertSetting | null>(null);
  const save = useMutation({
    mutationFn: ({ a, d }: { a: QueueAlertSetting; d: AlertDraft }) => api.put<{ alerts: QueueAlertSetting[] }>(`/queues/alert-settings/${a.alert}`, { enabled: d.enabled, params: draftParams(d), channel_ids: d.channel_ids }),
    onSuccess: (r) => {
      qc.setQueryData(alertSettingsKey, (old: { alerts: QueueAlertSetting[]; can_edit: boolean } | undefined) => ({ alerts: r.alerts, can_edit: old?.can_edit ?? true }));
      void qc.invalidateQueries({ queryKey: ['channels'] });
      setEditing(null);
    },
  });
  const canEdit = q.data?.can_edit ?? false;
  const columns: Column<QueueAlertSetting>[] = [
    { id: 'alert', header: 'Alert', cell: (a) => a.label },
    { id: 'when', header: 'When', className: 'wrap', cell: (a) => a.when_text },
    {
      id: 'to',
      header: 'Send to',
      className: 'wrap',
      cell: (a) => (
        <>
          {a.channel_ids.length ? channelNames(channels.data?.items, a.channel_ids) : <span className="muted">no channel: shown in Olympos only</span>}
          {a.resolved_channel_ids.join() !== a.channel_ids.join() && (
            <div className="muted small" title="Changed in Settings › Notifications">
              resolved messages: {a.resolved_channel_ids.length ? channelNames(channels.data?.items, a.resolved_channel_ids) : 'no channel'}
            </div>
          )}
        </>
      ),
    },
    { id: 'state', header: 'State', cell: (a) => <Badge tone={a.enabled ? 'ok' : 'mute'}>{a.enabled ? 'On' : 'Off'}</Badge> },
    {
      id: 'actions',
      header: 'Actions',
      srOnlyHeader: true,
      align: 'actions',
      hidden: !canEdit,
      cell: (a) => (
        <button type="button" className="btn sm" onClick={() => setEditing(a)} aria-label={`Edit the default alert ${a.label}`}>
          Edit
        </button>
      ),
    },
  ];
  return (
    <section className="card" aria-labelledby="qd-t">
      <div className="card-head">
        <div>
          <h2 id="qd-t">Default alerts</h2>
          <div className="muted small">Each alert sends a message when it opens and another when it resolves, to the same channels. Names and numbers only.</div>
        </div>
      </div>
      {q.isPending ? (
        <Loading label="Loading the default alerts…" />
      ) : q.isError && !q.data ? (
        <ErrorState what="the default alerts" error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <DataTable label="Default alerts" what="alerts" rows={q.data!.alerts} columns={columns} rowKey={(a) => a.alert} pageSize={false} />
      )}
      <div className="card-foot">
        Per-cluster overrides live on the cluster&rsquo;s Alerts tab. {canEdit ? '' : 'Changing the defaults needs the operator role with scope all: the channels are notification routes, which are global.'}
      </div>
      {editing && (
        <AlertDialog
          def={editing}
          mode="default"
          initial={{ enabled: editing.enabled, values: valuesDraft(editing.values), channel_ids: editing.channel_ids, channel_id: null }}
          channels={channels.data?.items ?? []}
          title="Default alert"
          description={
            <>
              For every NATS cluster without an override. Events <span className="mono">{editing.event}</span> and <span className="mono">{editing.resolved_event}</span>.
            </>
          }
          pending={save.isPending}
          error={save.error}
          onSave={(d) => save.mutate({ a: editing, d })}
          onClose={() => {
            save.reset();
            setEditing(null);
          }}
        />
      )}
    </section>
  );
}

const days = (n: number) => (n === 1 ? '1 day' : `${n} days`);
const every = (s: number) => (s % 60 === 0 ? (s === 60 ? 'every minute' : `every ${s / 60} min`) : `every ${s} s`);

/** Collection: how often each NATS cluster is read and how long its history is kept (admin with scope all). */
function CollectionCard() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: collectionKey, queryFn: () => api.get<QueueCollection>('/queues/collection') });
  const [open, setOpen] = useState(false);
  const c = q.data;
  return (
    <section className="card pad-lg stack-sm" aria-labelledby="qc-t">
      <div className="card-head" style={{ padding: 0 }}>
        <h2 id="qc-t">Collection</h2>
        {c?.can_edit && (
          <button type="button" className="btn sm" onClick={() => setOpen(true)}>
            Change collection
          </button>
        )}
      </div>
      {q.isPending ? (
        <Loading label="Loading the collection settings…" />
      ) : q.isError && !c ? (
        <ErrorState what="the collection settings" error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <>
          <p style={{ margin: 0 }}>
            Collected {every(c!.interval_seconds)}; history kept {days(c!.sample_retention_days)} at full detail, then hourly for {days(c!.hourly_retention_days)}.
            {!c!.set && <span className="muted"> These are the server&rsquo;s defaults (queues.interval, queues.sampleRetention, queues.hourlyRetention).</span>}
          </p>
          {!c!.can_edit && <div className="muted small">Changing them needs the admin role with scope all.</div>}
        </>
      )}
      {open && c && (
        <CollectionDialog
          c={c}
          onClose={() => setOpen(false)}
          onSaved={(v) => {
            qc.setQueryData(collectionKey, v);
            setOpen(false);
          }}
        />
      )}
    </section>
  );
}

function CollectionDialog({ c, onClose, onSaved }: { c: QueueCollection; onClose: () => void; onSaved: (v: QueueCollection) => void }) {
  const [interval, setInterval_] = useState(String(c.interval_seconds));
  const [sample, setSample] = useState(String(c.sample_retention_days));
  const [hourly, setHourly] = useState(String(c.hourly_retention_days));
  const save = useMutation({
    mutationFn: () => api.put<QueueCollection>('/queues/collection', { interval_seconds: Number(interval), sample_retention_days: Number(sample), hourly_retention_days: Number(hourly) }),
    onSuccess: onSaved,
  });
  const fe = (k: string) => fieldError(save.error, k);
  return (
    <Modal open onClose={onClose} eyebrow="Settings › Queues" title="Change collection" description="Applies to every NATS cluster within seconds. A shorter retention drops older samples at the next maintenance, after they are rolled up into hourly values." closeOnBackdrop={false}>
      <form
        noValidate
        className="stack-sm"
        style={{ gap: 14 }}
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <FormError error={save.error} />
        <Field label="Interval (seconds)" htmlFor="qc-iv" error={fe('interval_seconds')} hint={`From 15 to 300; default ${c.defaults.interval_seconds}.`}>
          <input className="in mono" type="number" min={15} max={300} step={1} {...aria('qc-iv', fe('interval_seconds'), true)} value={interval} onChange={(e) => setInterval_(e.target.value)} />
        </Field>
        <Field label="Full detail (days)" htmlFor="qc-sr" error={fe('sample_retention_days')} hint={`From 1 to 30; default ${c.defaults.sample_retention_days}. Each day of samples takes space: see docs/configuration.md.`}>
          <input className="in mono" type="number" min={1} max={30} step={1} {...aria('qc-sr', fe('sample_retention_days'), true)} value={sample} onChange={(e) => setSample(e.target.value)} />
        </Field>
        <Field label="Hourly values (days)" htmlFor="qc-hr" error={fe('hourly_retention_days')} hint={`At least the full detail, at most 400; default ${c.defaults.hourly_retention_days}.`}>
          <input className="in mono" type="number" min={1} max={400} step={1} {...aria('qc-hr', fe('hourly_retention_days'), true)} value={hourly} onChange={(e) => setHourly(e.target.value)} />
        </Field>
        <div className="foot-actions">
          <span />
          <div className="inline">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn primary" disabled={save.isPending}>
              {save.isPending ? 'Saving…' : 'Save'}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}
