import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ItemList, MetricsClusterInstances, MetricsInstance, MetricsProblem } from '../../api/types';
import { Badge, FormError, Modal, useToast } from '../../ui/kit';

/** What Refresh re-reads for the Prometheus card. */
export const PROMETHEUS_REFRESH_KEY = ['metrics', 'instances'] as const;

/** Why a cluster cannot be read, for people (SPEC §23.2). */
export function problemText(p: MetricsProblem): string {
  switch (p) {
    case 'no_instance':
      return 'No Prometheus was found in this cluster. Metrics fill once kube-prometheus-stack, or a Service annotated olympos.io/prometheus, is there.';
    case 'several_instances':
      return 'This cluster has several Prometheus Operator instances, so Olympos uses none until an admin chooses one. Labels such as kube-prometheus-stack’s never decide: whoever creates the object sets them.';
    case 'annotation_only':
      return 'This cluster’s Prometheus was found only through the olympos.io/prometheus annotation, which is never used without an admin’s choice.';
    case 'chosen_gone':
      return 'The Prometheus this cluster used is gone, and Olympos does not switch to another by itself: an admin chooses one, or goes back to the automatic choice.';
    case 'tls':
      return 'This Prometheus serves only HTTPS, which is not supported in this version.';
    case 'no_ready_endpoint':
      return 'This Prometheus has no ready pod.';
    case 'agent_too_old':
      return 'This cluster’s agent is too old for Metrics: upgrade the agent.';
    case 'agent_offline':
      return 'This cluster’s agent is offline.';
    case 'none_chosen':
      return 'Metrics read nothing from this cluster: an admin chose None.';
  }
}

export function instanceName(i: MetricsInstance): string {
  return `${i.namespace}/${i.name}`;
}

function instanceDetail(i: MetricsInstance): string {
  return [
    i.kind === 'operator' ? 'Prometheus Operator' : 'olympos.io/prometheus annotation',
    i.kube_prometheus_stack ? 'kube-prometheus-stack' : null,
    i.version || null,
    i.retention ? `retention ${i.retention}` : null,
    i.tls ? 'TLS: not supported' : `${i.ready_endpoints} ready`,
  ]
    .filter(Boolean)
    .join(' · ');
}

/** Settings › Clusters & agents: the Prometheus a cluster uses for Metrics, and an admin's choice. */
export function ClusterPrometheus({ clusterId, canAdmin }: { clusterId: string; canAdmin: boolean }) {
  const [choosing, setChoosing] = useState(false);
  const q = useQuery({
    queryKey: [...PROMETHEUS_REFRESH_KEY, clusterId],
    queryFn: () => api.get<ItemList<MetricsClusterInstances>>(`/metrics/instances?cluster=${encodeURIComponent(clusterId)}`),
  });
  const ci = q.data?.items[0];
  if (q.isPending || !ci) return null;
  const inUse = ci.instances.find((i) => i.instance_id === ci.in_use);
  return (
    <section className="card pad-lg" aria-labelledby="cp-t">
      <div className="card-title">
        <div style={{ flex: '1 1 0', minWidth: 240 }}>
          <div className="eyebrow">Metrics</div>
          <h2 id="cp-t">Prometheus</h2>
          <div className="card-desc">Dashboards and Explore read this cluster’s own Prometheus through the agent, read-only.</div>
        </div>
        {canAdmin && ci.instances.length > 0 && (
          <button type="button" className="btn sm" onClick={() => setChoosing(true)}>
            Choose Prometheus
          </button>
        )}
      </div>
      <dl className="dl">
        <dt>In use</dt>
        <dd>
          {inUse ? (
            <>
              <span className="mono">{instanceName(inUse)}</span> <span className="muted">· {instanceDetail(inUse)}</span>
            </>
          ) : ci.choice === 'none' ? (
            'None: an admin turned Metrics off for this cluster'
          ) : (
            <span className="muted">none</span>
          )}
        </dd>
        <dt>Chosen</dt>
        <dd>{ci.choice === 'automatic' ? 'Automatically' : `By ${ci.chosen_by ?? 'an admin'}`}</dd>
        <dt>Status</dt>
        <dd>
          {ci.usable ? <Badge tone="ok">Readable</Badge> : ci.problem ? <span>{problemText(ci.problem)}</span> : <span className="muted">Not read</span>}
          {ci.choice === 'automatic' && ci.others > 0 && (
            <div className="muted small">
              {ci.others === 1 ? '1 other Prometheus Operator instance was found since' : `${ci.others} other Prometheus Operator instances were found since`}; Olympos keeps this one, the first it found. An admin can choose another.
            </div>
          )}
        </dd>
        {(ci.instances.length > 1 || ci.dropped > 0) && (
          <>
            <dt>Found</dt>
            <dd>
              {ci.instances.map((i) => (
                <div key={i.instance_id}>
                  <span className="mono">{instanceName(i)}</span> <span className="muted">· {instanceDetail(i)}</span>
                </div>
              ))}
              {ci.dropped > 0 && (
                <div className="muted small">
                  {ci.dropped === 1 ? '1 more instance was' : `${ci.dropped} more instances were`} found and left out: the agent reports every Prometheus Operator instance, but at most 3 Services annotated olympos.io/prometheus per namespace and 50 in all. The instance in use is never left out.
                </div>
              )}
            </dd>
          </>
        )}
      </dl>
      {choosing && <ChooseDialog ci={ci} onClose={() => setChoosing(false)} />}
    </section>
  );
}

function ChooseDialog({ ci, onClose }: { ci: MetricsClusterInstances; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const initial = ci.choice === 'automatic' ? 'auto' : ci.choice === 'none' ? 'none' : (ci.in_use ?? 'auto');
  const [value, setValue] = useState<string>(initial);
  const save = useMutation({
    mutationFn: () =>
      api.put<MetricsClusterInstances>(`/metrics/clusters/${ci.cluster_id}/instance`, value === 'auto' ? { automatic: true } : { instance_id: value === 'none' ? null : value }),
    onSuccess: () => {
      toast(`Saved the Prometheus of ${ci.cluster_name}.`);
      void qc.invalidateQueries({ queryKey: [...PROMETHEUS_REFRESH_KEY] });
      onClose();
    },
  });
  return (
    <Modal open onClose={onClose} title={`Prometheus of ${ci.cluster_name}`} description="Dashboards, Explore and displays read the instance chosen here.">
      <form
        className="stack-sm"
        style={{ gap: 18 }}
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <fieldset className="opts">
          <legend className="sr-only">Instance</legend>
          <label className="opt">
            <input type="radio" name="prom" checked={value === 'auto'} onChange={() => setValue('auto')} />
            <span>
              <span className="t1">Automatic</span>
              <span className="t2">The only Prometheus Operator instance, kept once chosen: Olympos never switches to another by itself. With several, none until an admin chooses. Never one found only through the annotation.</span>
            </span>
          </label>
          {ci.instances.map((i) => (
            <label key={i.instance_id} className="opt">
              <input type="radio" name="prom" checked={value === i.instance_id} disabled={i.tls} onChange={() => setValue(i.instance_id)} />
              <span>
                <span className="t1 mono">{instanceName(i)}</span>
                <span className="t2">
                  {instanceDetail(i)}
                  {i.kind === 'annotation' && '. Whoever can annotate this Service decides what the dashboards show.'}
                </span>
              </span>
            </label>
          ))}
          <label className="opt">
            <input type="radio" name="prom" checked={value === 'none'} onChange={() => setValue('none')} />
            <span>
              <span className="t1">None</span>
              <span className="t2">Metrics read nothing from this cluster.</span>
            </span>
          </label>
        </fieldset>
        <FormError error={save.error} />
        <div className="end">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn pri" disabled={save.isPending || value === initial}>
            Save
          </button>
        </div>
      </form>
    </Modal>
  );
}
