// Runtime detection (docs/design/runtime-security.md › UI): the shared pieces
// of the Runtime tab, the incident page and the sensors page.
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import type { RuntimeBaseline, RuntimeClusterSummary, RuntimeIncident, RuntimeIncidentState, RuntimeSensor, RuntimeSeverity, SensorState } from '../api/types';
import { shellQuote } from '../lib/shell';
import { Badge, type Tone } from './kit';

const SEVERITY: Record<RuntimeSeverity, { label: string; tone: Tone }> = {
  critical: { label: 'Critical', tone: 'crit' },
  high: { label: 'High', tone: 'warn' },
  medium: { label: 'Medium', tone: 'info' },
  low: { label: 'Low', tone: 'mute' },
};

export const severityRank: Record<RuntimeSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export function SeverityBadge({ severity }: { severity: RuntimeSeverity }) {
  const s = SEVERITY[severity] ?? SEVERITY.medium;
  return <Badge tone={s.tone}>{s.label}</Badge>;
}

export function IncidentStateBadge({ incident }: { incident: Pick<RuntimeIncident, 'state' | 'resolution'> }) {
  const labels: Record<RuntimeIncidentState, [string, Tone]> = {
    open: ['Open', 'crit'],
    acknowledged: ['Acknowledged', 'mute'],
    resolved: [incident.resolution === 'quiet' ? 'Resolved · quiet 24 h' : 'Resolved', 'ok'],
  };
  const [label, tone] = labels[incident.state];
  return <Badge tone={tone}>{label}</Badge>;
}

const SENSOR: Record<SensorState, { label: string; tone: Tone; help: string }> = {
  running: { label: 'Running', tone: 'ok', help: '' },
  starting: { label: 'Starting', tone: 'info', help: 'The Falco pod has not opened its probe yet (up to 5 min).' },
  driver_failed: { label: 'Driver failed', tone: 'crit', help: 'Falco could not load its probe. The reason is the line from the Falco log.' },
  kernel_too_old: { label: 'Kernel too old', tone: 'warn', help: 'The modern eBPF probe needs Linux 5.8 or later with BTF. Upgrade the node’s kernel.' },
  not_scheduled: { label: 'Not scheduled', tone: 'warn', help: 'No Falco pod runs on this node: check its taints and runtime.nodeSelector.' },
  dropping: { label: 'Dropping events', tone: 'warn', help: 'The kernel dropped events since the last metrics snapshot: some activity was not seen.' },
};

export function SensorBadge({ state }: { state: SensorState }) {
  const s = SENSOR[state] ?? SENSOR.starting;
  return <Badge tone={s.tone}>{s.label}</Badge>;
}

export function sensorHelp(state: SensorState): string {
  return SENSOR[state]?.help ?? '';
}

/** "shop · Deployment web", or "Node worker-3" for a host event. */
export function workloadLabel(i: Pick<RuntimeIncident, 'namespace' | 'workload_kind' | 'workload_name'>): string {
  return i.namespace ? `${i.namespace} · ${i.workload_kind} ${i.workload_name}` : `${i.workload_kind} ${i.workload_name}`;
}

/**
 * What to run to investigate an incident. The names come from the agent, so
 * each one is shell-quoted: the server checks them at ingest, older rows were
 * not checked.
 */
export function investigateCommands(i: Pick<RuntimeIncident, 'namespace' | 'workload_name'>, pod: string): string {
  const q = shellQuote;
  if (!i.namespace) return `kubectl describe node ${q(i.workload_name)}\nkubectl get pods -A --field-selector ${q(`spec.nodeName=${i.workload_name}`)}`;
  const ns = q(i.namespace);
  return [
    `kubectl -n ${ns} describe pod ${q(pod)}`,
    `kubectl -n ${ns} logs ${q(pod)} --all-containers`,
    `kubectl -n ${ns} logs ${q(pod)} --all-containers --previous`,
    `kubectl -n ${ns} get events --field-selector ${q(`involvedObject.name=${pod}`)}`,
  ].join('\n');
}

/** A redacted command line: "•••" marks a value removed in the cluster. */
export function RedactedCommand({ text, truncated, className = 'cmd' }: { text?: string; truncated?: boolean; className?: string }) {
  if (!text) return <span className="muted">—</span>;
  const parts = text.split('•••');
  return (
    <span className={`mono ${className}`} title={text}>
      {parts.map((p, i) => (
        <span key={i}>
          {p}
          {i < parts.length - 1 && (
            <span className="redacted" aria-label="removed value">
              •••
            </span>
          )}
        </span>
      ))}
      {truncated && <span className="muted"> … (cut at 1 KiB)</span>}
    </span>
  );
}

export function useRuntimeClusters(cluster?: string) {
  return useQuery({
    queryKey: ['runtime', 'clusters', { cluster }],
    queryFn: () => api.get<{ clusters: RuntimeClusterSummary[] }>('/security/runtime/clusters', { cluster }),
  });
}

export function useRuntimeSensors(cluster?: string) {
  return useQuery({
    queryKey: ['runtime', 'sensors', { cluster }],
    queryFn: () => api.get<{ sensors: RuntimeSensor[] }>('/security/runtime/sensors', { cluster }),
  });
}

export type IncidentFilter = 'active' | 'open' | 'acknowledged' | 'resolved' | 'all';

export function useRuntimeIncidents(state: IncidentFilter, cluster?: string) {
  return useQuery({
    queryKey: ['runtime', 'incidents', { state, cluster }],
    queryFn: () => api.get<{ incidents: RuntimeIncident[] }>('/security/runtime/incidents', { state, cluster }),
    refetchInterval: 30_000,
  });
}

/** The helm upgrade that turns runtime detection on for a cluster's agent. */
export const ENABLE_RUNTIME_COMMAND =
  'helm upgrade olympos-agent oci://ghcr.io/warewave-technology/charts/olympos-agent \\\n  -n olympos-system --reuse-values --set runtime.enabled=true';

export function useRuntimeBaselines(cluster?: string) {
  return useQuery({
    queryKey: ['runtime', 'baselines', { cluster }],
    queryFn: () => api.get<{ baselines: RuntimeBaseline[] }>('/security/runtime/baselines', { cluster }),
  });
}

/** A cluster's process baseline at a glance: Off, Learning (N), Active (N). */
export function BaselineBadge({ c }: { c: Pick<RuntimeClusterSummary, 'enabled' | 'baseline' | 'baseline_learning' | 'baseline_active'> }) {
  if (!c.enabled || !c.baseline) return <Badge tone="mute">Off</Badge>;
  if (c.baseline_learning) return <Badge tone="info">Learning · {c.baseline_learning}</Badge>;
  if (c.baseline_active) return <Badge tone="ok">Active · {c.baseline_active}</Badge>;
  return <Badge tone="info">On · no workloads yet</Badge>;
}
