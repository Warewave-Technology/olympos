// A NATS cluster's Alerts tab (SPEC §21.5; no mockup: the data-table pattern): the alerts open now, the alerts' settings on
// this cluster with its overrides (operator on the cluster), and the alerts resolved lately. The defaults are in
// Settings › Queues (settings-queues.html), with the same dialog.
import { useState } from 'react';
import { Link } from '@tanstack/react-router';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { Channel, ItemList, QueueAlert, QueueAlertDef, QueueCluster, QueueClusterAlerts, QueueClusterAlertRule } from '../../api/types';
import { age, shortDate } from '../../lib/format';
import { DataTable, type Column } from '../../ui/DataTable';
import { aria, Badge, EmptyState, ErrorState, Field, fieldError, FormError, Loading, Modal, useNow } from '../../ui/kit';
import { Select } from '../../ui/Select';
import { queueClusterKey } from './QueueClusterPage';

export const queueAlertsKey = (id: string) => [...queueClusterKey(id), 'alerts'] as const;

const SEV: Record<QueueAlert['severity'], { label: string; tone: 'crit' | 'warn' | 'info' }> = {
  crit: { label: 'Critical', tone: 'crit' },
  warn: { label: 'Warning', tone: 'warn' },
  info: { label: 'Info', tone: 'info' },
};

const RESOLUTION: Record<QueueAlert['resolution'], string> = {
  '': '',
  cleared: 'cleared',
  turned_off: 'alert turned off',
  not_monitored: 'no longer monitored',
};

export function useChannels() {
  return useQuery({ queryKey: ['channels'], queryFn: () => api.get<ItemList<Channel>>('/notifications/channels') });
}

/** What an alert dialog edits: on or off, the thresholds, and the channels (defaults) or channel (override). */
export interface AlertDraft {
  enabled: boolean;
  values: Record<string, string>;
  channel_ids: string[];
  channel_id: string | null;
}

/**
 * The dialog of one alert: on or off and its thresholds, then where it goes. mode default picks channels (the routes of
 * the alert and its resolved event); mode override picks one channel of the cluster's own, or the default routes.
 */
export function AlertDialog({
  def,
  mode,
  initial,
  channels,
  title,
  description,
  pending,
  error,
  onSave,
  onClose,
}: {
  def: QueueAlertDef;
  mode: 'default' | 'override';
  initial: AlertDraft;
  channels: Channel[];
  title: string;
  description: React.ReactNode;
  pending: boolean;
  error: unknown;
  onSave: (d: AlertDraft) => void;
  onClose: () => void;
}) {
  const [d, setD] = useState<AlertDraft>(initial);
  const fe = (k: string) => fieldError(error, k);
  const toggleChannel = (id: string) => setD((x) => ({ ...x, channel_ids: x.channel_ids.includes(id) ? x.channel_ids.filter((c) => c !== id) : [...x.channel_ids, id] }));
  return (
    <Modal open onClose={onClose} size="wide" eyebrow={def.label} title={title} description={description} closeOnBackdrop={false}>
      <form
        noValidate
        className="stack-sm"
        style={{ gap: 14 }}
        onSubmit={(e) => {
          e.preventDefault();
          onSave(d);
        }}
      >
        <FormError error={error} />
        <label className="opt">
          <input type="checkbox" checked={d.enabled} onChange={(e) => setD((x) => ({ ...x, enabled: e.target.checked }))} aria-describedby="qa-on-hint" />
          <span>
            <span className="t1">Alert on</span>
            <span className="t2" id="qa-on-hint">
              Off: the finding still shows in Needs attention, but no message goes out, and an alert open now resolves at the next collection.
            </span>
          </span>
        </label>
        <div className="grid-2">
          {def.params.map((p) => (
            <Field key={p.key} label={`${p.label}${p.unit ? ` (${p.unit})` : ''}`} htmlFor={`qa-${p.key}`} error={fe(`params.${p.key}`)} hint={`From ${p.min.toLocaleString('en-US')} to ${p.max.toLocaleString('en-US')}; default ${p.default.toLocaleString('en-US')}.`}>
              <input
                className="in mono"
                type="number"
                inputMode="decimal"
                min={p.min}
                max={p.max}
                step={p.key === 'percent' ? 'any' : 1}
                {...aria(`qa-${p.key}`, fe(`params.${p.key}`), true)}
                value={d.values[p.key] ?? ''}
                onChange={(e) => setD((x) => ({ ...x, values: { ...x.values, [p.key]: e.target.value } }))}
              />
            </Field>
          ))}
        </div>
        {mode === 'default' ? (
          <fieldset className="plain">
            <legend className="lbl">Send to</legend>
            {channels.length === 0 ? (
              <p className="muted small" style={{ margin: 0 }}>
                No channel exists yet: add one in <Link to="/settings/notifications">Settings › Notifications</Link>.
              </p>
            ) : (
              <div className="inline wrap-gap">
                {channels.map((c) => (
                  <label key={c.id} className="inline-sm">
                    <input type="checkbox" checked={d.channel_ids.includes(c.id)} onChange={() => toggleChannel(c.id)} /> {c.name}
                  </label>
                ))}
              </div>
            )}
            {fe('channel_ids') && (
              <div className="field-error" role="alert">
                {fe('channel_ids')}
              </div>
            )}
            <div className="field-hint">The alert and its resolved message go to the same channels. None: the alert shows in Olympos only.</div>
          </fieldset>
        ) : (
          <Field label="Send to" htmlFor="qa-ch" error={fe('channel_id')} hint="A channel of this cluster's own replaces the default channels, for the alert and its resolved message.">
            <Select value={d.channel_id ?? ''} onChange={(v) => setD((x) => ({ ...x, channel_id: v || null }))} options={[{ value: '', label: 'The default channels' }, ...channels.map((c) => ({ value: c.id, label: c.name }))]} {...aria('qa-ch', fe('channel_id'), true)} />
          </Field>
        )}
        <div className="foot-actions">
          <span />
          <div className="inline">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn primary" disabled={pending}>
              {pending ? 'Saving…' : 'Save'}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}

/** The draft's thresholds as numbers; an empty field is left out (its default applies). */
export function draftParams(d: AlertDraft): Record<string, number> {
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(d.values)) if (v.trim() !== '') out[k] = Number(v);
  return out;
}

export const valuesDraft = (values: Record<string, number>) => Object.fromEntries(Object.entries(values).map(([k, v]) => [k, String(v)]));

function channelName(channels: Channel[] | undefined, id: string | null): string {
  if (!id) return '';
  return channels?.find((c) => c.id === id)?.name ?? 'a channel that no longer exists';
}

export function AlertsTab({ c }: { c: QueueCluster }) {
  const now = useNow(30_000);
  const qc = useQueryClient();
  const q = useQuery({ queryKey: queueAlertsKey(c.id), queryFn: () => api.get<QueueClusterAlerts>(`/queues/clusters/${c.id}/alerts`) });
  const channels = useChannels();
  const [editing, setEditing] = useState<QueueClusterAlertRule | null>(null);
  const save = useMutation({
    mutationFn: ({ rule, d }: { rule: QueueClusterAlertRule; d: AlertDraft }) => api.put<{ rules: QueueClusterAlertRule[] }>(`/queues/clusters/${c.id}/alerts/${rule.alert}`, { enabled: d.enabled, params: draftParams(d), channel_id: d.channel_id }),
    onSuccess: () => {
      setEditing(null);
      void qc.invalidateQueries({ queryKey: queueAlertsKey(c.id) });
    },
  });
  const reset = useMutation({
    mutationFn: (rule: QueueClusterAlertRule) => api.del<{ rules: QueueClusterAlertRule[] }>(`/queues/clusters/${c.id}/alerts/${rule.alert}`),
    onSuccess: () => void qc.invalidateQueries({ queryKey: queueAlertsKey(c.id) }),
  });

  if (q.isPending) return <Loading label="Loading the alerts…" />;
  if (q.isError && !q.data) return <ErrorState what="the alerts" error={q.error} onRetry={() => void q.refetch()} />;
  const d = q.data!;

  const alertColumns = (resolved: boolean): Column<QueueAlert>[] => [
    {
      id: 'alert',
      header: 'Alert',
      sortValue: (a) => a.label,
      cell: (a) => (
        <>
          <div>{a.label}</div>
          <Badge tone={SEV[a.severity].tone}>{SEV[a.severity].label}</Badge>
        </>
      ),
    },
    {
      id: 'what',
      header: 'What',
      className: 'wrap',
      sortValue: (a) => a.title,
      searchText: (a) => `${a.title} ${a.detail}`,
      cell: (a) => (
        <>
          <div>{a.title}</div>
          {a.detail && <div className="muted small">{a.detail}</div>}
        </>
      ),
    },
    {
      id: 'opened',
      header: resolved ? 'Open' : 'Since',
      className: 'mono',
      defaultDir: 'desc',
      sortValue: (a) => a.opened_at,
      cell: (a) => (resolved && a.resolved_at ? `${shortDate(a.opened_at)} · ${age(a.opened_at, new Date(a.resolved_at).getTime())}` : `${age(a.opened_at, now)}`),
    },
    ...(resolved
      ? [
          {
            id: 'resolved',
            header: 'Resolved',
            className: 'mono',
            defaultDir: 'desc' as const,
            sortValue: (a: QueueAlert) => a.resolved_at,
            cell: (a: QueueAlert) => (
              <>
                {a.resolved_at ? `${age(a.resolved_at, now)} ago` : '—'}
                <div className="muted small">{RESOLUTION[a.resolution]}</div>
              </>
            ),
          },
        ]
      : []),
  ];

  const ruleColumns: Column<QueueClusterAlertRule>[] = [
    { id: 'alert', header: 'Alert', sortValue: (r) => r.label, cell: (r) => r.label },
    {
      id: 'when',
      header: 'When',
      className: 'wrap',
      cell: (r) => (
        <>
          <div>{r.when_text}</div>
          {r.overridden && r.when_text !== r.default.when_text && <div className="muted small">Default: {r.default.when_text}</div>}
        </>
      ),
    },
    {
      id: 'to',
      header: 'Send to',
      cell: (r) => (r.channel_id ? <span>{channelName(channels.data?.items, r.channel_id)}</span> : <span className="muted">the default channels</span>),
    },
    {
      id: 'state',
      header: 'State',
      cell: (r) => (
        <span className="inline-sm wrap-gap">
          <Badge tone={r.enabled ? 'ok' : 'mute'}>{r.enabled ? 'On' : 'Off'}</Badge>
          {r.overridden && <Badge tone="info">This cluster</Badge>}
        </span>
      ),
    },
    {
      id: 'actions',
      header: 'Actions',
      srOnlyHeader: true,
      align: 'actions',
      hidden: !d.can_edit,
      cell: (r) => (
        <span className="inline-sm">
          <button type="button" className="btn sm" onClick={() => setEditing(r)} aria-label={`${r.overridden ? 'Edit the override of' : 'Override'} ${r.label} on this cluster`}>
            {r.overridden ? 'Edit' : 'Override'}
          </button>
          {r.overridden && (
            <button type="button" className="btn sm" disabled={reset.isPending} onClick={() => reset.mutate(r)} aria-label={`Use the default for ${r.label}`}>
              Use default
            </button>
          )}
        </span>
      ),
    },
  ];

  return (
    <>
      <section className="card" aria-labelledby="qa-open">
        <div className="card-head">
          <h2 id="qa-open" className="section-title" style={{ margin: 0 }}>
            Open alerts
          </h2>
          <span className="desc">messages go out when an alert opens and when it resolves</span>
        </div>
        <DataTable
          label="Open alerts"
          what="open alerts"
          rows={d.open}
          columns={alertColumns(false)}
          rowKey={(a) => a.id}
          pageSize={false}
          initialSort={{ id: 'opened', dir: 'desc' }}
          empty={<EmptyState title="No open alert">No alert of this cluster fires now. Needs attention on the Overview tab lists what the diagnoses found, alerting or not.</EmptyState>}
        />
      </section>

      <section className="card" aria-labelledby="qa-rules">
        <div className="card-head">
          <div>
            <h2 id="qa-rules" className="section-title" style={{ margin: 0 }}>
              Alerts on this cluster
            </h2>
            <div className="muted small">
              The defaults are in <Link to="/settings/queues">Settings › Queues</Link>; an override here applies to this cluster only, from the next collection.
            </div>
          </div>
        </div>
        <FormError error={reset.error} />
        <DataTable label="Alert settings" what="alerts" rows={d.rules} columns={ruleColumns} rowKey={(r) => r.alert} pageSize={false} />
        {!d.can_edit && <div className="card-foot">Overrides need the operator role on this cluster.</div>}
      </section>

      <section className="card" aria-labelledby="qa-recent">
        <div className="card-head">
          <h2 id="qa-recent" className="section-title" style={{ margin: 0 }}>
            Resolved lately
          </h2>
          <span className="desc">the last 50</span>
        </div>
        <DataTable
          label="Resolved alerts"
          what="resolved alerts"
          rows={d.recent}
          columns={alertColumns(true)}
          rowKey={(a) => a.id}
          initialSort={{ id: 'resolved', dir: 'desc' }}
          empty={<EmptyState title="Nothing resolved yet">Alerts that resolve are listed here, with how long they were open and why they resolved.</EmptyState>}
        />
      </section>

      {editing && (
        <AlertDialog
          def={editing}
          mode="override"
          initial={{ enabled: editing.enabled, values: valuesDraft(editing.values), channel_ids: [], channel_id: editing.channel_id }}
          channels={channels.data?.items ?? []}
          title={`${editing.overridden ? 'Edit the override on' : 'Override on'} ${c.name}`}
          description={
            <>
              Default: {editing.default.enabled ? editing.default.when_text : 'off'}. The override applies to <span className="mono">{c.name}</span> only.
            </>
          }
          pending={save.isPending}
          error={save.error}
          onSave={(draft) => save.mutate({ rule: editing, d: draft })}
          onClose={() => {
            save.reset();
            setEditing(null);
          }}
        />
      )}
    </>
  );
}
