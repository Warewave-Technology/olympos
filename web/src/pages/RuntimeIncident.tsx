// A runtime incident (docs/design/runtime-security.md › UI): what Falco saw
// in one workload, the process tree of the latest event, the events, what to
// run to investigate, notes, and acknowledge / resolve for operators in scope.
import { useState } from 'react';
import { Link } from '@tanstack/react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../api/client';
import type { RuntimeEvent, RuntimeIncident, RuntimeIncidentDetail } from '../api/types';
import { age, dateTime, plural, relDateTime } from '../lib/format';
import { runtimeIncidentRoute } from '../router';
import { DataTable, type Column } from '../ui/DataTable';
import { CopyButton, ErrorState, Field, FormError, Loading, Modal, aria, fieldError, useAction, useToast } from '../ui/kit';
import { PageHead } from '../ui/status';
import { IncidentStateBadge, RedactedCommand, SeverityBadge, workloadLabel } from '../ui/runtime';
import { ExceptionDialog } from '../ui/runtimeExceptions';
import { useCan } from '../auth/me';

function shortDigest(d: string): string {
  return d.startsWith('sha256:') && d.length > 19 ? `${d.slice(0, 13)}…${d.slice(-4)}` : d || '—';
}

/** The latest event's ancestors (oldest first) and the process. Only the parent has a command line. */
function ProcessTree({ e }: { e: RuntimeEvent }) {
  const chain = [...(e.ancestors ?? [])].reverse();
  return (
    <pre className="code ptree" aria-label="Process tree of the latest event">
      {chain.map((a, i) => (
        <span key={i}>
          {'   '.repeat(Math.max(0, i - 1))}
          {i > 0 ? '└─ ' : ''}
          {a.redacted_cmdline ? <RedactedCommand text={a.redacted_cmdline} truncated={a.cmdline_truncated} className="cmd full" /> : a.name}
          {'\n'}
        </span>
      ))}
      <span className="hit">
        {'   '.repeat(Math.max(0, chain.length - 1))}
        {chain.length > 0 ? '└─ ' : ''}
        <RedactedCommand text={e.process?.redacted_cmdline || e.process?.name} truncated={e.process?.cmdline_truncated} className="cmd full" />
      </span>
    </pre>
  );
}

function investigate(i: RuntimeIncident, pod: string): string {
  if (!i.namespace) return `kubectl describe node ${i.workload_name}\nkubectl get pods -A --field-selector spec.nodeName=${i.workload_name}`;
  return [
    `kubectl -n ${i.namespace} describe pod ${pod}`,
    `kubectl -n ${i.namespace} logs ${pod} --all-containers`,
    `kubectl -n ${i.namespace} logs ${pod} --all-containers --previous`,
    `kubectl -n ${i.namespace} get events --field-selector involvedObject.name=${pod}`,
  ].join('\n');
}

type Action = 'acknowledge' | 'resolve' | 'notes';

function ActionDialog({ incident, action, onClose }: { incident: RuntimeIncident; action: Action; onClose: () => void }) {
  const [note, setNote] = useState('');
  const act = useAction<{ incident: RuntimeIncident }>();
  const qc = useQueryClient();
  const toast = useToast();
  const title = { acknowledge: 'Acknowledge incident', resolve: 'Resolve with note', notes: 'Add a note' }[action];
  const required = action !== 'acknowledge';
  const submit = async () => {
    const res = await act.run(() => api.post(`/security/runtime/incidents/${incident.id}/${action}`, note.trim() || !required ? { note: note.trim() } : {}));
    if (!res) return;
    await qc.invalidateQueries({ queryKey: ['runtime'] });
    toast(action === 'resolve' ? 'Incident resolved' : action === 'acknowledge' ? 'Incident acknowledged' : 'Note added');
    onClose();
  };
  const err = fieldError(act.error, 'note');
  return (
    <Modal open onClose={onClose} title={title} eyebrow={incident.rule} closeOnBackdrop={false}
      description={
        action === 'resolve'
          ? 'The incident and its finding close. A later event opens a new incident.'
          : action === 'acknowledge'
            ? 'Events keep attaching to it, and its finding stays open.'
            : 'Notes cannot be edited later.'
      }>
      <div className="dialog-body stack">
        <Field label={required ? 'Note' : 'Note (optional)'} htmlFor="rt-note" error={err} hint="What you found or did. At most 4 KiB.">
          <textarea className="in" rows={4} value={note} onChange={(e) => setNote(e.target.value)} {...aria('rt-note', err, true)} />
        </Field>
        {!err && <FormError error={act.error} />}
      </div>
      <div className="dialog-foot">
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button type="button" className="btn pri" disabled={act.pending || (required && !note.trim())} onClick={submit}>
          {action === 'resolve' ? 'Resolve' : action === 'acknowledge' ? 'Acknowledge' : 'Add note'}
        </button>
      </div>
    </Modal>
  );
}

export function RuntimeIncidentPage() {
  const { id } = runtimeIncidentRoute.useParams();
  const [action, setAction] = useState<Action | null>(null);
  const [excepting, setExcepting] = useState(false);
  const canExcept = useCan('runtime_exceptions');
  const q = useQuery({
    queryKey: ['runtime', 'incident', id],
    queryFn: () => api.get<RuntimeIncidentDetail>(`/security/runtime/incidents/${id}`),
    refetchInterval: 30_000,
  });
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorState what="the incident" error={q.error} onRetry={() => q.refetch()} />;
  const { incident: i, events, notes, can_operate } = q.data;
  const latest = events[0];
  const pods = new Set(events.map((e) => e.pod).filter(Boolean));
  const columns: Column<RuntimeEvent>[] = [
    { id: 'time', header: 'Time', sortValue: (e) => e.time, defaultDir: 'desc', cell: (e) => <span title={relDateTime(e.time)}>{dateTime(e.time)}</span> },
    // Pod and node share a cell, like the incidents table's workload, so the table fits its card at 1440 px.
    {
      id: 'pod',
      header: 'Pod · node',
      sortValue: (e) => e.pod,
      cell: (e) => (
        <>
          <div className="mono">{e.pod || '—'}</div>
          <div className="muted small mono">{e.node}</div>
        </>
      ),
    },
    { id: 'cmd', header: 'Command (redacted)', cell: (e) => <RedactedCommand text={e.process?.redacted_cmdline} truncated={e.process?.cmdline_truncated} className="cmd sm" /> },
    { id: 'count', header: 'Count', align: 'num', sortValue: (e) => e.count, defaultDir: 'desc', cell: (e) => e.count },
  ];
  return (
    <>
      <PageHead
        crumbs={
          <>
            <Link to="/security">Security</Link> › <Link to="/security" search={{ cluster: i.cluster_id, tab: 'runtime' }}>Runtime</Link> › Incident
          </>
        }
        title={
          <span className="inline">
            <SeverityBadge severity={i.severity} /> {i.rule} <IncidentStateBadge incident={i} />
          </span>
        }
        sub={
          <>
            <span className="mono">{i.cluster_name}</span> · <span className="mono">{workloadLabel(i)}</span> · first seen {age(i.first_seen_at)} ago · last seen {age(i.last_seen_at)} ago ·{' '}
            {plural(i.event_count, 'event')} from {plural(pods.size, 'pod')}
          </>
        }
        actions={
          (can_operate || canExcept) && (
            <div className="inline">
              {can_operate && i.state === 'open' && (
                <button type="button" className="btn pri" onClick={() => setAction('acknowledge')}>
                  Acknowledge
                </button>
              )}
              {can_operate && i.state !== 'resolved' && (
                <button type="button" className="btn" onClick={() => setAction('resolve')}>
                  Resolve with note
                </button>
              )}
              {canExcept && (
                <button type="button" className="btn" onClick={() => setExcepting(true)}>
                  Create exception
                </button>
              )}
            </div>
          )
        }
      />
      <div className="rt-detail">
        <div className="stack">
          {latest && (
            <section className="card" aria-labelledby="pt-t">
              <div className="card-head">
                <div>
                  <h2 id="pt-t">Process tree</h2>
                  <div className="desc">
                    The latest event{latest.pod ? <>, pod <span className="mono">{latest.pod}</span></> : ''}. Ancestors come from Falco. The parent’s command line is redacted like the process’s.
                  </div>
                </div>
              </div>
              <div className="card-body">
                <ProcessTree e={latest} />
              </div>
            </section>
          )}
          <section className="card" aria-labelledby="ev-t">
            <div className="card-head">
              <div>
                <h2 id="ev-t">Events</h2>
                <div className="desc">The latest 200. Each row may stand for identical events the agent collapsed within 60 s (Count).</div>
              </div>
            </div>
            <DataTable label="Events" what="events" rows={events} loading={false} columns={columns} rowKey={(e) => e.event_id} pageSize={25} initialSort={{ id: 'time', dir: 'desc' }} />
          </section>
          {latest && (
            <section className="card" aria-labelledby="inv-t">
              <div className="card-head">
                <div>
                  <h2 id="inv-t">Investigate</h2>
                  <div className="desc">Run these yourself with your own cluster access. Olympos runs none of them.</div>
                </div>
                <CopyButton text={investigate(i, latest.pod)} label="Copy" className="btn sm" />
              </div>
              <div className="card-body">
                <pre className="code">{investigate(i, latest.pod)}</pre>
              </div>
            </section>
          )}
          <section className="card" aria-labelledby="no-t">
            <div className="card-head">
              <h2 id="no-t">Notes</h2>
              {can_operate && (
                <button type="button" className="btn sm" onClick={() => setAction('notes')}>
                  Add note
                </button>
              )}
            </div>
            <div className="card-body stack-sm">
              {notes.length === 0 && <p className="muted small">No notes yet.</p>}
              {notes.map((n) => (
                <div key={n.id} className="note">
                  <div className="muted small">
                    {n.author || 'unknown'} · {dateTime(n.created_at)}
                  </div>
                  <div style={{ whiteSpace: 'pre-wrap' }}>{n.body}</div>
                </div>
              ))}
            </div>
          </section>
        </div>
        <aside className="stack">
          <section className="card" aria-labelledby="dt-t">
            <div className="card-head">
              <h2 id="dt-t">Details</h2>
            </div>
            <div className="card-body">
              <dl className="dl">
                <dt>Rule</dt>
                <dd>{i.rule}</dd>
                <dt>Priority</dt>
                <dd>
                  Falco {latest?.priority ?? '—'} → <SeverityBadge severity={i.severity} />
                </dd>
                {latest && latest.tags.length > 0 && (
                  <>
                    <dt>Tags</dt>
                    <dd>
                      {latest.tags.map((t) => (
                        <span key={t} className="chip">
                          {t}
                        </span>
                      ))}
                    </dd>
                  </>
                )}
                {latest?.container && (
                  <>
                    <dt>Container</dt>
                    <dd className="mono">{latest.container}</dd>
                  </>
                )}
                {latest?.image_digest && (
                  <>
                    <dt>Image</dt>
                    <dd className="mono" title={latest.image_digest}>
                      {shortDigest(latest.image_digest)}
                    </dd>
                  </>
                )}
                {latest?.process?.user && (
                  <>
                    <dt>User</dt>
                    <dd className="mono">
                      {latest.process.user} ({latest.process.uid ?? '?'})
                    </dd>
                  </>
                )}
                {latest &&
                  Object.entries(latest.fields ?? {})
                    .filter(([k]) => k !== 'evt.type')
                    .map(([k, v]) => (
                      <span key={k} style={{ display: 'contents' }}>
                        <dt className="mono">{k}</dt>
                        <dd className="mono">{v}</dd>
                      </span>
                    ))}
              </dl>
            </div>
          </section>
          <section className="card" aria-labelledby="hi-t">
            <div className="card-head">
              <h2 id="hi-t">History</h2>
            </div>
            <div className="card-body stack-sm small">
              <div>{dateTime(i.first_seen_at)} · opened</div>
              {i.acknowledged_at && (
                <div>
                  {dateTime(i.acknowledged_at)} · acknowledged by {i.acknowledged_by || 'unknown'}
                </div>
              )}
              {i.resolved_at && (
                <div>
                  {dateTime(i.resolved_at)} · {i.resolution === 'quiet' ? 'resolved after 24 h without events' : `resolved by ${i.resolved_by || 'unknown'}`}
                </div>
              )}
              {i.state !== 'resolved' && <div className="muted">An incident resolves by itself after 24 h without events.</div>}
            </div>
          </section>
        </aside>
      </div>
      {action && <ActionDialog incident={i} action={action} onClose={() => setAction(null)} />}
      {excepting && (
        <ExceptionDialog
          initial={{
            rule: i.rule,
            // This cluster only; widen it in the form.
            cluster_selector: `olympos.io/cluster=${i.cluster_name}`,
            namespace: i.namespace || '*',
            workload_kind: i.workload_kind,
            workload_name: i.workload_name,
            exe_path: '',
            reason: '',
            expires_at: null,
          }}
          onClose={() => setExcepting(false)}
        />
      )}
    </>
  );
}
