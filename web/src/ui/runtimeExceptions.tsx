// Runtime exceptions (docs/design/runtime-security.md › Exceptions): the
// table on the sensors page and the dialog to add or edit one, also opened
// from an incident with its fields filled in.
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../api/client';
import type { RuntimeException, RuntimeExceptionInput, RuntimeExceptionResult } from '../api/types';
import { useCan } from '../auth/me';
import { age, dateTime, plural, relDateTime, timeLeft } from '../lib/format';
import { DataTable, type Column } from './DataTable';
import { Badge, EmptyState, Field, FormError, Modal, aria, fieldError, useAction, useToast } from './kit';

export function useRuntimeExceptions() {
  return useQuery({
    queryKey: ['runtime', 'exceptions'],
    queryFn: () => api.get<{ exceptions: RuntimeException[] }>('/security/runtime/exceptions'),
  });
}

/** "env=prod · shop · Deployment web" */
export function appliesTo(x: Pick<RuntimeException, 'cluster_selector' | 'namespace' | 'workload_kind' | 'workload_name'>): { where: string; what: string } {
  const where = `${x.cluster_selector === 'all' ? 'all clusters' : x.cluster_selector} · ${x.namespace === '*' ? 'any namespace' : x.namespace}`;
  const what = x.workload_kind === '*' && x.workload_name === '*' ? 'any workload' : `${x.workload_kind === '*' ? 'any kind' : x.workload_kind} ${x.workload_name === '*' ? '(any name)' : x.workload_name}`;
  return { where, what };
}

const EXPIRY: { id: string; label: string; days: number | null }[] = [
  { id: '30', label: '30 days', days: 30 },
  { id: '90', label: '90 days (suggested)', days: 90 },
  { id: '180', label: '180 days', days: 180 },
  { id: '365', label: '365 days (the longest)', days: 365 },
  { id: 'never', label: 'Never', days: null },
];

export function ExceptionDialog({ initial, editing, onClose }: { initial: RuntimeExceptionInput; editing?: RuntimeException; onClose: () => void }) {
  const [x, setX] = useState<RuntimeExceptionInput>(initial);
  const [expiry, setExpiry] = useState(editing ? (editing.expires_at ? 'keep' : 'never') : '90');
  const [result, setResult] = useState<RuntimeExceptionResult | null>(null);
  const act = useAction<RuntimeExceptionResult>();
  const resolve = useAction<{ resolved: number }>();
  const qc = useQueryClient();
  const toast = useToast();
  const set = (k: keyof RuntimeExceptionInput) => (e: { target: { value: string } }) => setX((p) => ({ ...p, [k]: e.target.value }));
  const expiresAt = (): string | null => {
    if (expiry === 'keep') return editing?.expires_at ?? null;
    const opt = EXPIRY.find((o) => o.id === expiry);
    return opt?.days ? new Date(Date.now() + opt.days * 864e5).toISOString() : null;
  };
  const save = async () => {
    const body = { ...x, expires_at: expiresAt() };
    const res = await act.run(() => (editing ? api.put<RuntimeExceptionResult>(`/security/runtime/exceptions/${editing.id}`, body) : api.post<RuntimeExceptionResult>('/security/runtime/exceptions', body)));
    if (!res) return;
    await qc.invalidateQueries({ queryKey: ['runtime'] });
    if (!editing && res.covered_open > 0) {
      setResult(res);
      return;
    }
    toast(editing ? 'Exception saved' : 'Exception added');
    onClose();
  };
  const resolveCovered = async () => {
    if (!result) return;
    const res = await resolve.run(() => api.post<{ resolved: number }>(`/security/runtime/exceptions/${result.exception.id}/resolve-covered`));
    if (!res) return;
    await qc.invalidateQueries({ queryKey: ['runtime'] });
    toast(`${plural(res.resolved, 'incident')} resolved`);
    onClose();
  };
  const fe = (k: string) => fieldError(act.error, k);
  if (result) {
    return (
      <Modal open onClose={onClose} title="Exception added" eyebrow={result.exception.rule} size="narrow">
        <div className="dialog-body stack-sm">
          <p>
            New events that match open no incident. {plural(result.covered_open, 'open incident')} it covers {result.covered_open === 1 ? 'stays' : 'stay'} open until resolved.
          </p>
          <FormError error={resolve.error} />
        </div>
        <div className="dialog-foot">
          <button type="button" className="btn" onClick={onClose}>
            Keep them open
          </button>
          <button type="button" className="btn pri" disabled={resolve.pending} onClick={resolveCovered}>
            Resolve the {plural(result.covered_open, 'open incident')}
          </button>
        </div>
      </Modal>
    );
  }
  return (
    <Modal
      open
      onClose={onClose}
      closeOnBackdrop={false}
      eyebrow="Runtime detection"
      title={editing ? 'Edit exception' : 'Add exception'}
      description="A matching event opens no incident and sends no alert. Olympos keeps only the count. Every change is in the activity log."
    >
      <div className="dialog-body stack">
        <Field label="Falco rule" htmlFor="ex-rule" error={fe('rule')} hint="The rule name, exactly.">
          <input className="in mono" value={x.rule} onChange={set('rule')} {...aria('ex-rule', fe('rule'), true)} />
        </Field>
        <Field label="Clusters" htmlFor="ex-sel" error={fe('cluster_selector')} hint="all, or a label selector such as env=dev. It must lie inside your security-admin scope.">
          <input className="in mono" value={x.cluster_selector} onChange={set('cluster_selector')} {...aria('ex-sel', fe('cluster_selector'), true)} />
        </Field>
        <div className="grid-3" style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 12 }}>
          <Field label="Namespace" htmlFor="ex-ns" error={fe('namespace')} hint="* for any">
            <input className="in mono" value={x.namespace} onChange={set('namespace')} {...aria('ex-ns', fe('namespace'), true)} />
          </Field>
          <Field label="Workload kind" htmlFor="ex-kind" error={fe('workload_kind')} hint="* for any">
            <input className="in mono" value={x.workload_kind} onChange={set('workload_kind')} {...aria('ex-kind', fe('workload_kind'), true)} />
          </Field>
          <Field label="Workload name" htmlFor="ex-name" error={fe('workload_name')} hint="* for any">
            <input className="in mono" value={x.workload_name} onChange={set('workload_name')} {...aria('ex-name', fe('workload_name'), true)} />
          </Field>
        </div>
        <Field label="Process path (optional)" htmlFor="ex-exe" error={fe('exe_path')} hint="Only this program, e.g. /usr/bin/apt-get. Empty: any process.">
          <input className="in mono" value={x.exe_path} onChange={set('exe_path')} {...aria('ex-exe', fe('exe_path'), true)} />
        </Field>
        <Field label="Reason" htmlFor="ex-reason" error={fe('reason')} hint="Why this is expected. Shown next to the exception and in the activity log.">
          <textarea className="in" rows={3} value={x.reason} onChange={set('reason')} {...aria('ex-reason', fe('reason'), true)} />
        </Field>
        <Field label="Expires" htmlFor="ex-exp" error={fe('expires_at')}>
          <select className="in" style={{ width: 240 }} value={expiry} onChange={(e) => setExpiry(e.target.value)} {...aria('ex-exp', fe('expires_at'))}>
            {editing?.expires_at && <option value="keep">Keep: {dateTime(editing.expires_at)}</option>}
            {EXPIRY.map((o) => (
              <option key={o.id} value={o.id}>
                {o.label}
              </option>
            ))}
          </select>
        </Field>
        {!['rule', 'cluster_selector', 'namespace', 'workload_kind', 'workload_name', 'exe_path', 'reason', 'expires_at'].some((k) => fe(k)) && <FormError error={act.error} />}
      </div>
      <div className="dialog-foot">
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button type="button" className="btn pri" disabled={act.pending || !x.rule.trim() || !x.reason.trim()} onClick={save}>
          {editing ? 'Save' : 'Add exception'}
        </button>
      </div>
    </Modal>
  );
}

export const emptyException: RuntimeExceptionInput = { rule: '', cluster_selector: 'all', namespace: '*', workload_kind: '*', workload_name: '*', exe_path: '', reason: '', expires_at: null };

function DeleteDialog({ x, onClose }: { x: RuntimeException; onClose: () => void }) {
  const act = useAction<void>();
  const qc = useQueryClient();
  const toast = useToast();
  return (
    <Modal open onClose={onClose} size="narrow" danger title="Delete exception" eyebrow={x.rule} description="It stops matching at once: new events open incidents again. The record stays in the activity log.">
      <div className="dialog-body">
        <FormError error={act.error} />
      </div>
      <div className="dialog-foot">
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button
          type="button"
          className="btn danger"
          disabled={act.pending}
          onClick={async () => {
            let done = false;
            await act.run(async () => {
              await api.del(`/security/runtime/exceptions/${x.id}`);
              done = true;
            });
            if (!done) return;
            await qc.invalidateQueries({ queryKey: ['runtime'] });
            toast('Exception deleted');
            onClose();
          }}
        >
          Delete
        </button>
      </div>
    </Modal>
  );
}

export function ExceptionsCard() {
  const q = useRuntimeExceptions();
  const canEdit = useCan('runtime_exceptions');
  const [dialog, setDialog] = useState<{ kind: 'add' } | { kind: 'edit' | 'delete'; x: RuntimeException } | null>(null);
  const columns: Column<RuntimeException>[] = [
    { id: 'rule', header: 'Rule', sortValue: (x) => x.rule, className: (x) => (x.expired ? 'muted wrap' : 'wrap'), cell: (x) => x.rule },
    {
      id: 'applies',
      header: 'Applies to',
      sortValue: (x) => appliesTo(x).where,
      cell: (x) => (
        <>
          <div className="mono">{appliesTo(x).where}</div>
          <div className="muted small">
            {appliesTo(x).what}
            {x.exe_path && <> · <span className="mono">{x.exe_path}</span></>}
          </div>
        </>
      ),
    },
    {
      id: 'reason',
      header: 'Reason',
      className: 'wrap',
      sortValue: (x) => x.reason,
      searchText: (x) => `${x.rule} ${x.reason} ${x.cluster_selector} ${x.namespace} ${x.workload_name} ${x.created_by}`,
      cell: (x) => (
        <>
          <div className={x.expired ? 'muted' : undefined}>{x.reason}</div>
          <div className="muted small">
            {x.created_by || 'unknown'} · {age(x.created_at)} ago
          </div>
        </>
      ),
    },
    {
      id: 'expires',
      header: 'Expires',
      sortValue: (x) => x.expires_at ?? '9999',
      cell: (x) => (x.expired ? <Badge tone="mute">Expired {age(x.expires_at)} ago</Badge> : x.expires_at ? <span title={relDateTime(x.expires_at)}>{timeLeft(x.expires_at)}</span> : <Badge tone="mute">Never</Badge>),
    },
    {
      id: 'hits',
      header: 'Hits',
      align: 'num',
      sortValue: (x) => x.hits,
      defaultDir: 'desc',
      cell: (x) => (
        <>
          {x.hits.toLocaleString('en-US')}
          <div className="muted small">{x.last_hit_at ? `last ${age(x.last_hit_at)} ago` : 'never'}</div>
        </>
      ),
    },
    {
      id: 'actions',
      header: <span className="sr-only">Actions</span>,
      hidden: !canEdit,
      cell: (x) =>
        !x.expired && (
          <span className="inline">
            <button type="button" className="btn sm" onClick={() => setDialog({ kind: 'edit', x })}>
              Edit
            </button>
            <button type="button" className="btn sm" onClick={() => setDialog({ kind: 'delete', x })}>
              Delete
            </button>
          </span>
        ),
    },
  ];
  return (
    <section className="card" aria-labelledby="ex-t" id="exceptions">
      <div className="card-head">
        <div>
          <h2 id="ex-t">Exceptions</h2>
          <div className="desc">A matching event opens no incident and sends no alert. Olympos keeps only the count. security-admin and admin manage exceptions within their scope.</div>
        </div>
        {canEdit && (
          <button type="button" className="btn sm pri" onClick={() => setDialog({ kind: 'add' })}>
            Add exception
          </button>
        )}
      </div>
      <DataTable
        label="Exceptions"
        what="exceptions"
        rows={q.data?.exceptions}
        loading={q.isPending}
        error={q.isError ? q.error : undefined}
        onRetry={() => q.refetch()}
        columns={columns}
        rowKey={(x) => x.id}
        initialSort={{ id: 'hits', dir: 'desc' }}
        empty={<EmptyState title="No exceptions">Every event of every rule opens or joins an incident.</EmptyState>}
      />
      {dialog?.kind === 'add' && <ExceptionDialog initial={emptyException} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'edit' && <ExceptionDialog initial={dialog.x} editing={dialog.x} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'delete' && <DeleteDialog x={dialog.x} onClose={() => setDialog(null)} />}
    </section>
  );
}
