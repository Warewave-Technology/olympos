// Settings › Restore runners (docs/design/restore-tests.html, docs/design/restore-tests.md): the VMs with Docker that run
// a throwaway server for each restore test, and the images they may run (pinned by digest). Admins only. The install
// command is shown once, in the dialog that created it; closing the dialog drops it.
import { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ItemList, RestoreRunner, RunnerImage, RunnerImageInput, RunnerInstall } from '../../api/types';
import { useCan } from '../../auth/me';
import { ago, dateTime } from '../../lib/format';
import { tokenCountdown } from '../../ui/InstallProbeDialog';
import { Badge, CopyButton, EmptyState, Field, ForbiddenState, FormError, Modal, TypeToConfirm, aria, fieldError, useNow, useToast } from '../../ui/kit';
import { DataTable } from '../../ui/DataTable';
import { docUrl } from '../../ui/DocLinks';
import { Select } from '../../ui/Select';
import { restoreTestsPath } from '../../ui/restoreTest';
import { SpaLink } from '../../ui/SpaLink';
import { SettingsLayout } from './SettingsLayout';

const NAME_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const GiB = 1024 ** 3;
const gib = (n: number | null) => (n == null ? '—' : `${Math.round((n / GiB) * 10) / 10} GiB`);
const runnersKey = ['restore-runners'] as const;
const imagesKey = ['restore-runners', 'images'] as const;
const ENGINES = [
  { value: 'postgresql', label: 'PostgreSQL' },
  { value: 'clickhouse', label: 'ClickHouse' },
];

/** The isolation prerequisites an online runner reports (docker_userns, quota_ok): the runner refuses to start a server without them. */
const PREREQS: { ok: (r: RestoreRunner) => boolean; text: string; doc: string }[] = [
  { ok: (r) => r.docker_userns, text: 'Docker without userns-remap', doc: 'docs/install-runner.md#user-namespace-remapping' },
  { ok: (r) => r.quota_ok, text: 'disk quota not working', doc: 'docs/install-runner.md#the-docker-data-root-on-xfs-with-pquota' },
];

function PrereqWarnings({ r }: { r: RestoreRunner }) {
  const missing = PREREQS.filter((p) => !p.ok(r));
  if (r.status !== 'online' || missing.length === 0) return null;
  return (
    <div className="inline-sm" style={{ flexWrap: 'wrap', marginTop: 4 }}>
      {missing.map((p) => (
        <a key={p.doc} href={docUrl(p.doc)} target="_blank" rel="noreferrer">
          <Badge tone="warn" title="The runner refuses to start a restore server until this is fixed. Opens the install guide.">
            {p.text}
          </Badge>
        </a>
      ))}
    </div>
  );
}

function StatusCell({ r, now }: { r: RestoreRunner; now: number }) {
  switch (r.status) {
    case 'online':
      return (
        <>
          <Badge tone="ok">Online</Badge>
          <div className="muted small">
            seen {ago(r.last_seen_at, now)}
            {r.last_peer ? ` · from ${r.last_peer}` : ''}
          </div>
          <PrereqWarnings r={r} />
        </>
      );
    case 'offline':
      return (
        <>
          <Badge tone="crit">Offline</Badge>
          <div className="muted small">{r.last_seen_at ? `last seen ${ago(r.last_seen_at, now)}` : 'never connected'}</div>
        </>
      );
    case 'pending':
      return (
        <>
          <Badge tone="warn">Pending</Badge>
          <div className="muted small">{r.token_expires_at ? tokenCountdown(r.token_expires_at, now).text.replace(' · single use', '').replace('Token expires in', 'install token expires in') : 'waiting for the runner'}</div>
        </>
      );
    default:
      return <Badge tone="mute">Revoked</Badge>;
  }
}

export function RestoreRunnersPage() {
  const admin = useCan('admin_global');
  const [adding, setAdding] = useState(false);
  return (
    <SettingsLayout
      current="runners"
      sub="Restore runners · VMs that run the throwaway servers of restore tests"
      actions={
        admin && (
          <button type="button" className="btn pri" onClick={() => setAdding(true)}>
            Add runner
          </button>
        )
      }
    >
      {!admin ? (
        <ForbiddenState what="Settings › Restore runners (admin with scope all)" />
      ) : (
        <>
          <RunnersCard />
          <ImagesCard />
          {adding && <RunnerDialog onClose={() => setAdding(false)} />}
        </>
      )}
    </SettingsLayout>
  );
}

function RunnersCard() {
  const now = useNow(30_000);
  const q = useQuery({ queryKey: runnersKey, queryFn: () => api.get<ItemList<RestoreRunner>>('/restore-runners'), refetchInterval: 15_000 });
  const [installing, setInstalling] = useState<RestoreRunner | null>(null);
  const [revoking, setRevoking] = useState<RestoreRunner | null>(null);
  const [deleting, setDeleting] = useState<RestoreRunner | null>(null);
  return (
    <section className="card" aria-label="Restore runners">
      <div className="card-head">
        <h2>Restore runners</h2>
        <span className="muted small">VMs with Docker next to the Olympos server. Each restore test runs a throwaway server on one of them, then removes it.</span>
      </div>
      <DataTable
        label="Restore runners"
        what="restore runners"
        rows={q.data?.items}
        loading={q.isPending}
        error={q.isError ? q.error : undefined}
        onRetry={() => q.refetch()}
        rowKey={(r) => r.id}
        pageSize={false}
        initialSort={{ id: 'name', dir: 'asc' }}
        empty={
          <EmptyState title="No restore runners yet">
            A restore runner is a Linux VM with Docker, next to the Olympos server and used for nothing else. It holds production data while a test runs and runs what a backup contains, so give it an encrypted data disk with room for your largest backup, and let it reach only the Olympos gateway, the ingest endpoint and your image registry. Backup jobs with Test restores turned on fail their tests until a runner is online.
          </EmptyState>
        }
        columns={[
          {
            id: 'name',
            header: 'Runner',
            sortValue: (r) => r.name,
            cell: (r) => (
              <>
                <span className="mono">{r.name}</span>
                {r.arch && <div className="muted small">{r.arch}</div>}
              </>
            ),
          },
          { id: 'status', header: 'Status', className: 'wrap', sortValue: (r) => r.status, cell: (r) => <StatusCell r={r} now={now} /> },
          {
            id: 'version',
            header: 'Version',
            sortValue: (r) => r.version || null,
            cell: (r) => (
              <>
                <span className="mono">{r.version || '—'}</span>
                {r.docker_version && <div className="muted small">{`Docker ${r.docker_version}`}</div>}
              </>
            ),
          },
          {
            id: 'resources',
            header: 'Resources',
            sortValue: (r) => r.cpus,
            cell: (r) =>
              r.cpus == null && r.memory_bytes == null ? (
                '—'
              ) : (
                <>
                  {`${r.cpus ?? '—'} CPUs · ${gib(r.memory_bytes)}`}
                  {r.status === 'online' && <div className="muted small">{`${gib(r.free_disk_bytes)} free disk`}</div>}
                </>
              ),
          },
          {
            id: 'running',
            header: 'Running',
            cell: (r) => (
              <>
                {r.running > 0 ? r.running : '—'}
                {r.pending_cleanups.length > 0 && (
                  <div>
                    <Badge tone="crit" title="The data of these tests is still on the VM">{`Cleanup pending · ${r.pending_cleanups.length}`}</Badge>
                    <ul className="muted small" style={{ listStyle: 'none', margin: '4px 0 0', padding: 0 }}>
                      {r.pending_cleanups.map((c) => (
                        <li key={c.run_id}>
                          <SpaLink href={restoreTestsPath(c.job_id, c.run_id)}>{`${c.target_service}, test of ${dateTime(c.scheduled_for ?? c.created_at)}`}</SpaLink>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </>
            ),
          },
          {
            id: 'actions',
            header: 'Actions',
            srOnlyHeader: true,
            align: 'actions',
            cell: (r) => (
              <>
                {r.status === 'pending' && (
                  <button type="button" className="btn sm" onClick={() => setInstalling(r)} aria-label={`New install command for ${r.name}`}>
                    New install command
                  </button>
                )}
                {r.status !== 'revoked' ? (
                  <button type="button" className="btn sm danger" onClick={() => setRevoking(r)} aria-label={`Revoke ${r.name}`}>
                    Revoke
                  </button>
                ) : (
                  <button type="button" className="btn sm danger" onClick={() => setDeleting(r)} aria-label={`Delete ${r.name}`}>
                    Delete
                  </button>
                )}
              </>
            ),
          },
        ]}
      />
      <div className="card-spacer" />
      {installing && <RunnerDialog existing={installing} onClose={() => setInstalling(null)} />}
      {revoking && <RevokeDialog r={revoking} onClose={() => setRevoking(null)} />}
      {deleting && <DeleteDialog r={deleting} onClose={() => setDeleting(null)} />}
    </section>
  );
}

/** Add runner (a name, then the one-time command) and, with `existing`, a new command for a pending runner. */
function RunnerDialog({ existing, onClose: close }: { existing?: RestoreRunner; onClose: () => void }) {
  const qc = useQueryClient();
  const now = useNow(1000);
  const [name, setName] = useState(existing?.name ?? '');
  const [localErr, setLocalErr] = useState<string | undefined>();
  const [install, setInstall] = useState<RunnerInstall | null>(null);
  const nameRef = useRef<HTMLInputElement>(null);
  const done = (r: RunnerInstall) => {
    setInstall(r);
    void qc.invalidateQueries({ queryKey: runnersKey });
  };
  const create = useMutation({ mutationFn: (n: string) => api.post<RunnerInstall>('/restore-runners', { name: n }), onSuccess: done, gcTime: 0 });
  const reissue = useMutation({ mutationFn: (id: string) => api.post<RunnerInstall>(`/restore-runners/${id}/token`), onSuccess: done, gcTime: 0 });
  // The command holds a one-time token: the mutation results go with the dialog (gcTime 0 drops them on unmount).
  const onClose = () => {
    create.reset();
    reissue.reset();
    setInstall(null);
    close();
  };
  const err = create.error ?? reissue.error;
  const nameErr = localErr ?? fieldError(err, 'name');
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (existing) return reissue.mutate(existing.id);
    if (!NAME_RE.test(name)) return setLocalErr('Use lowercase letters, digits and dashes (max 63), starting and ending with a letter or digit.');
    setLocalErr(undefined);
    create.mutate(name);
  };
  const cd = install ? tokenCountdown(install.expires_at, now) : null;
  const pending = create.isPending || reissue.isPending;

  return (
    <Modal
      open
      onClose={onClose}
      size="wide"
      eyebrow="Restore runner"
      title={existing ? `Install command for ${existing.name}` : 'Add a restore runner'}
      description="The runner holds production data while a test runs. Use a VM that runs nothing else, with Docker in userns-remap mode: Docker access is root on that VM. Every test's server and data are removed after the test."
      initialFocus={install || existing ? undefined : nameRef}
    >
      <form onSubmit={submit} className="stack-sm" style={{ gap: 18 }} noValidate>
        <Field label="Name" htmlFor="rr-name" error={nameErr} hint="Lowercase letters, digits and dashes, for example runner-weu-1.">
          <input ref={nameRef} className="in mono" {...aria('rr-name', nameErr)} value={name} onChange={(e) => setName(e.target.value.trim())} placeholder="runner-weu-1" readOnly={!!install || !!existing} autoComplete="off" spellCheck={false} required />
        </Field>
        <FormError error={err && !nameErr ? err : null} />
        {install && cd && (
          <div>
            <div className="spread" style={{ marginBottom: 6 }}>
              <span className="lbl" style={{ margin: 0 }}>
                On the VM (Docker Engine installed), as root
              </span>
              <CopyButton text={install.command} label="Copy" className="btn sm" />
            </div>
            <pre className="code scroll" aria-label="Install command" tabIndex={0}>
              {install.command}
            </pre>
            <div className="field-hint">
              The runner refuses a server whose CA does not match. The token is read from standard input, works once and {cd.expired ? 'has expired' : 'expires in an hour'}. {cd.text}. The runner appears here as Online when it connects.
            </div>
          </div>
        )}
        <div className="end">
          {install ? (
            <button type="button" className="btn pri" onClick={onClose}>
              Done
            </button>
          ) : (
            <>
              <button type="button" className="btn" onClick={onClose}>
                Cancel
              </button>
              <button type="submit" className="btn pri" disabled={pending}>
                Get install command
              </button>
            </>
          )}
        </div>
      </form>
    </Modal>
  );
}

function RevokeDialog({ r, onClose }: { r: RestoreRunner; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [text, setText] = useState('');
  const revoke = useMutation({
    mutationFn: () => api.post(`/restore-runners/${r.id}/revoke`),
    onSuccess: () => {
      toast(`${r.name} revoked. Its certificate is denied and its stream was dropped.`);
      void qc.invalidateQueries({ queryKey: runnersKey });
      onClose();
    },
  });
  const left = r.pending_cleanups;
  return (
    <Modal open onClose={onClose} danger eyebrow="Irreversible" eyebrowTone="crit" title={`Revoke ${r.name}?`} description="The runner's certificate is denied and its stream is dropped. Tests that run on it stop, and it takes no new ones.">
      <form
        className="stack-sm"
        style={{ gap: 18 }}
        onSubmit={(e) => {
          e.preventDefault();
          if (text === r.name) revoke.mutate();
        }}
      >
        {left.length > 0 && (
          <div className="note warn" role="alert">
            <b>The data of {left.length === 1 ? 'a test stays' : `${left.length} tests stays`} on the VM</b> until someone wipes it: a revoked runner can no longer be told to remove it.
            <ul className="small" style={{ margin: '6px 0 0', paddingLeft: 18 }}>
              {left.map((c) => (
                <li key={c.run_id}>
                  <SpaLink href={restoreTestsPath(c.job_id, c.run_id)}>{`${c.target_service}, test of ${dateTime(c.scheduled_for ?? c.created_at)}`}</SpaLink>
                </li>
              ))}
            </ul>
          </div>
        )}
        <TypeToConfirm id="rr-revoke-confirm" expected={r.name} value={text} onChange={setText} />
        <FormError error={revoke.error} />
        <div className="end">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn danger" disabled={text !== r.name || revoke.isPending}>
            Revoke runner
          </button>
        </div>
      </form>
    </Modal>
  );
}

function DeleteDialog({ r, onClose }: { r: RestoreRunner; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const del = useMutation({
    mutationFn: () => api.del(`/restore-runners/${r.id}`),
    onSuccess: () => {
      toast(`${r.name} deleted.`);
      void qc.invalidateQueries({ queryKey: runnersKey });
      onClose();
    },
  });
  return (
    <Modal open onClose={onClose} danger eyebrow="Revoked runner" title={`Delete ${r.name}?`} description="Removes the runner from this list. Its past tests keep their history.">
      <div className="stack-sm" style={{ gap: 18 }}>
        <FormError error={del.error} />
        <div className="end">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn danger" onClick={() => del.mutate()} disabled={del.isPending}>
            Delete runner
          </button>
        </div>
      </div>
    </Modal>
  );
}

function ImagesCard() {
  const qc = useQueryClient();
  const toast = useToast();
  const [adding, setAdding] = useState(false);
  const q = useQuery({ queryKey: imagesKey, queryFn: () => api.get<ItemList<RunnerImage>>('/restore-runners/images') });
  const remove = useMutation({
    mutationFn: (im: RunnerImage) => api.del(`/restore-runners/images/${im.id}`),
    onSuccess: () => {
      toast('Image removed.');
      void qc.invalidateQueries({ queryKey: imagesKey });
    },
  });
  return (
    <section className="card" aria-label="Images">
      <div className="card-head">
        <h2>Images</h2>
        <span className="inline">
          <span className="muted small">Pinned by digest. A test uses the backup's version line: its server's, or a newer pg_dump's.</span>
          <button type="button" className="btn sm" onClick={() => setAdding(true)}>
            Approve image
          </button>
        </span>
      </div>
      <DataTable
        label="Images"
        what="images"
        rows={q.data?.items}
        loading={q.isPending}
        error={q.isError ? q.error : undefined}
        onRetry={() => q.refetch()}
        rowKey={(i) => i.id ?? `${i.engine}-${i.line}-${i.image}`}
        pageSize={false}
        columns={[
          { id: 'engine', header: 'Engine', sortValue: (i) => i.engine, cell: (i) => ENGINES.find((e) => e.value === i.engine)?.label ?? i.engine },
          { id: 'line', header: 'Line', className: 'mono', sortValue: (i) => i.line, cell: (i) => i.line },
          { id: 'image', header: 'Image', className: 'mono wrap break', cell: (i) => i.image },
          { id: 'label', header: 'Label', className: 'wrap', cell: (i) => i.label || <span className="muted">—</span> },
          { id: 'source', header: 'Source', cell: (i) => (i.source === 'olympos' ? 'Olympos' : 'Admin') },
          {
            id: 'actions',
            header: 'Actions',
            srOnlyHeader: true,
            align: 'actions',
            cell: (i) =>
              i.id ? (
                <button type="button" className="btn sm danger" onClick={() => remove.mutate(i)} aria-label={`Remove ${i.image}`}>
                  Remove
                </button>
              ) : null,
          },
        ]}
      />
      <div className="card-spacer" />
      {adding && <ApproveImageDialog onClose={() => setAdding(false)} />}
    </section>
  );
}

function ApproveImageDialog({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [f, setF] = useState<RunnerImageInput>({ engine: 'postgresql', line: '', image: '', label: '' });
  const set = (p: Partial<RunnerImageInput>) => setF((x) => ({ ...x, ...p }));
  const approve = useMutation({
    mutationFn: (b: RunnerImageInput) => api.post<RunnerImage>('/restore-runners/images', b),
    onSuccess: () => {
      toast('Image approved.');
      void qc.invalidateQueries({ queryKey: imagesKey });
      onClose();
    },
  });
  const e = approve.error;
  const firstRef = useRef<HTMLInputElement>(null);
  useEffect(() => firstRef.current?.focus(), []);
  return (
    <Modal open onClose={onClose} eyebrow="Images" title="Approve an image" description="A restore test may run this image for servers of the line. It is pulled by digest and never by tag.">
      <form
        className="stack-sm"
        style={{ gap: 18 }}
        noValidate
        onSubmit={(ev) => {
          ev.preventDefault();
          approve.mutate({ ...f, line: f.line.trim(), image: f.image.trim(), label: f.label.trim() });
        }}
      >
        <div className="grid-2">
          <Field label="Engine" htmlFor="ri-engine" error={fieldError(e, 'engine')}>
            <Select id="ri-engine" value={f.engine} onChange={(v) => set({ engine: v })} options={ENGINES} />
          </Field>
          <Field label="Line" htmlFor="ri-line" error={fieldError(e, 'line')} hint="PostgreSQL: the major version, for example 16. ClickHouse: the release line, for example 25.8.">
            <input ref={firstRef} className="in mono" {...aria('ri-line', fieldError(e, 'line'), true)} value={f.line} onChange={(ev) => set({ line: ev.target.value })} placeholder={f.engine === 'clickhouse' ? '25.8' : '16'} autoComplete="off" />
          </Field>
        </div>
        <Field label="Image" htmlFor="ri-image" error={fieldError(e, 'image')} hint="<repository>@sha256:<64 hex digits>">
          <input className="in mono" {...aria('ri-image', fieldError(e, 'image'), true)} value={f.image} onChange={(ev) => set({ image: ev.target.value })} placeholder="registry.contoso.com/pg16-postgis@sha256:…" autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Label" htmlFor="ri-label" error={fieldError(e, 'label')} hint="Shown next to the image, for example PostGIS 3.5.">
          <input className="in" {...aria('ri-label', fieldError(e, 'label'))} value={f.label} onChange={(ev) => set({ label: ev.target.value })} autoComplete="off" />
        </Field>
        <FormError error={e} />
        <div className="end">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn pri" disabled={approve.isPending}>
            Approve
          </button>
        </div>
      </form>
    </Modal>
  );
}
