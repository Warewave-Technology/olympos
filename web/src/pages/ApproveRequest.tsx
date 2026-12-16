// One change request (docs/design/vaults-v2-approve.html), the page notifications and the vault screens link to:
// Approvals / CR-…, the title with the state and the expiry, the target strip, who asked and why, what will be written
// (the fingerprints of GET /change-requests/{id}, then the keys it leaves alone, from the secret's detail), the comment,
// Reject and Approve and write to <environment>, and the side panel Checked now. A request the viewer cannot decide
// shows its state and the server's reason (approve_disabled_reason) instead of the buttons.
import { useId, useState, type ReactNode } from 'react';
import { Link } from '@tanstack/react-router';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, api } from '../api/client';
import type { ChangeRequest, SecretDetail } from '../api/types';
import { useMe } from '../auth/me';
import { isSelf } from '../auth/permissions';
import { dateTime, personName, plural } from '../lib/format';
import { approveRoute } from '../router';
import { EnvBadge, envTone } from '../ui/EnvBadge';
import { CheckIcon } from '../ui/icons';
import { Badge, EmptyState, ErrorState, Field, FormError, Loading, aria, fieldError, useNow } from '../ui/kit';
import { RefreshControl, type RefreshKeys } from '../ui/RefreshControl';
import { CrStatusBadge, crLabel } from '../ui/status';
import { providerName } from '../ui/vault';
import { secretOf } from './vaults/RequestsTab';
import { DiffTable, type DiffItem } from './vaults/ReviewStep';
import { refusalMessage, refusalOf } from './vaults/refusals';
import { secretKey } from './vaults/SecretPage';

const crKey = (id: string) => ['change-requests', id] as const;
/** What Refresh re-reads on a change request: the request and the secret it changes. */
export const approveRefreshKeys = (crId: string, vaultId: string) => [crKey(crId), ['vaults', vaultId]] as const satisfies RefreshKeys;

export function ApproveRequestPage() {
  const { crId } = approveRoute.useParams();
  const q = useQuery({
    queryKey: crKey(crId),
    queryFn: () => api.get<ChangeRequest>(`/change-requests/${encodeURIComponent(crId)}`),
    // 'applying' is settled within minutes (outcome recorded or reconciled)
    refetchInterval: (query) => (query.state.data?.status === 'applying' ? 15_000 : false),
  });
  if (q.isPending)
    return (
      <>
        <Crumbs label={`CR-${crId.slice(0, 8)}`} />
        <Loading label="Loading the change request…" />
      </>
    );
  // a failed background refetch keeps the page, and a typed comment, on the data it has
  if (q.isError && !q.data) {
    const missing = q.error instanceof ApiError && q.error.status === 404;
    return (
      <>
        <Crumbs label={`CR-${crId.slice(0, 8)}`} />
        <section className="card">
          {missing ? (
            <EmptyState title="This request is not in Olympos">
              It may be outside your access, or the link is wrong. <Link to="/approvals">Back to Approvals</Link>
            </EmptyState>
          ) : (
            <ErrorState what="this change request" error={q.error} onRetry={() => void q.refetch()} />
          )}
        </section>
      </>
    );
  }
  // a request of its own: no comment or answer carries over from another request
  return <Request key={q.data!.id} cr={q.data!} />;
}

function Crumbs({ label }: { label: string }) {
  return (
    <nav aria-label="Breadcrumb" className="crumbs">
      <Link to="/approvals">Approvals</Link> /{' '}
      <b className="mono" style={{ color: 'var(--fg)', fontWeight: 500 }}>
        {label}
      </b>
    </nav>
  );
}

const WORDS = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten'];

/** "expires in 71 h 58 min". */
function expiresIn(iso: string, now: number): string {
  const min = Math.floor((Date.parse(iso) - now) / 60_000);
  if (min <= 0) return 'expires now';
  const h = Math.floor(min / 60);
  return `expires in ${h > 0 ? `${h} h ` : ''}${min % 60} min`;
}

/** The environment the primary button names: its label lower-cased, production for No env (treated as production). */
function envWord(cr: ChangeRequest): string {
  return cr.environment.label === 'No env' ? 'production' : cr.environment.label.toLowerCase();
}

function Request({ cr }: { cr: ChangeRequest }) {
  const me = useMe();
  const qc = useQueryClient();
  const now = useNow(30_000);
  const commentId = useId();
  const [comment, setComment] = useState('');
  const [commentErr, setCommentErr] = useState<string | undefined>();

  const destroy = cr.items.some((i) => i.op === 'destroy_history');
  const mount = cr.mount || cr.items[0]?.mount || '';
  const path = cr.path || (new Set(cr.items.map((i) => i.path)).size === 1 ? (cr.items[0]?.path ?? '') : '');
  const where = path ? `${mount}${path}` : secretOf(cr);
  const base = cr.items[0]?.base_version ?? 0;
  const secretQ = useQuery({
    queryKey: secretKey(cr.vault.id, mount, path),
    queryFn: () => api.get<SecretDetail>(`/vaults/${encodeURIComponent(cr.vault.id)}/secrets/${path.split('/').map(encodeURIComponent).join('/')}`, { mount }),
    enabled: !!path && !destroy,
    retry: false,
  });

  const pending = cr.status === 'pending';
  const maker = isSelf(me, cr.maker);
  const decides = pending && cr.can_approve;

  // the answer is the request as it is now: the lists and the secret refetch, this page takes it as it is
  const settled = (next: ChangeRequest) => {
    setComment('');
    setCommentErr(undefined);
    qc.setQueryData(crKey(cr.id), next);
    void qc.invalidateQueries({ queryKey: ['change-requests'], predicate: (q) => q.queryKey[1] !== cr.id });
    void qc.invalidateQueries({ queryKey: ['vaults', cr.vault.id] });
  };
  // a refused decision may mean the request changed meanwhile (decided, expired)
  const refused = () => void qc.invalidateQueries({ queryKey: crKey(cr.id) });
  const approve = useMutation({ mutationFn: () => api.post<ChangeRequest>(`/change-requests/${encodeURIComponent(cr.id)}/approve`, { comment }), onSuccess: settled, onError: refused });
  const reject = useMutation({ mutationFn: () => api.post<ChangeRequest>(`/change-requests/${encodeURIComponent(cr.id)}/reject`, { comment }), onSuccess: settled, onError: refused });
  const withdraw = useMutation({ mutationFn: () => api.post<ChangeRequest>(`/change-requests/${encodeURIComponent(cr.id)}/cancel`), onSuccess: settled, onError: refused });
  const busy = approve.isPending || reject.isPending || withdraw.isPending;
  const error = approve.error ?? reject.error ?? withdraw.error;
  const commentError = commentErr ?? fieldError(reject.error, 'comment');

  const keys = cr.items.filter((i) => i.op !== 'destroy_history');
  const title = destroy ? `Destroy ${plural(cr.items.flatMap((i) => i.versions).length, 'old version')} of ${where}` : `Change ${plural(keys.length, 'key')} in ${where}`;
  const items: DiffItem[] = cr.items.map((i) => ({
    key: i.op === 'destroy_history' ? i.versions.map((v) => `v${v}`).join(', ') : (i.key ?? ''),
    op: i.op,
    fingerprint: i.fingerprint,
  }));
  const touched = new Set(keys.filter((i) => i.op !== 'create').map((i) => i.key));
  const unchanged = secretQ.data ? secretQ.data.keys.filter((k) => !touched.has(k)).length : 0;
  const diffTitle = pending ? 'What will be written' : 'Requested changes';
  const vaultWhere = `${cr.vault.cluster_name} › ${cr.vault.name.split('/').join(' › ')}`;
  const reason = cr.approve_disabled_reason;
  // the API sends a new value's fingerprint only to the maker and the approvers, while the request is open
  const withheld = keys.some((i) => (i.op === 'create' || i.op === 'replace') && !i.fingerprint);

  return (
    <>
      <div className="vault-head">
        <Crumbs label={crLabel(cr)} />
        <header className="spread">
          <div className="inline">
            <h1 style={{ fontSize: 24, fontWeight: 600 }}>{title}</h1>
            {decides ? <Badge tone="warn">Waiting for you</Badge> : <CrStatusBadge cr={cr} />}
          </div>
          <div className="inline">
            <RefreshControl queryKeys={approveRefreshKeys(cr.id, cr.vault.id)} pageId="approval" />
            {pending && <span className="muted small">{expiresIn(cr.expires_at, now)}</span>}
            {cr.can_cancel && (
              <button type="button" className="btn danger" disabled={busy} onClick={() => withdraw.mutate()}>
                {withdraw.isPending ? 'Withdrawing…' : 'Withdraw'}
              </button>
            )}
          </div>
        </header>
      </div>

      <div className={`target tone-${envTone(cr.environment)}`}>
        <EnvBadge environment={cr.environment} />
        <span className="mono">{vaultWhere}</span>
        <Badge tone="mute">
          {providerName(cr.vault.provider)}
          {cr.vault.version ? ` ${cr.vault.version}` : ''}
        </Badge>
        <span className="path">{where}</span>
        {!destroy &&
          (base === 0 ? (
            <span className="muted small">new secret</span>
          ) : (
            <span className="muted small">
              based on <b className="mono strong">v{base}</b>
            </span>
          ))}
      </div>

      <div className="review">
        <div className="review-main">
          <section className="card pad">
            <dl className="dl">
              <dt>Requested by</dt>
              <dd>
                {cr.maker.display_name || personName(cr.maker)} {cr.maker.upn && <span className="mono muted">{cr.maker.upn}</span>} · {dateTime(cr.created_at)}
              </dd>
              <dt>Why</dt>
              <dd>{cr.justification || <span className="muted">—</span>}</dd>
              {cr.checker && (
                <>
                  <dt>Decided by</dt>
                  <dd>
                    {cr.checker.display_name || personName(cr.checker)} {cr.checker.upn && <span className="mono muted">{cr.checker.upn}</span>}
                    {cr.decided_at ? ` · ${dateTime(cr.decided_at)}` : ''}
                  </dd>
                </>
              )}
              {cr.decision_comment && (
                <>
                  <dt>Comment</dt>
                  <dd>{cr.decision_comment}</dd>
                </>
              )}
            </dl>
          </section>

          <section className="card">
            <div className="review-head">
              <h2>{diffTitle}</h2>
            </div>
            <DiffTable items={items} unchanged={unchanged} label={diffTitle} />
            {pending && <div className="muted review-foot">{destroy ? 'Approving permanently destroys these versions, with every key stored in them. It cannot be undone.' : writesText(keys.length, base)}</div>}
            {withheld && <div className="muted review-foot">Fingerprints are shown to the maker and the approvers while the request is open.</div>}
          </section>

          {cr.status === 'failed' && (
            <div className="note crit" role="alert">
              <b>{cr.failure || 'Applying failed; nothing was written.'}</b>
            </div>
          )}
          {cr.status === 'applying' && <div className="note warn">Olympos is still confirming the write with the vault; this page updates when it is settled.</div>}

          {decides ? (
            <section className="card pad review-send">
              <Field
                label={
                  <>
                    Comment <span className="muted">· required to reject</span>
                  </>
                }
                htmlFor={commentId}
                error={commentError}
              >
                <textarea
                  className="in review-why"
                  rows={2}
                  {...aria(commentId, commentError)}
                  value={comment}
                  onChange={(e) => {
                    setComment(e.target.value);
                    setCommentErr(undefined);
                  }}
                  placeholder="Optional note for the audit trail"
                />
              </Field>
              {error != null && !fieldError(error, 'comment') && <DecisionError error={error} />}
              <div className="end">
                <button
                  type="button"
                  className="btn danger"
                  disabled={busy}
                  onClick={() => {
                    if (!comment.trim()) {
                      setCommentErr('Explain why you reject the request.');
                      return;
                    }
                    reject.mutate();
                  }}
                >
                  {reject.isPending ? 'Rejecting…' : 'Reject'}
                </button>
                <button type="button" className="btn pri" disabled={busy} onClick={() => approve.mutate()}>
                  {approve.isPending ? 'Writing…' : `Approve and write to ${envWord(cr)}`}
                </button>
              </div>
            </section>
          ) : (
            <>
              {/* while pending, Checked now says why (once); after, this note does */}
              {reason && !pending && (
                <div className="note" role="status">
                  {reason}
                </div>
              )}
              {error != null && <DecisionError error={error} />}
            </>
          )}
        </div>

        {pending && (
          <aside className="card review-checks" aria-labelledby={`${commentId}-checks`}>
            <h2 id={`${commentId}-checks`}>Checked now</h2>
            {!destroy && path && <VersionCheck base={base} q={secretQ} />}
            {maker ? <Ck tone="crit" title="You opened this request" /> : <Ck tone="ok" title="You did not open this request" />}
            {!maker && (cr.can_approve ? <Ck tone="ok" title={`You are vault-approver on ${cr.vault.cluster_name}`} /> : <Ck tone="crit" title={reason || `You are not vault-approver on ${cr.vault.cluster_name}`} />)}
            {keys
              .filter((i) => i.op === 'delete')
              .map((i) => (
                <Ck
                  key={`del ${i.key}`}
                  tone="warn"
                  title={
                    <>
                      Removing <span className="mono">{i.key}</span>
                    </>
                  }
                  detail={`Apps that still read this key will break. v${i.base_version} keeps it, so rolling back is one more request.`}
                />
              ))}
            {(cr.reuse_warnings ?? []).map((w) => (
              <Ck key={`reuse ${w.key}`} tone="warn" title={`The new value of ${w.key} equals a value written in v${w.version}`} detail="Do not quote the version to the maker." />
            ))}
          </aside>
        )}
      </div>
    </>
  );
}

/** "Approving writes all three as one new version (v8), only if the secret is still at v7. …" */
function writesText(n: number, base: number): string {
  const what = n === 1 ? 'Approving writes it' : n === 2 ? 'Approving writes both' : `Approving writes all ${WORDS[n] ?? n}`;
  if (base === 0) return `${what} as the first version (v1), only if the secret still does not exist. If it was created meanwhile, nothing is written and the request closes.`;
  return `${what} as one new version (v${base + 1}), only if the secret is still at v${base}. If it changed, nothing is written and the request closes.`;
}

/** The secret's version in Olympos's index of the vault against the request's base. Approving reads Vault itself. */
function VersionCheck({ base, q }: { base: number; q: { isPending: boolean; error: unknown; data?: SecretDetail } }) {
  if (q.isPending) return <Ck tone="pending" title="Reading the secret's version…" />;
  const missing = q.error instanceof ApiError && q.error.status === 404;
  if (q.error != null && !missing) return <Ck tone="crit" title="The secret's current version could not be read" detail="Approving still checks it first: if it moved, nothing is written." />;
  const current = missing ? 0 : (q.data?.current_version ?? 0);
  if (current === base)
    return (
      <Ck
        tone="ok"
        title={base === 0 ? 'Secret does not exist yet' : `Secret is still at v${base}`}
        detail="As Olympos last read the vault. Approving reads Vault first: if the secret changed since, nothing is written."
      />
    );
  return (
    <Ck
      tone="crit"
      title={current === 0 ? 'Secret no longer exists' : `Secret is now at v${current}`}
      detail={`It was at v${base} when the request was opened. Approving writes nothing and the request closes.`}
    />
  );
}

function Ck({ tone, title, detail }: { tone: 'ok' | 'warn' | 'crit' | 'pending'; title: ReactNode; detail?: ReactNode }) {
  return (
    <div className="ck">
      <CheckIcon ok={tone === 'pending' ? null : tone === 'ok'} warn={tone === 'warn'} label={tone === 'ok' ? 'Passed' : tone === 'warn' ? 'Warning' : tone === 'crit' ? 'Failed' : 'Checking'} />
      <div>
        <div>{title}</div>
        {detail && <div className="d">{detail}</div>}
      </div>
    </div>
  );
}

/** Why a decision did not happen: vault_unreachable decided nothing; any other error as the server words it. */
function DecisionError({ error }: { error: unknown }) {
  const r = refusalOf(error);
  if (!r) return <FormError error={error} />;
  return (
    <div className="note crit" role="alert">
      <b>{r.code === 'vault_unreachable' ? 'Olympos cannot reach this vault right now. Nothing was decided or written; try again in a moment.' : refusalMessage(r)}</b>
    </div>
  );
}
