// The review of a draft (docs/design/vaults-v2-review.html): the target strip, the diff with the fingerprint of each
// new value, Why, the production confirmation, and the side panel Checked before sending. On entering, the review
// runs the server's checks on the draft (POST /change-requests/preflight, which stores nothing); Send for approval
// opens the one request (POST /change-requests). The values come from the draft's rows, which live in the React
// state of the secret page: they are sent only to those two calls, through plain api.post (never useQuery or
// useMutation, whose caches would keep them), and are never put in the URL, storage or a log.
import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ChangeOp, ChangeRequest, ChangeRequestInput, Environment, Preflight, PreflightCheck, Vault } from '../../api/types';
import { plural } from '../../lib/format';
import { EnvBadge, envTone } from '../../ui/EnvBadge';
import { CheckIcon } from '../../ui/icons';
import { Badge, FormError, Loading, useAction, type Tone } from '../../ui/kit';
import { changed, toItems, type DraftRow } from './draft';
import { refetchesSecret, refusalAction, refusalMessage, refusalOf } from './refusals';
import { RequestLink } from './RequestsTab';
import { ProviderBadge, vaultKey, vaultWhere } from './VaultPage';

/** What the submitted step shows once the request is open: never a value. */
export interface Sent {
  cr: ChangeRequest;
  /** Who could approve it, from the checks. */
  approvers: string[];
  items: DiffItem[];
  /** Keys of the secret the request leaves alone. */
  unchanged: number;
  /** When the create answered, by this browser's clock. */
  sentAt: number;
}

export interface ReviewStepProps {
  vault: Vault;
  environment: Environment;
  mount: string;
  path: string;
  /** The draft's base version (0 for a new secret). */
  base: number;
  /** The keys of the secret at the base version. */
  keys: string[];
  rows: DraftRow[];
  onBack: () => void;
  /** base_version_moved: back to the draft, which shows the message. */
  onMoved: (message: string) => void;
  /** 201: the owner of the rows clears them and shows the submitted step. */
  onSent: (sent: Sent) => void;
}

const MIN_WHY = 10;

export function ReviewStep({ vault, environment, mount, path, base, keys, rows, onBack, onMoved, onSent }: ReviewStepProps) {
  const qc = useQueryClient();
  const whyId = useId();
  const [pre, setPre] = useState<Preflight | null>(null);
  const [why, setWhy] = useState('');
  const [prodOk, setProdOk] = useState(false);
  const [reuseOk, setReuseOk] = useState(false);
  const checking = useAction<Preflight>();
  const sending = useAction<ChangeRequest>();
  // the latest rows, for a check run again later (the review does not change them)
  const latest = useRef(rows);
  latest.current = rows;

  const check = checking.run;
  const runChecks = useCallback(() => {
    setPre(null);
    void check(() => api.post<Preflight>('/change-requests/preflight', { vault_id: vault.id, items: toItems(latest.current, mount, path, base) })).then((p) => {
      if (!p) return;
      setPre(p);
      // the secret moved or was locked since the page read it: read it again, so the view, the draft's moved note and
      // the lock say what the checks say
      const moved = p.checks.some((c) => c.id === 'base_version' && !c.ok);
      const reread = () => void qc.invalidateQueries({ queryKey: vaultKey(vault.id) });
      if (moved) {
        // the page reads the secret from Olympos's index, which does not know the new version yet: ask for an index
        // refresh first, so a draft started again starts from the live version. A refusal (a role without refresh)
        // only means the index catches up later: the page reads what it has, and says nothing about it.
        void api.post(`/vaults/${encodeURIComponent(vault.id)}/refresh`).then(() => {
          reread();
          // the refresh runs in the background (202): read once more when it has likely finished
          setTimeout(reread, 1500);
        }, reread);
      } else if (p.checks.some((c) => c.id === 'open_request' && !c.ok)) reread();
    });
  }, [check, qc, vault.id, mount, path, base]);
  // once on entering (a StrictMode re-run of the effect does not check twice: preflight is rate-limited)
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    runChecks();
  }, [runChecks]);

  const draft = changed(rows);
  const touched = new Set(draft.filter((r) => r.op !== 'create').map((r) => r.key));
  const unchanged = keys.filter((k) => !touched.has(k)).length;
  // the checks' answer is the server's word on the environment; until it comes, the page's
  const production = pre?.environment.treated_as_production ?? environment.treated_as_production;
  const reuse = pre?.checks.find((c) => c.id === 'reuse');
  const reuseFailed = !!reuse && !reuse.ok;
  const whyOk = why.trim().length >= MIN_WHY;
  const canSend = !!pre && pre.ok && !checking.pending && whyOk && (!production || prodOk) && (!reuseFailed || reuseOk) && !sending.pending;

  const items: DiffItem[] = draft.map((r) => {
    const p = pre?.items.find((i) => i.key === r.key);
    return { key: r.key, op: r.op!, fingerprint: r.op === 'delete' ? '' : p ? p.fingerprint : undefined };
  });

  const send = async () => {
    const body: ChangeRequestInput = {
      vault_id: vault.id,
      justification: why.trim(),
      items: toItems(rows, mount, path, base),
      ...(production ? { production_confirmed: true } : {}),
      ...(reuseFailed && reuseOk ? { reuse_acknowledged: true } : {}),
    };
    // a refusal that keeps the review (path_locked, no_eligible_approvers, production_confirmation_required,
    // reuse_not_acknowledged) runs the checks again, so Send and the reuse acknowledgement follow the server
    let checkAgain = false;
    const cr = await sending.run(async () => {
      try {
        return await api.post<ChangeRequest>('/change-requests', body);
      } catch (e) {
        const r = refusalOf(e);
        // the secret was locked or moved meanwhile: the page shows its current lock and version
        if (refetchesSecret(r)) void qc.invalidateQueries({ queryKey: vaultKey(vault.id) });
        if (r && refusalAction(r) === 'back_to_draft') onMoved(refusalMessage(r));
        checkAgain = !!r && (refusalAction(r) === 'open_request' || refusalAction(r) === 'stay');
        throw e;
      }
    });
    if (!cr) {
      if (checkAgain) runChecks();
      return;
    }
    void qc.invalidateQueries({ queryKey: ['change-requests'] });
    void qc.invalidateQueries({ queryKey: vaultKey(vault.id) });
    onSent({
      cr,
      approvers: pre?.eligible_approvers.map((a) => a.name) ?? [],
      // the server's fingerprints of the request, else those of the checks
      items: items.map((it) => ({ ...it, fingerprint: cr.items.find((c) => c.key === it.key)?.fingerprint || it.fingerprint || '' })),
      unchanged,
      sentAt: Date.now(),
    });
  };

  return (
    <>
      <div className={`target tone-${envTone(environment)}`}>
        <EnvBadge environment={environment} />
        <span className="mono">{vaultWhere(vault)}</span>
        <ProviderBadge vault={vault} />
        <span className="path">
          {mount}
          {path}
        </span>
        {base === 0 ? (
          <span className="muted small">new secret</span>
        ) : (
          <span className="muted small">
            based on <b className="mono strong">v{base}</b>
          </span>
        )}
      </div>
      <div className="review">
        <div className="review-main">
          <section className="card">
            <div className="review-head">
              <h2>{`Review: ${draft.length === 1 ? '1 change' : `${draft.length} changes`} in one request`}</h2>
            </div>
            <DiffTable items={items} unchanged={unchanged} label="Changes" />
            <div className="muted review-foot">A fingerprint is a keyed hash of the value. Only it is kept after you send; the approver compares it with you over a separate channel if needed.</div>
          </section>
          <section className="card pad review-send">
            <div>
              <label className="lbl" htmlFor={whyId}>
                Why <span className="muted">· required, shown to the approver and in the audit trail</span>
              </label>
              <textarea id={whyId} className="in review-why" rows={2} maxLength={2000} value={why} onChange={(e) => setWhy(e.target.value)} autoComplete="off" />
              {why.trim() !== '' && !whyOk && <div className="field-hint">Explain why in at least {MIN_WHY} characters (ticket numbers help the approver).</div>}
            </div>
            {production && (
              <label className="opt opt-crit">
                <input type="checkbox" checked={prodOk} onChange={(e) => setProdOk(e.target.checked)} />
                <span className="t1">
                  I am changing a <b className="prod-word">production</b> secret
                </span>
              </label>
            )}
            {sending.error != null && <SendError error={sending.error} />}
            <div className="spread">
              <button type="button" className="link-btn" disabled={sending.pending} onClick={onBack}>
                ← Back to the draft
              </button>
              <button type="button" className="btn pri" disabled={!canSend} onClick={() => void send()}>
                {sending.pending ? 'Sending…' : 'Send for approval'}
              </button>
            </div>
          </section>
        </div>
        <aside className="card review-checks" aria-labelledby={`${whyId}-checks`}>
          <h2 id={`${whyId}-checks`}>Checked before sending</h2>
          {checking.pending ? (
            <Loading label="Running the checks…" />
          ) : checking.error != null ? (
            <ChecksError error={checking.error} onRetry={runChecks} />
          ) : (
            pre?.checks.map((c) => (
              <Check key={c.id} check={c}>
                {detail(c, pre, vault, reuseOk, setReuseOk)}
              </Check>
            ))
          )}
        </aside>
      </div>
    </>
  );
}

/** The line under a check: the mockup's explanation when it passed, what to do when it did not. */
function detail(c: PreflightCheck, pre: Preflight, vault: Vault, reuseOk: boolean, setReuseOk: (v: boolean) => void): ReactNode {
  switch (c.id) {
    case 'base_version':
      return c.ok ? 'Nobody changed it since you opened the draft.' : null;
    case 'open_request':
      if (c.ok) return 'One request per secret at a time, so approvals never collide.';
      return c.open_request_id ? <RequestLink id={c.open_request_id}>Open request</RequestLink> : null;
    case 'eligible_approvers':
      return c.ok ? `${pre.eligible_approvers.map((a) => a.name).join(', ')} · vault-approver on ${vault.target.cluster_name}. You cannot approve your own request.` : null;
    case 'reuse':
      if (c.ok) return 'No fingerprint matches a value Olympos wrote on these keys before.';
      return (
        <label className="chk">
          <input type="checkbox" checked={reuseOk} onChange={(e) => setReuseOk(e.target.checked)} />I know, use it anyway
        </label>
      );
    case 'expiry':
      return 'You and the approvers are notified 12 h before.';
    default:
      return null;
  }
}

function Check({ check, children }: { check: PreflightCheck; children: ReactNode }) {
  // a failed reuse check is a warning the maker acknowledges; a failed blocking check stops the send
  const warn = !check.ok && !check.blocking;
  return (
    <div className="ck">
      <CheckIcon ok={check.ok} warn={warn} label={check.ok ? 'Passed' : warn ? 'Warning' : 'Failed'} />
      <div>
        <div>{check.message}</div>
        {children && <div className="d">{children}</div>}
      </div>
    </div>
  );
}

/** The checks could not run: the maker's words for a coded refusal, with Check again when a moment later may work. */
function ChecksError({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  const r = refusalOf(error);
  if (!r) return <FormError error={error} />;
  return (
    <div className="note crit" role="alert">
      <b>{refusalMessage(r)}</b>
      {refusalAction(r) === 'retry' && (
        <>
          {' '}
          <button type="button" className="link-btn" onClick={onRetry}>
            Check again
          </button>
        </>
      )}
    </div>
  );
}

/** Why the request was not opened: a coded refusal in the maker's words (path_locked links to the open request). */
function SendError({ error }: { error: unknown }) {
  const r = refusalOf(error);
  if (!r) return <FormError error={error} />;
  return (
    <div className="note crit" role="alert">
      <b>{refusalMessage(r)}</b>
      {refusalAction(r) === 'open_request' && r.open_request_id && (
        <>
          {' '}
          <RequestLink id={r.open_request_id}>Open request</RequestLink>
        </>
      )}
    </div>
  );
}

/** One changed key of the request; `fingerprint` is undefined while the checks run and empty for a removal. */
export interface DiffItem {
  key: string;
  op: ChangeOp;
  fingerprint: string | undefined;
}

/** How a key change reads in a diff: its sign, tone and word (the review, the submitted banner and the approve page). */
export const CHANGE_OPS: Partial<Record<ChangeOp, { sign: string; tone: Tone; change: string }>> = {
  replace: { sign: '~', tone: 'warn', change: 'Replace' },
  create: { sign: '+', tone: 'ok', change: 'Add' },
  delete: { sign: '−', tone: 'crit', change: 'Remove' },
  destroy_history: { sign: '×', tone: 'crit', change: 'Destroy' },
};

/** The request's changes: op, key, change, new value fingerprint, then the keys it leaves alone. */
export function DiffTable({ items, unchanged, label }: { items: DiffItem[]; unchanged: number; label: string }) {
  return (
    <div className="table-wrap">
      <table className="t" aria-label={label}>
        <thead>
          <tr>
            <th />
            <th>Key</th>
            <th>Change</th>
            <th>New value fingerprint</th>
          </tr>
        </thead>
        <tbody>
          {items.map((it) => {
            const op = CHANGE_OPS[it.op];
            return (
              <tr key={`${it.op} ${it.key}`}>
                <td>
                  <Badge tone={op?.tone ?? 'mute'}>{op?.sign ?? '·'}</Badge>
                </td>
                <td className="mono">{it.key}</td>
                <td>{op?.change ?? it.op}</td>
                {it.fingerprint ? (
                  <td className="fp">{it.fingerprint}</td>
                ) : (
                  <td className="muted">{it.fingerprint === undefined ? '…' : '—'}</td>
                )}
              </tr>
            );
          })}
          {unchanged > 0 && (
            <tr>
              <td>
                <Badge tone="mute">·</Badge>
              </td>
              <td className="muted">{plural(unchanged, 'other key')}</td>
              <td className="muted">Unchanged</td>
              <td className="muted">—</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
