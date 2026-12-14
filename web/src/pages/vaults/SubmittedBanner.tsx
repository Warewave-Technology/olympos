// After Send for approval (docs/design/vaults-v2-submitted.html): the request waits for approval and locks the secret.
// The banner names it, says until when the lock holds and who can approve, shows the progress, and holds the request's
// two actions, Open request and Withdraw (POST /change-requests/{id}/cancel). Below it the fingerprints to share if
// the approver asks. The values were cleared from the draft when the create answered: only fingerprints are here.
import { useId } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { ChangeRequest, Vault } from '../../api/types';
import { ago, dateTime } from '../../lib/format';
import { IconCheck, IconWarn } from '../../ui/icons';
import { CopyButton, FormError, useAction, useNow } from '../../ui/kit';
import { crLabel } from '../../ui/status';
import { RequestLink } from './RequestsTab';
import { CHANGE_OPS, DiffTable, type Sent } from './ReviewStep';
import { vaultKey } from './VaultPage';

/** "A", "A and B", "A, B and C". */
const names = (xs: string[]) => (xs.length < 2 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}`);

export function SubmittedBanner({ vault, sent, onWithdrawn }: { vault: Vault; sent: Sent; onWithdrawn: () => void }) {
  const qc = useQueryClient();
  const titleId = useId();
  const fpId = useId();
  const now = useNow(30_000);
  const withdraw = useAction<ChangeRequest>();
  const { cr } = sent;
  const when = now - sent.sentAt < 60_000 ? 'just now' : ago(new Date(sent.sentAt).toISOString(), now);
  const copyText = sent.items
    .filter((i) => i.fingerprint)
    .map((i) => `${CHANGE_OPS[i.op]?.sign ?? i.op} ${i.key}  ${i.fingerprint}`)
    .join('\n');

  const onWithdraw = async () => {
    const done = await withdraw.run(async () => {
      const r = await api.post<ChangeRequest>(`/change-requests/${encodeURIComponent(cr.id)}/cancel`);
      void qc.invalidateQueries({ queryKey: ['change-requests'] });
      // the secret is unlocked once its page has the new state
      await qc.invalidateQueries({ queryKey: vaultKey(vault.id) });
      return r;
    });
    if (done) onWithdrawn();
  };

  return (
    <>
      <div className="pend" role="status" aria-labelledby={titleId}>
        <div className="pend-main">
          <IconWarn className="ico ico-warn" />
          <div>
            <div className="pend-title" id={titleId}>
              {`${crLabel(cr)} is waiting for approval · sent ${when} by you`}
            </div>
            <div className="muted pend-text">
              {`This secret is locked for other changes until the request is approved, rejected, withdrawn or expires (${dateTime(cr.expires_at)}).`}
              {sent.approvers.length > 0 && ` ${names(sent.approvers)} can approve it.`}
            </div>
            <div className="step3">
              <b>
                <IconCheck className="ico ico-ok" /> Sent
              </b>
              <i>——</i>
              <span>Approval</span>
              <i>——</i>
              <span>Written to Vault</span>
            </div>
          </div>
        </div>
        <div className="inline">
          <RequestLink id={cr.id} className="btn">
            Open request
          </RequestLink>
          <button type="button" className="btn danger" disabled={withdraw.pending} onClick={() => void onWithdraw()}>
            {withdraw.pending ? 'Withdrawing…' : 'Withdraw'}
          </button>
        </div>
        {withdraw.error != null && (
          <div className="pend-error">
            <FormError error={withdraw.error} />
          </div>
        )}
      </div>
      <section className="card" aria-labelledby={fpId}>
        <div className="review-head spread">
          <h2 id={fpId}>Fingerprints to share if asked</h2>
          {copyText && <CopyButton text={copyText} className="btn sm" />}
        </div>
        {copyText && <div className="muted review-note">Anyone who can change this secret can test guesses against a shared fingerprint while the value is current.</div>}
        <DiffTable items={sent.items} unchanged={sent.unchanged} label="Fingerprints" />
        <div className="muted review-foot">The values themselves were sealed with the Olympos key and are deleted after they are written. They cannot be shown again, to you or anyone.</div>
      </section>
    </>
  );
}
