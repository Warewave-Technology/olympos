// One secret (docs/design/vaults-v2-secret.html): Vaults / cluster › ns › vault / path, the path with its environment
// and provider, who wrote the current version, and the one edit button, Change this secret, which an open request
// disables. Below it the keys and the versions of GET /vaults/{id}/secrets/{path}. Values are never shown.
// The step (view, the draft, review, submitted) and the draft's rows are React state only, never in the URL: the rows
// hold the new values, so they stay here, above the steps, and going back from review keeps them. They are cleared
// as soon as the create answers 201, before the submitted step shows.
import { useEffect, useState, type ReactNode } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { ApiError, api } from '../../api/client';
import type { SecretDetail, Vault } from '../../api/types';
import { useCan } from '../../auth/me';
import { plural, shortDate } from '../../lib/format';
import { secretRoute } from '../../router';
import { EnvBadge } from '../../ui/EnvBadge';
import { EmptyState, ErrorState, Loading } from '../../ui/kit';
import { crLabel } from '../../ui/status';
import { normalizeMount } from '../../ui/vault';
import { writerLabel } from '../../ui/writer';
import { DestroyVersionsDialog } from '../VaultDialogs';
import { holdsWork, validPath, type DraftRow } from './draft';
import { DraftEditor } from './DraftEditor';
import { KeysTable } from './KeysTable';
import { RequestLink, useVaultRequests } from './RequestsTab';
import { ReviewStep, type Sent } from './ReviewStep';
import { SubmittedBanner } from './SubmittedBanner';
import { useDraftGuards } from './useDraftGuards';
import { ProviderBadge, VaultHeadActions, vaultKey, vaultWhere } from './VaultPage';
import { VersionsTable } from './VersionsTable';

export const secretKey = (vaultId: string, mount: string, path: string) => [...vaultKey(vaultId), 'secret', mount, path] as const;

export function SecretPage() {
  const { vaultId } = secretRoute.useParams();
  const search = secretRoute.useSearch();
  const vaultQ = useQuery({ queryKey: vaultKey(vaultId), queryFn: () => api.get<Vault>(`/vaults/${encodeURIComponent(vaultId)}`) });

  if (vaultQ.isPending) return <Loading label="Loading the vault…" />;
  // a failed background refetch keeps the page, and the draft below it, on the data it has
  if (vaultQ.isError && !vaultQ.data) {
    const missing = vaultQ.error instanceof ApiError && vaultQ.error.status === 404;
    return (
      <section className="card">
        {missing ? (
          <EmptyState title="This vault is not in Olympos">
            It may have been removed, or it is outside your access. <Link to="/vaults">Back to Vaults</Link>
          </EmptyState>
        ) : (
          <ErrorState what="the vault" error={vaultQ.error} onRetry={() => void vaultQ.refetch()} />
        )}
      </section>
    );
  }
  const vault = vaultQ.data!;
  // the URL may name a mount without its trailing slash (kv): the page reads it as the API writes it (kv/)
  const mount = normalizeMount(search.mount);
  if (search.new && mount) return <NewSecret vault={vault} mount={mount} />;
  if (!mount || !search.path) {
    return (
      <>
        <SecretHead vault={vault} title={mount || 'Secret'} />
        <section className="card">
          <EmptyState title="No secret chosen">
            Pick a secret from the list of its vault. <BackToVault vault={vault} />
          </EmptyState>
        </section>
      </>
    );
  }
  // a new path starts again in the view step
  return <Secret key={`${mount}\u0000${search.path}`} vault={vault} mount={mount} path={search.path} />;
}

function Secret({ vault, mount, path }: { vault: Vault; mount: string; path: string }) {
  const canMake = useCan('vault_make');
  const [step, setStep] = useState<Step>('view');
  const [rows, setRows] = useState<DraftRow[]>([]);
  /** The version and keys the draft started from: a refetch of the secret never rebases a draft. */
  const [base, setBase] = useState<{ version: number; keys: string[] } | null>(null);
  /** Why the review sent the maker back to the draft (base_version_moved). */
  const [notice, setNotice] = useState<string | null>(null);
  /** The open request, after a send: no value. */
  const [sent, setSent] = useState<Sent | null>(null);
  const [destroying, setDestroying] = useState(false);
  const q = useQuery({
    queryKey: secretKey(vault.id, mount, path),
    queryFn: () => api.get<SecretDetail>(`/vaults/${encodeURIComponent(vault.id)}/secrets/${path.split('/').map(encodeURIComponent).join('/')}`, { mount }),
  });
  // requests are named by their number once the vault's requests are loaded (CR-0142), else by their id (CR-4e1f90a2)
  const requests = useVaultRequests(vault.id).data?.items;
  const requestName = (id: string) => crLabel(requests?.find((c) => c.id === id) ?? { id });
  const full = `${mount}${path}`;
  useDraftGuards(holdsWork(rows), full);
  const discard = () => {
    setRows([]);
    setBase(null);
    setNotice(null);
    setStep('view');
  };
  // a draft, or the request just sent: a failed background refetch keeps them on screen
  const drafting = (step !== 'view' && base !== null) || (step === 'submitted' && sent !== null);

  if (q.isPending)
    return (
      <>
        <SecretHead vault={vault} title={full} />
        <Loading label="Loading the secret…" />
      </>
    );
  // on the data it already has
  if (q.isError && !(drafting && q.data)) {
    const missing = q.error instanceof ApiError && q.error.status === 404;
    return (
      <>
        <SecretHead vault={vault} title={full} />
        <section className="card">
          {missing ? (
            <EmptyState title="Not in the index">
              <p style={{ margin: '0 0 8px' }}>{`This secret is not in the index of ${vaultWhere(vault)}. It may have been deleted, or the index is older than it.`}</p>
              <BackToVault vault={vault} />
            </EmptyState>
          ) : (
            <ErrorState what="the secret" error={q.error} onRetry={() => void q.refetch()} />
          )}
        </section>
      </>
    );
  }
  const s = q.data!;
  const locked = s.open_request_id;
  const w = s.written_by;
  const lock = locked ? (
    <RequestLink id={locked} className="small">
      {`${requestName(locked)} is waiting for approval`}
    </RequestLink>
  ) : null;

  if (step === 'edit' && base)
    return (
      <>
        <SecretHead vault={vault} title={full} environment={<EnvBadge environment={s.environment} />} />
        {notice && (
          <div className="note crit" role="alert">
            <b>{notice}</b>
          </div>
        )}
        <DraftEditor
          vault={vault}
          environment={s.environment}
          mount={mount}
          path={path}
          base={base.version}
          moved={s.current_version !== base.version ? s.current_version : undefined}
          keys={base.keys}
          rows={rows}
          setRows={setRows}
          onDiscard={discard}
          onReview={() => {
            setNotice(null);
            setStep('review');
          }}
        />
      </>
    );
  if (step === 'review' && base)
    return (
      <>
        <SecretHead vault={vault} title={full} environment={<EnvBadge environment={s.environment} />} />
        <ReviewStep
          vault={vault}
          environment={s.environment}
          mount={mount}
          path={path}
          base={base.version}
          keys={base.keys}
          rows={rows}
          onBack={() => setStep('edit')}
          onMoved={(message) => {
            setNotice(message);
            setStep('edit');
          }}
          onSent={(x) => {
            // the values do not survive the send
            setRows([]);
            setBase(null);
            setSent(x);
            setStep('submitted');
          }}
        />
      </>
    );
  if (step === 'submitted' && sent)
    return (
      <>
        <SecretHead vault={vault} title={full} environment={<EnvBadge environment={s.environment} />} />
        <SubmittedBanner
          vault={vault}
          sent={sent}
          onWithdrawn={() => {
            setSent(null);
            setStep('view');
          }}
        />
        {/* the secret below, dimmed and locked by the request */}
        <section className="card dimmed" aria-labelledby="locked-secret">
          <div className="card-head">
            <h2 id="locked-secret" className="mono locked-title">{`${full} · v${s.current_version}`}</h2>
            <button type="button" className="btn" disabled title={`${crLabel(sent.cr)} is waiting for approval`}>
              Change this secret
            </button>
          </div>
          <div className="muted locked-sub">{plural(s.keys.length, 'key')}</div>
        </section>
      </>
    );

  return (
    <>
      <SecretHead vault={vault} title={full} environment={<EnvBadge environment={s.environment} />} />
      <div className="spread">
        <div className="muted" style={{ fontSize: 12.5 }}>
          {plural(s.keys.length, 'key')} · version{' '}
          <b className="mono" style={{ color: 'var(--fg)', fontWeight: 500 }}>
            v{s.current_version}
          </b>
          {' · '}written {shortDate(s.updated_time)}
          {w.kind === 'olympos' && w.request_id ? (
            <>
              {' by '}
              <RequestLink id={w.request_id} className="mono">
                {requestName(w.request_id)}
              </RequestLink>
              {w.maker ? ` (${writerLabel(w)})` : ''}
            </>
          ) : w.kind === 'olympos' ? (
            ` by ${writerLabel(w)}`
          ) : w.kind === 'imported' ? (
            ' · imported'
          ) : (
            ' outside Olympos'
          )}
        </div>
        {(canMake || lock) && (
          <div className="inline">
            {lock}
            {canMake && (
              <button type="button" className="btn pri" disabled={!!locked}
                onClick={() => {
                  setBase({ version: s.current_version, keys: s.keys });
                  setStep('edit');
                }}
              >
                Change this secret
              </button>
            )}
          </div>
        )}
      </div>
      <KeysTable secret={s} requestName={requestName} />
      <VersionsTable
        versions={s.versions}
        current={s.current_version}
        requestName={requestName}
        action={
          canMake && (
            <button type="button" className="btn sm danger" disabled={!!locked} title={locked ? `${requestName(locked)} is waiting for approval` : undefined} onClick={() => setDestroying(true)}>
              Destroy old versions…
            </button>
          )
        }
      />
      {destroying && <DestroyVersionsDialog open onClose={() => setDestroying(false)} vault={vault} secret={s} />}
    </>
  );
}

/**
 * mount + new=1: the draft of a new secret, for vault-makers only. It starts with no keys and base version 0; the
 * maker types the path in the target strip. Discard clears the draft and goes back to the vault.
 */
function NewSecret({ vault, mount }: { vault: Vault; mount: string }) {
  const canMake = useCan('vault_make');
  const navigate = useNavigate();
  const [path, setPath] = useState('');
  const [rows, setRows] = useState<DraftRow[]>([]);
  const [step, setStep] = useState<Step>('edit');
  const [sent, setSent] = useState<Sent | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [left, setLeft] = useState(false);
  const goodPath = validPath(path);
  useDraftGuards(holdsWork(rows), `${mount}${path.trim()}`);
  // navigate once the cleared draft has rendered, so the leave guards are already off
  useEffect(() => {
    if (left) void navigate({ to: '/vaults/$vaultId', params: { vaultId: vault.id } });
  }, [left, navigate, vault.id]);

  const head = <SecretHead vault={vault} title={`New secret in ${mount}`} crumb={mount} environment={<EnvBadge environment={vault.environment} />} />;
  if (!canMake)
    return (
      <>
        {head}
        <section className="card">
          <EmptyState title="Only vault-makers can add secrets">
            Adding a secret needs the vault-maker role on this vault. An admin can grant it. <BackToVault vault={vault} />
          </EmptyState>
        </section>
      </>
    );
  return (
    <>
      {head}
      {step === 'submitted' && sent ? (
        // a withdrawn new secret was never written: back to the vault
        <SubmittedBanner vault={vault} sent={sent} onWithdrawn={() => setLeft(true)} />
      ) : step === 'review' && goodPath ? (
        <ReviewStep
          vault={vault}
          environment={vault.environment}
          mount={mount}
          path={goodPath}
          base={0}
          keys={[]}
          rows={rows}
          onBack={() => setStep('edit')}
          onMoved={(message) => {
            setNotice(message);
            setStep('edit');
          }}
          onSent={(x) => {
            setRows([]);
            setSent(x);
            setStep('submitted');
          }}
        />
      ) : (
        <>
          {notice && (
            <div className="note crit" role="alert">
              <b>{notice}</b>
            </div>
          )}
          <DraftEditor
            vault={vault}
            environment={vault.environment}
            mount={mount}
            path={path}
            onPathChange={setPath}
            base={0}
            keys={[]}
            rows={rows}
            setRows={setRows}
            onDiscard={() => {
              setRows([]);
              setPath('');
              setLeft(true);
            }}
            onReview={() => {
              setNotice(null);
              setStep('review');
            }}
          />
        </>
      )}
    </>
  );
}

type Step = 'view' | 'edit' | 'review' | 'submitted';

/** Vaults / cluster › ns › vault / path, then the path with its environment and provider, and when the vault was indexed. */
function SecretHead({ vault, title, crumb = title, environment }: { vault: Vault; title: string; crumb?: string; environment?: ReactNode }) {
  return (
    <div className="vault-head">
      <div className="crumbs">
        <Link to="/vaults">Vaults</Link> /{' '}
        <Link to="/vaults/$vaultId" params={{ vaultId: vault.id }} className="mono">
          {vaultWhere(vault)}
        </Link>{' '}
        / <b className="mono" style={{ color: 'var(--fg)', fontWeight: 500 }}>{crumb}</b>
      </div>
      <header className="spread">
        <div className="inline">
          <h1 className="mono" style={{ fontSize: 24, fontWeight: 600 }}>
            {title}
          </h1>
          {environment ?? <EnvBadge environment={vault.environment} />}
          <ProviderBadge vault={vault} />
        </div>
        <VaultHeadActions vault={vault} pageId="vault-secret" />
      </header>
    </div>
  );
}

function BackToVault({ vault }: { vault: Vault }) {
  return (
    <Link to="/vaults/$vaultId" params={{ vaultId: vault.id }}>
      Back to the vault
    </Link>
  );
}
