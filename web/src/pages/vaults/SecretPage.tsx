// One secret (docs/design/vaults-v2-secret.html): Vaults / cluster › ns › vault / path, the path with its environment
// and provider, who wrote the current version, and the one edit button, Change this secret, which an open request
// disables. Below it the keys and the versions of GET /vaults/{id}/secrets/{path}. Values are never shown.
// The step (view or the draft) is React state only, never in the URL.
import { useState, type ReactNode } from 'react';
import { Link } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { ApiError, api } from '../../api/client';
import type { SecretDetail, Vault } from '../../api/types';
import { useCan } from '../../auth/me';
import { plural, shortDate } from '../../lib/format';
import { secretRoute } from '../../router';
import { EnvBadge } from '../../ui/EnvBadge';
import { EmptyState, ErrorState, Loading } from '../../ui/kit';
import { SpaLink } from '../../ui/SpaLink';
import { crLabel } from '../../ui/status';
import { writerLabel } from '../../ui/writer';
import { DestroyVersionsDialog } from '../VaultDialogs';
import { KeysTable } from './KeysTable';
import { requestHref, useVaultRequests } from './RequestsTab';
import { IndexedNote, ProviderBadge, vaultKey, vaultWhere } from './VaultPage';
import { VersionsTable } from './VersionsTable';

export const secretKey = (vaultId: string, mount: string, path: string) => [...vaultKey(vaultId), 'secret', mount, path] as const;

export function SecretPage() {
  const { vaultId } = secretRoute.useParams();
  const search = secretRoute.useSearch();
  const vaultQ = useQuery({ queryKey: vaultKey(vaultId), queryFn: () => api.get<Vault>(`/vaults/${encodeURIComponent(vaultId)}`) });

  if (vaultQ.isPending) return <Loading label="Loading the vault…" />;
  if (vaultQ.isError) {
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
  const vault = vaultQ.data;
  const mount = search.mount ?? '';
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
  const [step, setStep] = useState<'view' | 'edit'>('view');
  const [destroying, setDestroying] = useState(false);
  const q = useQuery({
    queryKey: secretKey(vault.id, mount, path),
    queryFn: () => api.get<SecretDetail>(`/vaults/${encodeURIComponent(vault.id)}/secrets/${path.split('/').map(encodeURIComponent).join('/')}`, { mount }),
  });
  // requests are named by their number once the vault's requests are loaded (CR-0142), else by their id (CR-4e1f90a2)
  const requests = useVaultRequests(vault.id).data?.items;
  const requestName = (id: string) => crLabel(requests?.find((c) => c.id === id) ?? { id });
  const full = `${mount}${path}`;

  if (q.isPending)
    return (
      <>
        <SecretHead vault={vault} title={full} />
        <Loading label="Loading the secret…" />
      </>
    );
  if (q.isError) {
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
  const s = q.data;
  const locked = s.open_request_id;
  const w = s.written_by;
  const lock = locked ? (
    <SpaLink href={requestHref(locked)} className="small">
      {`${requestName(locked)} is waiting for approval`}
    </SpaLink>
  ) : null;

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
              <SpaLink href={requestHref(w.request_id)} className="mono">
                {requestName(w.request_id)}
              </SpaLink>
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
              <button type="button" className="btn pri" disabled={!!locked || step === 'edit'} onClick={() => setStep('edit')}>
                Change this secret
              </button>
            )}
          </div>
        )}
      </div>
      {step === 'edit' ? (
        // Task 6 replaces this with the draft.
        <section className="card" data-testid="draft-placeholder">
          <EmptyState title="Draft">The draft of this secret opens here.</EmptyState>
        </section>
      ) : (
        <>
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
        </>
      )}
      {destroying && <DestroyVersionsDialog open onClose={() => setDestroying(false)} vault={vault} secret={s} />}
    </>
  );
}

/** mount + new=1: the header of a new secret; the draft (Task 6) opens below it. */
function NewSecret({ vault, mount }: { vault: Vault; mount: string }) {
  return (
    <>
      <SecretHead vault={vault} title={`New secret in ${mount}`} crumb={mount} environment={<EnvBadge environment={vault.environment} />} />
      {/* Task 6 replaces this with the draft of a new secret. */}
      <section className="card" data-testid="draft-placeholder">
        <EmptyState title="Draft">The draft of a new secret opens here.</EmptyState>
      </section>
    </>
  );
}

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
        <IndexedNote vault={vault} />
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
