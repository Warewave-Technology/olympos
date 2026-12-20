// Settings › Clouds (docs/design/settings-clouds.html, SPEC §22.2–22.5): the Azure connection (tenant, identity,
// the roles to assign, the write-access self-check, Graph not used), the subscriptions the identity reads with the
// role matrix and the Monitored box, and the collection settings. Admin with scope all only.
//
// There is no client secret anywhere: a managed identity, a certificate or workload identity federation. The
// certificate's PEM is write-only: it lives only in its textarea (DOM), never in React state, a query cache or a URL;
// it is read when the request leaves and emptied once saved. The page shows the stored thumbprint and expiry only.
import { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, api, errorMessage, request } from '../../api/client';
import type { CloudConnection, CloudConnectionInput, CloudConnectionSubscription, CloudIdentityKind, CloudSettings } from '../../api/types';
import { useCan } from '../../auth/me';
import { ago, date, plural } from '../../lib/format';
import { cloudConnectionKey, cloudsKey, cloudSettingsKey, ROLE_NAMES, RoleTick, shortSubscription, WriteAccessBanner } from '../../ui/clouds';
import { DataTable, type Column } from '../../ui/DataTable';
import { aria, Badge, Chip, ClampedError, EmptyState, ErrorState, Field, fieldError, ForbiddenState, FormError, Loading, Modal, TypeToConfirm, useAction, useToast, type Tone } from '../../ui/kit';
import type { RefreshKeys } from '../../ui/RefreshControl';
import { SettingsLayout } from './SettingsLayout';

/** What Refresh re-reads on Settings › Clouds: the connection with its subscriptions, and the collection settings. */
export const CLOUDS_SETTINGS_REFRESH_KEYS = [cloudConnectionKey, cloudSettingsKey] as const satisfies RefreshKeys;

export const DEFAULT_TOKEN_FILE = '/var/run/secrets/azure/tokens/azure-identity-token';

const KINDS: { kind: CloudIdentityKind; label: string; hint: string }[] = [
  { kind: 'managed_identity', label: 'Managed identity (recommended)', hint: 'A user-assigned managed identity attached to the Olympos server, by its client ID. Never the identity the server uses for Key Vault, Blob or sign-in.' },
  { kind: 'certificate', label: 'Service principal · certificate', hint: 'An app registration that signs in with a certificate. Its client ID, and the certificate with its private key below.' },
  { kind: 'workload_identity', label: 'Workload identity federation', hint: 'The service account token Kubernetes projects into the server pod, trusted by a federated credential on the app or managed identity.' },
];

const FORM_ID = 'cloud-connection';

export function CloudsSettingsPage() {
  const admin = useCan('admin_global');
  const q = useQuery({ queryKey: cloudConnectionKey, queryFn: ({ signal }) => api.get<CloudConnection>('/clouds/azure/connection', undefined, signal), enabled: admin });
  const c = q.data;
  // the connection form lives in a card while its Save button sits in the page header: they share the pending state
  const [saving, setSaving] = useState(false);
  return (
    <SettingsLayout
      current="clouds"
      sub="Clouds · Azure, read-only"
      refresh={admin ? { queryKeys: CLOUDS_SETTINGS_REFRESH_KEYS, pageId: 'settings-clouds' } : undefined}
      actions={admin && c ? <HeaderActions c={c} saving={saving} /> : undefined}
    >
      {!admin ? (
        <ForbiddenState what="Settings › Clouds (admin with scope all)" />
      ) : q.isPending ? (
        <Loading label="Loading the Azure connection…" />
      ) : q.isError && !c ? (
        <ErrorState what="the Azure connection" error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <>
          <WriteAccessBanner roles={c!.write_roles} />
          {/* a new identity (connect, disconnect) starts a new form; a refresh keeps the one being edited */}
          <ConnectionCard key={`${c!.tenant_id ?? ''}|${c!.identity?.kind ?? ''}|${c!.identity?.client_id ?? ''}`} c={c!} setSaving={setSaving} />
          {c!.connected && <SubscriptionsCard c={c!} />}
          <CollectionCard />
        </>
      )}
    </SettingsLayout>
  );
}

// ------------------------------------------------------------ header actions

/** Save (the connection form, by its id), Check again and Disconnect: one button per action, in the page header. */
function HeaderActions({ c, saving }: { c: CloudConnection; saving: boolean }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [disconnecting, setDisconnecting] = useState(false);
  const check = useMutation({
    mutationFn: () => api.post<CloudConnection>('/clouds/azure/connection/check'),
    onSuccess: (v) => {
      qc.setQueryData(cloudConnectionKey, v);
      void qc.invalidateQueries({ queryKey: cloudsKey, predicate: (x) => x.queryKey[2] !== 'connection' });
      toast(v.last_check_error ? 'The check ran and found a problem: see the connection.' : 'Checked: the subscriptions and roles are up to date.', v.last_check_error ? 'warn' : 'ok');
    },
    onError: (e) => toast(e instanceof ApiError && e.status === 409 ? 'A check is already running. Wait a moment, then refresh.' : `The check failed: ${errorMessage(e)}`, 'crit'),
  });
  return (
    <>
      <button type="submit" form={FORM_ID} className="btn pri" disabled={saving}>
        {saving ? 'Saving…' : c.connected ? 'Save' : 'Connect'}
      </button>
      {c.connected && (
        <>
          <button type="button" className="btn" onClick={() => check.mutate()} disabled={check.isPending}>
            {check.isPending ? 'Checking…' : 'Check again'}
          </button>
          <button type="button" className="btn danger" onClick={() => setDisconnecting(true)}>
            Disconnect
          </button>
        </>
      )}
      {disconnecting && c.tenant_id && <DisconnectDialog tenantId={c.tenant_id} domain={c.tenant_domain || c.tenant_name} onClose={() => setDisconnecting(false)} />}
    </>
  );
}

function DisconnectDialog({ tenantId, domain, onClose }: { tenantId: string; domain?: string; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [typed, setTyped] = useState('');
  const del = useMutation({
    mutationFn: () => request<void>('/clouds/azure/connection', { method: 'DELETE', body: { confirm_tenant_id: tenantId } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: cloudsKey });
      toast('Disconnected Azure. Every Clouds record was deleted.');
      onClose();
    },
  });
  return (
    <Modal
      open
      onClose={onClose}
      danger
      eyebrow="Disconnect Azure"
      eyebrowTone="crit"
      title={`Disconnect ${domain || 'the tenant'}?`}
      description="Stops every Clouds job and deletes all Clouds data: the subscriptions, their resources, AKS clusters and inventory runs, findings (accepted ones too), risky changes and cost. Nothing changes in Azure: remove the identity's role assignments there yourself."
      closeOnBackdrop={false}
    >
      <form
        className="stack-sm"
        style={{ gap: 14 }}
        onSubmit={(e) => {
          e.preventDefault();
          if (typed === tenantId) del.mutate();
        }}
      >
        <FormError error={del.error} />
        <TypeToConfirm
          id="cl-confirm"
          expected={tenantId}
          value={typed}
          onChange={setTyped}
          label={
            <>
              Type the tenant ID <span className="mono">{tenantId}</span> to confirm
            </>
          }
        />
        <div className="foot-actions">
          <span />
          <div className="inline">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn danger" disabled={typed !== tenantId || del.isPending}>
              {del.isPending ? 'Disconnecting…' : 'Disconnect'}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}

// ------------------------------------------------------------ connection

function checkBadge(c: CloudConnection) {
  if (!c.connected) return <Badge tone="mute">Not connected</Badge>;
  if (c.last_check_error) return <Badge tone="crit">Check failed{c.last_check_at ? ` · ${ago(c.last_check_at)}` : ''}</Badge>;
  return <Badge tone="ok">Connected{c.last_check_at ? ` · last check ${ago(c.last_check_at)}` : ''}</Badge>;
}

function ConnectionCard({ c, setSaving }: { c: CloudConnection; setSaving: (v: boolean) => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const id = c.identity;
  const [tenant, setTenant] = useState(c.tenant_id ?? '');
  const [kind, setKind] = useState<CloudIdentityKind>(id?.kind ?? 'managed_identity');
  const [clientId, setClientId] = useState(id?.client_id ?? '');
  const [tokenFile, setTokenFile] = useState(id?.token_file || DEFAULT_TOKEN_FILE);
  const pem = useRef<HTMLTextAreaElement>(null);
  const save = useAction<CloudConnection>();
  const fe = (k: string) => fieldError(save.error, k);
  const storedCert = id?.kind === 'certificate' && !!id.certificate_thumbprint;
  const hint = KINDS.find((k) => k.kind === kind)!.hint;
  const [switching, setSwitching] = useState(false);
  // another tenant, identity type or client ID: the server deletes what the old identity read
  const same = (a: string | undefined, b: string) => (a ?? '').trim().toLowerCase() === b.trim().toLowerCase();
  const otherIdentity = c.connected && !!id && (!same(c.tenant_id, tenant) || id.kind !== kind || !same(id.client_id, clientId));

  const onSave = async () => {
    const body: CloudConnectionInput = { tenant_id: tenant.trim(), kind, client_id: clientId.trim() };
    if (kind === 'certificate') {
      const p = pem.current?.value.trim() ?? '';
      if (p) body.certificate_pem = p;
    }
    if (kind === 'workload_identity') body.token_file = tokenFile.trim();
    setSaving(true);
    try {
      const r = await save.run(() => api.put<CloudConnection>('/clouds/azure/connection', body));
      if (!r) return;
      if (pem.current) pem.current.value = '';
      qc.setQueryData(cloudConnectionKey, r);
      void qc.invalidateQueries({ queryKey: cloudsKey, predicate: (x) => x.queryKey[2] !== 'connection' });
      toast(r.last_check_error ? 'Saved. The connection check found a problem: see below.' : `Saved and checked: ${plural(r.subscriptions.length, 'subscription')} readable.`, r.last_check_error ? 'warn' : 'ok');
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="card" aria-labelledby="cc-t">
      <div className="card-head">
        <div>
          <h2 id="cc-t">
            Azure
            {c.connected && (c.tenant_domain || c.tenant_name || c.tenant_id) ? (
              <>
                {' '}
                · tenant <span className={c.tenant_domain || !c.tenant_name ? 'mono' : undefined}>{c.tenant_domain || c.tenant_name || c.tenant_id}</span>
              </>
            ) : null}
          </h2>
          <div className="desc">Olympos&rsquo;s own identity, never the server&rsquo;s. Saving runs the connection check at once.</div>
        </div>
        {checkBadge(c)}
      </div>
      <div className="card-body stack">
        <form
          id={FORM_ID}
          noValidate
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            if (otherIdentity) setSwitching(true);
            else void onSave();
          }}
        >
          <FormError error={save.error} />
          <fieldset className="plain stack-sm">
            <legend className="lbl">Identity</legend>
            <div className="pills" role="radiogroup" aria-label="Identity">
              {KINDS.map((k) => (
                <label key={k.kind} className="chk pill" style={{ cursor: 'pointer' }}>
                  <input type="radio" name="cl-kind" value={k.kind} checked={kind === k.kind} onChange={() => setKind(k.kind)} /> {k.label}
                </label>
              ))}
            </div>
            {fe('kind') ? (
              <div className="field-error" role="alert">
                {fe('kind')}
              </div>
            ) : (
              <div className="field-hint">{hint}</div>
            )}
          </fieldset>
          <div className="grid-2">
            <Field label="Tenant ID" htmlFor="cl-tenant" error={fe('tenant_id')} hint="The directory (tenant) ID, a GUID.">
              <input className="in mono" value={tenant} onChange={(e) => setTenant(e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" autoComplete="off" spellCheck={false} {...aria('cl-tenant', fe('tenant_id'), true)} />
            </Field>
            <Field label="Client ID" htmlFor="cl-client" error={fe('client_id')} hint={kind === 'managed_identity' ? 'The client ID of the user-assigned managed identity.' : 'The application (client) ID.'}>
              <input className="in mono" value={clientId} onChange={(e) => setClientId(e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" autoComplete="off" spellCheck={false} {...aria('cl-client', fe('client_id'), true)} />
            </Field>
          </div>
          {kind === 'certificate' && (
            <Field
              label="Certificate and private key (PEM)"
              htmlFor="cl-pem"
              error={fe('certificate_pem')}
              hint={
                storedCert ? (
                  <>
                    Stored sealed · thumbprint <span className="mono">{id!.certificate_thumbprint}</span>
                    {id!.certificate_expires_at ? ` · expires ${date(id!.certificate_expires_at)}` : ''}. Leave empty to keep it; paste a new PEM to replace it. Never shown again.
                  </>
                ) : (
                  'The certificate and its unencrypted RSA private key (PKCS #8 or PKCS #1). Sealed with the Olympos key and never shown again.'
                )
              }
            >
              <textarea ref={pem} className="in mono" rows={6} placeholder={storedCert ? 'Leave empty to keep the stored certificate' : '-----BEGIN CERTIFICATE-----'} autoComplete="off" spellCheck={false} {...aria('cl-pem', fe('certificate_pem'), true)} />
            </Field>
          )}
          {kind === 'workload_identity' && (
            <Field label="Token file" htmlFor="cl-token" error={fe('token_file')} hint={`The projected service account token, read at each token request. Default ${DEFAULT_TOKEN_FILE}.`}>
              <input className="in mono" value={tokenFile} onChange={(e) => setTokenFile(e.target.value)} autoComplete="off" spellCheck={false} {...aria('cl-token', fe('token_file'), true)} />
            </Field>
          )}
        </form>
        <dl className="dl">
          {id && (
            <>
              <dt>Identity</dt>
              <dd className="mono">
                client {shortSubscription(id.client_id)}
                {id.object_id ? <> · object {id.object_id}</> : <span className="muted"> · object ID after the first token</span>}
              </dd>
            </>
          )}
          <dt>Roles to assign</dt>
          <dd>
            <span className="inline-sm wrap-gap">
              <Chip>Reader</Chip>
              <Chip>Security Reader</Chip>
              <Chip>Cost Management Reader</Chip>
            </span>{' '}
            on each subscription, or once on a management group
          </dd>
          <dt>Write access</dt>
          <dd>
            {!c.connected ? (
              <span className="muted">Checked once connected · Olympos checks its own role assignments and warns if it can write anywhere</span>
            ) : c.write_roles.length === 0 ? (
              <>
                <Badge tone="ok">None found</Badge> <span className="muted">· Olympos checks its own role assignments and warns if it can write anywhere</span>
              </>
            ) : (
              <span className="inline-sm wrap-gap">
                {c.write_roles.map((w) => (
                  <Badge key={`${w.role_definition_id}|${w.scope}`} tone="crit" title={w.scope}>
                    {w.role}
                  </Badge>
                ))}
              </span>
            )}
          </dd>
          <dt>Graph</dt>
          <dd className="muted">Not used. Role assignments show object IDs and principal type.</dd>
          {c.connected && (
            <>
              <dt>Last check</dt>
              <dd>
                {c.last_check_at ? `${ago(c.last_check_at)} · every 24 h, on save and on Check again` : <span className="muted">not yet</span>}
                {c.last_check_error && (
                  <div>
                    <ClampedError text={c.last_check_error} />
                  </div>
                )}
              </dd>
            </>
          )}
        </dl>
      </div>
      {switching && (
        <Modal
          open
          onClose={() => setSwitching(false)}
          danger
          eyebrow="Another identity"
          eyebrowTone="crit"
          title="Switch to another identity?"
          description="Saving another tenant, identity type or client ID deletes every Clouds record the current identity read: the subscriptions, their resources and inventory runs, findings (accepted findings with their reasons too), risky changes and cost. The new identity starts from scratch, and its first runs are a new baseline. Nothing changes in Azure."
        >
          <div className="foot-actions">
            <span />
            <div className="inline">
              <button type="button" className="btn" onClick={() => setSwitching(false)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn danger"
                onClick={() => {
                  setSwitching(false);
                  void onSave();
                }}
              >
                Switch and delete the data
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

// ------------------------------------------------------------ subscriptions

function statusTone(s: CloudConnectionSubscription): Tone {
  if (s.status === 'OK') return 'ok';
  if (s.status === 'Not monitored' || s.status === 'No longer listed' || s.gone) return 'mute';
  if (s.status === 'No Reader') return 'crit';
  return 'warn';
}

function SubscriptionsCard({ c }: { c: CloudConnection }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [stopping, setStopping] = useState<CloudConnectionSubscription | null>(null);
  const patch = useMutation({
    mutationFn: ({ s, monitored }: { s: CloudConnectionSubscription; monitored: boolean }) => api.patch<CloudConnectionSubscription>(`/clouds/azure/subscriptions/${encodeURIComponent(s.subscription_id)}`, { monitored }),
    onSuccess: (row) => {
      qc.setQueryData<CloudConnection>(cloudConnectionKey, (old) => (old ? { ...old, subscriptions: old.subscriptions.map((x) => (x.subscription_id === row.subscription_id ? row : x)) } : old));
      void qc.invalidateQueries({ queryKey: cloudsKey, predicate: (x) => x.queryKey[2] !== 'connection' });
      setStopping(null);
      toast(row.monitored ? `Monitoring ${row.name}: the next inventory reads it.` : `Stopped monitoring ${row.name}; its data was deleted.`);
    },
    onError: (e) => toast(`Could not change the subscription: ${errorMessage(e)}`, 'crit'),
  });
  const columns: Column<CloudConnectionSubscription>[] = [
    {
      id: 'monitored',
      header: 'Monitored',
      srOnlyHeader: true,
      cell: (s) => (
        <input
          type="checkbox"
          checked={s.monitored}
          disabled={patch.isPending || (s.gone && !s.monitored)}
          aria-label={`Monitor ${s.name}`}
          onChange={(e) => (e.target.checked ? patch.mutate({ s, monitored: true }) : setStopping(s))}
          style={{ accentColor: 'var(--accent-strong)', width: 16, height: 16 }}
        />
      ),
    },
    {
      id: 'name',
      header: 'Subscription',
      sortValue: (s) => s.name,
      searchText: (s) => `${s.name} ${s.subscription_id}`,
      className: 'wrap',
      cell: (s) => (
        <>
          <span className="mono">{s.name}</span>{' '}
          <span className="mono muted small" title={s.subscription_id} style={{ whiteSpace: 'nowrap' }}>
            {shortSubscription(s.subscription_id)}
          </span>
          {s.state && s.state !== 'Enabled' && (
            <>
              {' '}
              <Badge tone="warn">{s.state}</Badge>
            </>
          )}
        </>
      ),
    },
    ...ROLE_NAMES.map(
      ([k, name]): Column<CloudConnectionSubscription> => ({
        id: k,
        header: k === 'cost_management_reader' ? 'Cost Mgmt Reader' : name,
        headerText: name,
        sortValue: (s) => s.roles[k],
        cell: (s) => <RoleTick ok={s.roles[k]} role={name} />,
      }),
    ),
    {
      id: 'status',
      header: 'Status',
      sortValue: (s) => s.status,
      className: 'wrap',
      cell: (s) => (
        <>
          <Badge tone={statusTone(s)}>{s.status}</Badge>
          {s.write_roles.length > 0 && <div className="crit-text small">Can write: {s.write_roles.map((w) => w.role).join(', ')}</div>}
          {s.roles_error && <div className="muted small wrap">{s.roles_error}</div>}
        </>
      ),
    },
  ];
  return (
    <section className="card" aria-labelledby="cs-t">
      <div className="card-head">
        <div>
          <h2 id="cs-t">Subscriptions</h2>
          <div className="desc">Every subscription the identity can read. Untick one to stop collecting it.</div>
        </div>
      </div>
      <DataTable
        label="Subscriptions the identity reads"
        what="subscriptions"
        rows={c.subscriptions}
        columns={columns}
        rowKey={(s) => s.subscription_id}
        initialSort={{ id: 'name', dir: 'asc' }}
        empty={
          <EmptyState title="The identity reads no subscription">
            Assign it Reader on a subscription or a management group, then use Check again. New subscriptions are monitored by default.
          </EmptyState>
        }
      />
      <div className="card-foot">
        Reader often reads everything Clouds shows. Olympos switches a part off for a subscription only when Azure refuses its reads (403), and names the role to assign there: Security Reader for Defender, Cost Management Reader for cost. Assign both anyway: some tenants and offers allow those reads only with them.
      </div>
      {stopping && (
        <Modal
          open
          onClose={() => setStopping(null)}
          danger
          eyebrow="Stop monitoring"
          eyebrowTone="crit"
          title={`Stop monitoring ${stopping.name}?`}
          description="Olympos stops collecting this subscription and deletes its resources, AKS clusters, inventory runs, findings (accepted ones too), risky changes and cost now. Tick it again to collect it from scratch at the next inventory. Nothing changes in Azure."
        >
          {patch.error ? <FormError error={patch.error} /> : null}
          <div className="foot-actions">
            <span />
            <div className="inline">
              <button type="button" className="btn" onClick={() => setStopping(null)}>
                Cancel
              </button>
              <button type="button" className="btn danger" disabled={patch.isPending} onClick={() => patch.mutate({ s: stopping, monitored: false })}>
                {patch.isPending ? 'Stopping…' : 'Stop monitoring'}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

// ------------------------------------------------------------ collection

function CollectionCard() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: cloudSettingsKey, queryFn: ({ signal }) => api.get<CloudSettings>('/clouds/settings', undefined, signal) });
  const [open, setOpen] = useState(false);
  const s = q.data;
  return (
    <section className="card" aria-labelledby="ccol-t">
      <div className="card-head">
        <div>
          <h2 id="ccol-t">Collection</h2>
          <div className="desc">How often each monitored subscription&rsquo;s inventory, posture, risky changes and cost are read, and how many resources it keeps.</div>
        </div>
        {s && (
          <button type="button" className="btn sm" onClick={() => setOpen(true)}>
            Change collection
          </button>
        )}
      </div>
      <div className="card-body stack-sm">
        {q.isPending ? (
          <Loading label="Loading the collection settings…" />
        ) : q.isError && !s ? (
          <ErrorState what="the collection settings" error={q.error} onRetry={() => void q.refetch()} />
        ) : (
          <>
            <p style={{ margin: 0 }}>
              Inventory every {plural(s!.inventory_interval_minutes, 'minute')}, at most {s!.max_resources.toLocaleString('en-US')} resources per subscription, at most 4 subscriptions at once.
            </p>
            <p style={{ margin: 0 }}>
              Posture (Olympos rules, Defender, Policy and Advisor) every {plural(s!.posture_interval_minutes, 'minute')}; risky changes from the Activity Log every {plural(s!.changes_interval_minutes, 'minute')}.
            </p>
            <p style={{ margin: 0 }}>Cost from Cost Management every {plural(s!.cost_interval_minutes, 'minute')}; Azure&rsquo;s cost data lags 8 to 24 hours.</p>
          </>
        )}
        <div className="note" role="note">
          Olympos reads through Azure Resource Manager and Azure Resource Graph only. It never calls <span className="mono">list*</span> actions (<span className="mono">listKeys</span>, <span className="mono">listSecrets</span>), so keys and
          connection strings are never read even where Reader would allow it.
        </div>
      </div>
      {open && s && (
        <CollectionDialog
          s={s}
          onClose={() => setOpen(false)}
          onSaved={(v) => {
            qc.setQueryData(cloudSettingsKey, v);
            setOpen(false);
          }}
        />
      )}
    </section>
  );
}

function CollectionDialog({ s, onClose, onSaved }: { s: CloudSettings; onClose: () => void; onSaved: (v: CloudSettings) => void }) {
  const [interval, setInterval_] = useState(String(s.inventory_interval_minutes));
  const [max, setMax] = useState(String(s.max_resources));
  const [posture, setPosture] = useState(String(s.posture_interval_minutes));
  const [changes, setChanges] = useState(String(s.changes_interval_minutes));
  const [cost, setCost] = useState(String(s.cost_interval_minutes));
  const save = useMutation({
    mutationFn: () =>
      api.put<CloudSettings>('/clouds/settings', {
        inventory_interval_minutes: Number(interval),
        max_resources: Number(max),
        posture_interval_minutes: Number(posture),
        changes_interval_minutes: Number(changes),
        cost_interval_minutes: Number(cost),
      }),
    onSuccess: onSaved,
  });
  const fe = (k: string) => fieldError(save.error, k);
  return (
    <Modal open onClose={onClose} eyebrow="Settings › Clouds" title="Change collection" description="Applies to every monitored subscription from its next inventory." closeOnBackdrop={false}>
      <form
        noValidate
        className="stack-sm"
        style={{ gap: 14 }}
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <FormError error={save.error} />
        <Field label="Inventory interval (minutes)" htmlFor="ccol-iv" error={fe('inventory_interval_minutes')} hint="From 5 to 1,440 (24 h); default 15.">
          <input className="in mono" type="number" min={5} max={1440} step={1} {...aria('ccol-iv', fe('inventory_interval_minutes'), true)} value={interval} onChange={(e) => setInterval_(e.target.value)} />
        </Field>
        <Field label="Max resources per subscription" htmlFor="ccol-max" error={fe('max_resources')} hint="From 1,000 to 200,000; default 50,000. A run that reaches it stores what it read and marks the subscription Partly collected.">
          <input className="in mono" type="number" min={1000} max={200000} step={1000} {...aria('ccol-max', fe('max_resources'), true)} value={max} onChange={(e) => setMax(e.target.value)} />
        </Field>
        <Field label="Posture interval (minutes)" htmlFor="ccol-piv" error={fe('posture_interval_minutes')} hint="Olympos rules, Defender, Policy and Advisor. From 15 to 1,440 (24 h); default 60.">
          <input className="in mono" type="number" min={15} max={1440} step={1} {...aria('ccol-piv', fe('posture_interval_minutes'), true)} value={posture} onChange={(e) => setPosture(e.target.value)} />
        </Field>
        <Field label="Risky changes interval (minutes)" htmlFor="ccol-civ" error={fe('changes_interval_minutes')} hint="The Activity Log and resource changes. From 5 to 1,440 (24 h); default 15.">
          <input className="in mono" type="number" min={5} max={1440} step={1} {...aria('ccol-civ', fe('changes_interval_minutes'), true)} value={changes} onChange={(e) => setChanges(e.target.value)} />
        </Field>
        <Field label="Cost interval (minutes)" htmlFor="ccol-cost" error={fe('cost_interval_minutes')} hint="Cost Management: the daily cost, the forecast and the budgets. From 60 to 1,440 (24 h); default 360 (6 h).">
          <input className="in mono" type="number" min={60} max={1440} step={1} {...aria('ccol-cost', fe('cost_interval_minutes'), true)} value={cost} onChange={(e) => setCost(e.target.value)} />
        </Field>
        <div className="foot-actions">
          <span />
          <div className="inline">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn pri" disabled={save.isPending}>
              {save.isPending ? 'Saving…' : 'Save'}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}
