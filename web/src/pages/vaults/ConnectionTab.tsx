// The Connection tab of a vault: how Olympos reaches it and with which mounts. A vault that is not configured (or
// cannot be indexed) is explained here, and only admins get Configure, which opens the configure dialog.
import { useState } from 'react';
import type { Vault } from '../../api/types';
import { useCan } from '../../auth/me';
import { ago, dateTime } from '../../lib/format';
import { Badge, Chip } from '../../ui/kit';
import { VaultStatusBadge, providerName } from '../../ui/vault';
import { VaultConfigureDialog } from '../VaultDialogs';

export function ConnectionTab({ vault: v }: { vault: Vault }) {
  const canAdmin = useCan('admin');
  const [configuring, setConfiguring] = useState(false);
  const provider = v.provider === 'openbao' ? 'OpenBao' : 'Vault';
  const configurable = canAdmin && v.status !== 'configured' && v.status !== 'gone';
  const v2 = v.kv_mounts.filter((m) => m.version === 2 && m.managed);
  const v1 = v.kv_mounts.filter((m) => m.version === 1);

  return (
    <>
      <section className="card" aria-labelledby="conn-t">
        <div className="card-head">
          <div>
            {v.status !== 'configured' && <div className="eyebrow">{v.status === 'discovered' ? 'Discovered' : v.status === 'error' ? 'Error' : 'Gone'}</div>}
            <h2 id="conn-t">{v.status === 'configured' ? 'Connection' : v.status === 'discovered' ? 'Not configured yet' : v.status === 'error' ? 'Olympos cannot index this vault' : 'No longer reported'}</h2>
          </div>
          {configurable && (
            <button type="button" className="btn pri" onClick={() => setConfiguring(true)}>
              Configure
            </button>
          )}
        </div>
        <div className="stack" style={{ padding: '16px 20px 20px' }}>
          {v.status === 'discovered' && (
            <p className="muted" style={{ margin: 0 }}>
              Olympos found this {provider} by annotation but has no access yet. Configuring it creates a narrow <span className="mono">olympos</span> policy and AppRole; the root token is used once and not stored.
            </p>
          )}
          {v.status === 'error' && <div className="note crit">{v.last_error || 'The last index refresh failed.'} Check that the AppRole secret_id in Key Vault is valid, or configure the vault again.</div>}
          {v.status === 'gone' && <div className="note warn">The agent no longer reports this Service. If it moved, check the annotation on the new Service.</div>}
          {!canAdmin && v.status === 'discovered' && (
            <p className="muted small" style={{ margin: 0 }}>
              An Olympos admin must configure this vault.
            </p>
          )}
          <dl className="dl">
            <dt>Status</dt>
            <dd>
              <VaultStatusBadge v={v} />
            </dd>
            <dt>Service</dt>
            <dd className="mono">
              {v.target.service}.{v.target.namespace}.svc:{v.target.port}
            </dd>
            <dt>Provider</dt>
            <dd>
              {providerName(v.provider)}
              {v.version ? ` ${v.version}` : ''}
            </dd>
            {v.status !== 'discovered' && (
              <>
                <dt>Managed mounts</dt>
                <dd>{v2.length ? v2.map((m) => <Chip key={m.path}>{m.path}</Chip>) : <span className="muted">None. Configure the vault again and select at least one KV v2 mount.</span>}</dd>
                {v1.length > 0 && (
                  <>
                    <dt>KV v1 mounts</dt>
                    <dd>
                      {v1.map((m) => (
                        <Chip key={m.path}>{m.path}</Chip>
                      ))}{' '}
                      <Badge tone="mute">Read-only</Badge>
                      <div className="muted small" style={{ marginTop: 4 }}>
                        Read-only, keys not listed. Upgrade to KV v2 to manage this mount.
                      </div>
                    </dd>
                  </>
                )}
                <dt>Configured</dt>
                <dd>{v.configured_at ? `${dateTime(v.configured_at)}${v.configured_by_name ? ` by ${v.configured_by_name}` : ''}` : '—'}</dd>
                <dt>AppRole secret rotated</dt>
                <dd>{v.secret_id_rotated_at ? ago(v.secret_id_rotated_at) : '—'}</dd>
                <dt>Last index</dt>
                <dd>{v.last_index_at ? ago(v.last_index_at) : 'not indexed yet'}</dd>
              </>
            )}
          </dl>
        </div>
      </section>
      {configuring && <VaultConfigureDialog open onClose={() => setConfiguring(false)} vault={v} />}
    </>
  );
}
