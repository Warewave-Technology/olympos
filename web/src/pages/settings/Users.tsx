import { useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { Channel, ItemList, LocalUser, SignInPolicy } from '../../api/types';
import { useCan, useMe } from '../../auth/me';
import { ago, shortDate, timeLeft } from '../../lib/format';
import { DataTable, type Column } from '../../ui/DataTable';
import { Badge, Chip, CopyButton, EmptyState, Field, FormError, Modal, aria, fieldError, useToast } from '../../ui/kit';
import { SettingsLayout } from './SettingsLayout';

type UsersResp = ItemList<LocalUser> & { policy: SignInPolicy };

/** The status column of a user (Active, Invited, Locked, Stale, Disabled). */
export function UserStatus({ u, now = Date.now() }: { u: LocalUser; now?: number }) {
  if (u.status === 'disabled') return <Badge tone="mute">Disabled{u.disabled_by_name ? ` · by ${u.disabled_by_name}` : ''}</Badge>;
  if (u.status === 'stale') return <Badge tone="warn">Stale · no sign-in for {u.last_login_at ? ago(u.last_login_at, now) : 'a long time'}</Badge>;
  if (u.locked) return <Badge tone="crit">Locked{u.locked_until ? ` · ${timeLeft(u.locked_until, now)}` : ''}</Badge>;
  if (u.status === 'invited') {
    if (!u.link_expires_at || Date.parse(u.link_expires_at) < now) return <Badge tone="warn">Invited · link expired</Badge>;
    return <Badge tone="info">Invited · link {timeLeft(u.link_expires_at, now)}</Badge>;
  }
  return <Badge tone="ok">Active</Badge>;
}

const needsAttention = (u: LocalUser) => u.status !== 'active' || u.locked;

/** Settings › Users (local mode, docs/design/local-auth.md §9): local accounts, invite, resets. */
export function UsersPage() {
  const canAdmin = useCan('admin_global');
  const me = useMe();
  const usersQ = useQuery({ queryKey: ['users'], queryFn: () => api.get<UsersResp>('/users'), enabled: canAdmin });
  const chanQ = useQuery({ queryKey: ['channels'], queryFn: () => api.get<ItemList<Channel>>('/notifications/channels'), enabled: canAdmin });
  const channel = chanQ.data?.items.find((c) => c.routes.includes('user.created'))?.name;
  const [inviting, setInviting] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  const [filter, setFilter] = useState<'all' | 'active' | 'attention'>('all');
  const users = usersQ.data?.items;
  const shown = useMemo(() => users?.filter((u) => filter === 'all' || (filter === 'active' ? !needsAttention(u) : needsAttention(u))), [users, filter]);
  const selected = users?.find((u) => u.id === sel) ?? null;

  if (!canAdmin) {
    return (
      <SettingsLayout current="users" sub="Local accounts">
        <EmptyState title="Admins only">Only admins with scope all manage local users.</EmptyState>
      </SettingsLayout>
    );
  }
  const columns: Column<LocalUser>[] = [
    {
      id: 'user',
      header: 'User',
      sortValue: (u) => u.username,
      searchText: (u) => `${u.username} ${u.display_name} ${u.email}`,
      cell: (u) => (
        <>
          <div>{u.display_name}</div>
          <div className="muted small">
            <span className="mono">{u.username}</span>
            {u.email && <> · {u.email}</>}
          </div>
        </>
      ),
    },
    { id: 'roles', header: 'Roles', className: 'wrap', cell: (u) => (u.roles?.length ? u.roles.map((r) => <Chip key={r}>{r}</Chip>) : <span className="muted">—</span>) },
    { id: 'mfa', header: 'MFA', cell: (u) => (u.mfa_enrolled ? <Badge tone="ok">TOTP</Badge> : <Badge tone="mute">Not set up</Badge>) },
    { id: 'last', header: 'Last sign-in', sortValue: (u) => u.last_login_at ?? '', defaultDir: 'desc', className: 'mono', cell: (u) => (u.last_login_at ? shortDate(u.last_login_at) : '—') },
    { id: 'status', header: 'Status', sortValue: (u) => (needsAttention(u) ? 0 : 1), cell: (u) => <UserStatus u={u} /> },
    {
      id: 'actions',
      header: 'Actions',
      srOnlyHeader: true,
      align: 'actions',
      cell: (u) =>
        u.principal_id === me.principal.id ? (
          <span className="muted small">you</span>
        ) : (
          <button type="button" className="btn sm" onClick={() => setSel(u.id)} aria-label={`Manage ${u.username}`}>
            Manage
          </button>
        ),
    },
  ];
  const counts = { all: users?.length ?? 0, active: users?.filter((u) => !needsAttention(u)).length ?? 0, attention: users?.filter(needsAttention).length ?? 0 };
  const p = usersQ.data?.policy;
  return (
    <SettingsLayout current="users" sub={<>Sign-in mode <span className="mono">local</span> · Entra ID sign-in is off</>}>
      <section className="card" aria-labelledby="users-t">
        <div className="card-head">
          <div>
            <h2 id="users-t">Local users</h2>
            <div className="desc">
              Only admins create users.{channel ? <> Every account change is posted to <span className="mono">{channel}</span>.</> : ' Every account change is in the activity log.'} Roles are set on
              the Access tab.
            </div>
          </div>
          <button type="button" className="btn pri" onClick={() => setInviting(true)}>
            Invite user
          </button>
        </div>
        <div className="pills" role="group" aria-label="Filter users" style={{ padding: '0 20px 10px' }}>
          {(['all', 'active', 'attention'] as const).map((f) => (
            <button key={f} type="button" className="pill" aria-pressed={filter === f} onClick={() => setFilter(f)}>
              {f === 'all' ? 'All' : f === 'active' ? 'Active' : 'Needs attention'} · {counts[f]}
            </button>
          ))}
        </div>
        <DataTable
          label="Local users"
          what="users"
          rows={shown}
          loading={usersQ.isPending}
          error={usersQ.isError ? usersQ.error : undefined}
          onRetry={() => usersQ.refetch()}
          rowKey={(u) => u.id}
          columns={columns}
          initialSort={{ id: 'user', dir: 'asc' }}
          empty={<EmptyState title="No users">Invite the first user. The server CLI creates the first admin.</EmptyState>}
        />
        <div className="card-foot">
          Users inactive for {p?.inactivity_stale_days ?? 90} days become stale and their grants stop working until an admin reactivates them. Removed users are kept as
          disabled so history stays readable; usernames are never reused.
        </div>
      </section>

      {p && (
        <section className="card pad" aria-labelledby="policy-t">
          <h2 id="policy-t" className="section-title">
            Sign-in policy
          </h2>
          <dl className="kv">
            <dt>Mode</dt>
            <dd>
              <span className="mono">local</span> · set in the server configuration. Changing it needs <span className="mono">olympos-server auth set-mode</span> on the server.
            </dd>
            <dt>Password</dt>
            <dd>
              At least {p.min_password} characters · checked against common passwords and the person’s name · argon2id
            </dd>
            <dt>Two-step verification</dt>
            <dd>Required for everyone (TOTP) · 10 recovery codes</dd>
            <dt>Lockout</dt>
            <dd>5 failed attempts → 15 min, doubling · per-IP limit 20/min</dd>
            <dt>Sessions</dt>
            <dd>
              {p.session_absolute} absolute · {p.session_idle} idle · all sessions end on a password or MFA reset
            </dd>
          </dl>
        </section>
      )}

      {selected && <UserDialog u={selected} ttl={p?.invite_ttl ?? '24h'} onClose={() => setSel(null)} />}
      {inviting && <InviteDialog ttl={p?.invite_ttl ?? '24h'} onClose={() => setInviting(false)} />}
    </SettingsLayout>
  );
}

/** The one-time link, shown once with what to do with it. */
function LinkBox({ link, who, ttl, what }: { link: string; who: string; ttl: string; what: string }) {
  return (
    <div className="stack-sm">
      <div className="note ok" role="status">
        Send this link to {who} yourself.
      </div>
      <div className="boxed mono" style={{ wordBreak: 'break-all', padding: 10, fontSize: 12.5 }} data-testid="setup-link">
        {link}
      </div>
      <p className="muted small" style={{ margin: 0 }}>
        Works once, expires in {ttl}. It is shown only now and is not emailed, so pass it through a channel you trust. {who} {what}.
      </p>
      <div className="inline">
        <CopyButton text={link} label="Copy link" className="btn" />
      </div>
    </div>
  );
}

function InviteDialog({ ttl, onClose }: { ttl: string; onClose: () => void }) {
  const qc = useQueryClient();
  const [username, setUsername] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const first = useRef<HTMLInputElement>(null);
  const create = useMutation({
    mutationFn: () => api.post<{ user: LocalUser; setup_link: string }>('/users', { username: username.trim().toLowerCase(), display_name: name.trim(), email: email.trim() }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
  const fe = (n: string) => fieldError(create.error, n);
  if (create.data) {
    return (
      <Modal open onClose={onClose} eyebrow="Users" title="User created" closeOnBackdrop={false}>
        <LinkBox link={create.data.setup_link} who={create.data.user.display_name} ttl={ttl} what="sets a password and an authenticator, then you grant roles on the Access tab" />
        <div className="end">
          <button type="button" className="btn pri" onClick={onClose}>
            Done
          </button>
        </div>
      </Modal>
    );
  }
  return (
    <Modal open onClose={onClose} eyebrow="Users" title="Invite user" description="Creates the account and a one-time setup link. Olympos never emails it." initialFocus={first}>
      <form
        className="stack-sm"
        style={{ gap: 16 }}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <Field label="Username" htmlFor="iu-user" error={fe('username')} hint="Lowercase letters, digits, . _ -; it never changes and is never reused.">
          <input ref={first} className="in mono" {...aria('iu-user', fe('username'), true)} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} />
        </Field>
        <Field label="Display name" htmlFor="iu-name" error={fe('display_name')}>
          <input className="in" {...aria('iu-name', fe('display_name'))} value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" />
        </Field>
        <Field label={<>Email <span className="muted">· optional</span></>} htmlFor="iu-email" error={fe('email')} hint="For notifications and reports later. Not used to sign in.">
          <input className="in" type="email" {...aria('iu-email', fe('email'), true)} value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="off" />
        </Field>
        <FormError error={create.error && !fe('username') && !fe('email') && !fe('display_name') ? create.error : null} />
        <div className="end">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn pri" disabled={create.isPending || !username.trim()}>
            Create user
          </button>
        </div>
      </form>
    </Modal>
  );
}

type Act = 'invite' | 'password_reset' | 'mfa_reset' | 'unlock' | 'disable' | 'enable' | 'sign-out';

function UserDialog({ u, ttl, onClose }: { u: LocalUser; ttl: string; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const [confirm, setConfirm] = useState<Act | null>(null);
  const run = useMutation({
    mutationFn: async (a: Act) => {
      if (a === 'invite' || a === 'password_reset' || a === 'mfa_reset') return api.post<{ setup_link: string }>(`/users/${u.id}/link`, { purpose: a });
      await api.post(`/users/${u.id}/${a}`);
      return null;
    },
    onSuccess: (r, a) => {
      void qc.invalidateQueries({ queryKey: ['users'] });
      if (!r) {
        toast(DONE[a].replace('{u}', u.username));
        setConfirm(null);
      }
    },
  });
  const link = run.data?.setup_link;
  const what: Record<string, string> = {
    invite: 'sets a password and an authenticator',
    password_reset: 'chooses a new password; their authenticator stays',
    mfa_reset: 'enrolls a new authenticator and gets new recovery codes; their password stays',
  };
  return (
    <Modal open onClose={onClose} eyebrow="Users" title={<>{u.display_name} · <span className="mono">{u.username}</span></>} closeOnBackdrop={!link}>
      {link && run.variables ? (
        <>
          <LinkBox link={link} who={u.display_name} ttl={ttl} what={what[run.variables]} />
          <div className="end">
            <button type="button" className="btn pri" onClick={onClose}>
              Done
            </button>
          </div>
        </>
      ) : confirm ? (
        <div className="stack-sm">
          <div className={`note ${confirm === 'disable' ? 'crit' : 'warn'}`}>{CONFIRM[confirm].replace('{u}', u.username)}</div>
          <FormError error={run.error} />
          <div className="end">
            <button type="button" className="btn" onClick={() => setConfirm(null)}>
              Cancel
            </button>
            <button type="button" className={`btn ${confirm === 'disable' ? 'danger' : 'pri'}`} disabled={run.isPending} onClick={() => run.mutate(confirm)}>
              {LABEL[confirm]}
            </button>
          </div>
        </div>
      ) : (
        <div className="stack-sm">
          <div className="inline-sm">
            <UserStatus u={u} />
            {u.email && <span className="muted small">{u.email}</span>}
          </div>
          <p className="muted small" style={{ margin: 0 }}>
            Created {shortDate(u.created_at)}
            {u.created_by_name ? ` by ${u.created_by_name}` : ' by the server CLI'}
            {u.password_changed_at && ` · password changed ${shortDate(u.password_changed_at)}`}
            {` · ${u.sessions ?? 0} active session${u.sessions === 1 ? '' : 's'}`}
            {u.mfa_enrolled && ` · ${u.recovery_codes_left} of 10 recovery codes left`}
          </p>
          <div className="inline" style={{ flexWrap: 'wrap' }}>
            {u.status === 'invited' && (
              <button type="button" className="btn" onClick={() => run.mutate('invite')} disabled={run.isPending}>
                New link
              </button>
            )}
            {u.locked && (
              <button type="button" className="btn" onClick={() => run.mutate('unlock')} disabled={run.isPending}>
                Unlock
              </button>
            )}
            {u.status !== 'invited' && u.status !== 'disabled' && (
              <>
                <button type="button" className="btn" onClick={() => setConfirm('password_reset')}>
                  Reset password
                </button>
                <button type="button" className="btn" onClick={() => setConfirm('mfa_reset')}>
                  Reset two-step verification
                </button>
                <button type="button" className="btn" onClick={() => setConfirm('sign-out')} disabled={!u.sessions}>
                  Sign out everywhere
                </button>
              </>
            )}
            {(u.status === 'disabled' || u.status === 'stale') && (
              <button type="button" className="btn pri" onClick={() => run.mutate('enable')} disabled={run.isPending}>
                {u.status === 'stale' ? 'Reactivate' : 'Enable'}
              </button>
            )}
            {u.status !== 'disabled' && (
              <button type="button" className="btn danger" onClick={() => setConfirm('disable')}>
                Disable user
              </button>
            )}
          </div>
          <FormError error={run.error} />
          <p className="muted small" style={{ margin: 0 }}>
            Resets create a one-time link for the user and end their sessions. You cannot reset your own account here; another admin or the server CLI must do it.
          </p>
        </div>
      )}
    </Modal>
  );
}

const LABEL: Record<Act, string> = {
  invite: 'New link',
  password_reset: 'Reset password',
  mfa_reset: 'Reset two-step verification',
  unlock: 'Unlock',
  disable: 'Disable user',
  enable: 'Enable',
  'sign-out': 'Sign out everywhere',
};
const CONFIRM: Record<Act, string> = {
  invite: '',
  password_reset: '{u}’s password stops working now and their sessions end. You get a one-time link to give them.',
  mfa_reset: '{u}’s authenticator and recovery codes stop working now and their sessions end. You get a one-time link to give them.',
  unlock: '',
  disable: '{u} is signed out everywhere and their grants stop working. You can enable them again later.',
  enable: '',
  'sign-out': 'Every session of {u} ends now.',
};
const DONE: Record<Act, string> = {
  invite: '',
  password_reset: '',
  mfa_reset: '',
  unlock: '{u} is unlocked.',
  disable: '{u} is disabled.',
  enable: '{u} is enabled.',
  'sign-out': '{u} is signed out everywhere.',
};
