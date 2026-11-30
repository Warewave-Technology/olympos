// DEV-ONLY fixtures and handlers for local accounts (Settings › Users and the account page,
// docs/design/local-auth.md). The mock runs in local mode with
// localStorage.setItem('olympos.mock.authMode', 'local').
import type { Account, LocalUser, Role } from '../api/types';
import * as db from './db';
import type { MockReq, MockRes } from './handlers';

type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;
const ok = (body: unknown, status = 200): MockRes => ({ status, body });
const notFound = (): MockRes => ({ status: 404, body: { error: 'not found' } });
const invalid = (fields: Record<string, string>): MockRes => ({ status: 422, body: { error: 'invalid input', fields } });
const H = 3_600_000;
const D = 24 * H;
const at = (ms: number) => new Date(Date.now() - ms).toISOString();
const policy = { min_password: 14, max_password: 128, session_absolute: '8h', session_idle: '30m', inactivity_stale_days: 90, invite_ttl: '24h' };

function user(username: string, name: string, email: string, roles: Role[], o: Partial<LocalUser> = {}): LocalUser {
  return {
    id: db.stableId('user-' + username),
    principal_id: username === 'yigit' ? db.people.yigit.id : db.stableId('principal-' + username),
    username,
    display_name: name,
    email,
    status: 'active',
    locked: false,
    locked_until: null,
    failed_count: 0,
    mfa_enrolled: true,
    password_set: true,
    password_changed_at: at(26 * D),
    last_login_at: at(2 * H),
    created_at: at(48 * D),
    created_by_name: 'Yiğit Başalma',
    disabled_at: null,
    disabled_by_name: '',
    link_expires_at: null,
    link_purpose: '',
    recovery_codes_left: 10,
    roles,
    sessions: 1,
    ...o,
  };
}

export const users: LocalUser[] = [
  user('yigit', 'Yiğit Başalma', 'yigit@contoso.com', ['admin', 'vault-maker', 'vault-approver'], { created_by_name: '', recovery_codes_left: 9 }),
  user('selin', 'Selin Aksoy', 'selin@contoso.com', ['vault-maker', 'vault-approver'], { sessions: 2, recovery_codes_left: 8 }),
  user('mert', 'Mert Kaya', 'mert@contoso.com', ['vault-maker'], {
    status: 'invited', mfa_enrolled: false, password_set: false, password_changed_at: null, last_login_at: null, sessions: 0, recovery_codes_left: 0,
    link_expires_at: new Date(Date.now() + 23 * H).toISOString(), link_purpose: 'invite',
  }),
  user('ayse', 'Ayşe Yılmaz', 'cto@contoso.com', ['viewer'], { last_login_at: at(27 * D), sessions: 0 }),
  user('can', 'Can Demir', 'can@contoso.com', ['operator'], { locked: true, locked_until: new Date(Date.now() + 12 * 60_000).toISOString(), failed_count: 0, sessions: 0 }),
  user('deniz', 'Deniz Öztürk', 'deniz@contoso.com', ['viewer'], { status: 'stale', last_login_at: at(100 * D), sessions: 0 }),
  user('ozan', 'Ozan Er', 'ozan@contoso.com', [], { status: 'disabled', disabled_at: at(30 * D), disabled_by_name: 'yigit', sessions: 0 }),
];

const link = () => `${window.location.origin}/setup#k=${db.uuid().replace(/-/g, '')}mock`;
const byId = (id: string) => users.find((u) => u.id === id);
const sessions = [
  { id: 'a1b2c3d4e5f60718', created_at: at(20 * 60_000), last_seen_at: new Date().toISOString(), expires_at: new Date(Date.now() + 7 * H).toISOString(), user_agent: 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0', ip: '10.20.4.17', current: true },
  { id: '0f1e2d3c4b5a6978', created_at: at(13 * H), last_seen_at: at(7 * H), expires_at: new Date(Date.now() + H).toISOString(), user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15', ip: '10.20.7.3', current: false },
];

export const localUserRoutes: [string, string, Handler][] = [
  ['GET', '/users', () => ok({ items: users, policy })],
  [
    'POST',
    '/users',
    (r) => {
      const username = String(r.body?.username ?? '');
      if (!/^[a-z][a-z0-9._-]{1,31}$/.test(username)) return invalid({ username: '2 to 32 characters: lowercase letters, digits, dot, dash or underscore, starting with a letter.' });
      if (users.some((u) => u.username === username)) return invalid({ username: 'This username exists or existed; usernames are never reused.' });
      const u = user(username, r.body?.display_name || username, String(r.body?.email ?? '').toLowerCase(), [], {
        status: 'invited', mfa_enrolled: false, password_set: false, password_changed_at: null, last_login_at: null, created_at: new Date().toISOString(), sessions: 0,
        recovery_codes_left: 0, link_expires_at: new Date(Date.now() + D).toISOString(), link_purpose: 'invite',
      });
      users.push(u);
      db.record('user.created', 'local_user', username, `invited ${username}`);
      return ok({ user: u, setup_link: link() }, 201);
    },
  ],
  [
    'POST',
    '/users/:id/link',
    (r, p) => {
      const u = byId(p.id);
      if (!u) return notFound();
      if (u.principal_id === db.people.yigit.id) return { status: 403, body: { error: 'you cannot do this to your own account here; use your account page, another admin, or the server CLI' } };
      u.link_expires_at = new Date(Date.now() + D).toISOString();
      u.link_purpose = r.body?.purpose;
      u.sessions = 0;
      return ok({ setup_link: link(), expires_in: '24h' });
    },
  ],
  ...(['unlock', 'disable', 'enable', 'sign-out'] as const).map(
    (a): [string, string, Handler] => [
      'POST',
      `/users/:id/${a}`,
      (_r, p) => {
        const u = byId(p.id);
        if (!u) return notFound();
        if (a === 'unlock') Object.assign(u, { locked: false, locked_until: null, failed_count: 0 });
        if (a === 'disable') Object.assign(u, { status: 'disabled', disabled_at: new Date().toISOString(), disabled_by_name: 'yigit', sessions: 0 });
        if (a === 'enable') Object.assign(u, { status: u.password_set ? 'active' : 'invited', disabled_at: null, last_login_at: u.status === 'stale' ? new Date().toISOString() : u.last_login_at });
        if (a === 'sign-out') u.sessions = 0;
        db.record(`user.${a.replace('-', '_')}`, 'local_user', u.username, a);
        return { status: 204 };
      },
    ],
  ),
  ['GET', '/account', (): MockRes => ok({ user: users[0], sessions, policy } satisfies Account)],
  ['PATCH', '/account', (r) => ((users[0].display_name = r.body?.display_name || users[0].display_name), { status: 204 })],
  [
    'POST',
    '/account/password',
    (r) => {
      if (r.body?.code?.length !== 6) return { status: 422, body: { error: 'The password or the code is incorrect, or the code was already used' } };
      if ([...(r.body?.new_password ?? '')].length < 14) return invalid({ new_password: 'Use at least 14 characters.' });
      users[0].password_changed_at = new Date().toISOString();
      sessions.splice(1);
      return { status: 204 };
    },
  ],
  [
    'POST',
    '/account/recovery-codes',
    () => {
      users[0].recovery_codes_left = 10;
      const c = () => Array.from({ length: 4 }, () => '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[Math.floor(Math.random() * 32)]).join('');
      return ok({ recovery_codes: Array.from({ length: 10 }, () => `${c()}-${c()}`) });
    },
  ],
  [
    'DELETE',
    '/account/sessions/:id',
    (_r, p) => {
      const i = sessions.findIndex((s) => s.id === p.id && !s.current);
      if (i < 0) return notFound();
      sessions.splice(i, 1);
      return { status: 204 };
    },
  ],
];
