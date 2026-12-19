import type { ReactNode } from 'react';
import { Link } from '@tanstack/react-router';
import { useMaybeMe } from '../../auth/me';
import type { RefreshControlProps } from '../../ui/RefreshControl';
import { PageHead } from '../../ui/status';

const SECTIONS = [
  { to: '/settings', label: 'Access', key: 'access' },
  // Local accounts; hidden in entra mode.
  { to: '/settings/users', label: 'Users', key: 'users' },
  { to: '/settings/notifications', label: 'Notifications', key: 'notifications' },
  // Outgoing email (SMTP); global admins only.
  { to: '/settings/email', label: 'Email', key: 'email' },
  { to: '/settings/destinations', label: 'Destinations', key: 'destinations' },
  { to: '/settings/registries', label: 'Registries', key: 'registries' },
  { to: '/settings/clusters', label: 'Clusters & agents', key: 'clusters' },
  // NATS workloads the agents found (read-only).
  { to: '/settings/queues', label: 'Queues', key: 'queues' },
  // The Azure connection; global admins only.
  { to: '/settings/clouds', label: 'Clouds', key: 'clouds' },
  { to: '/settings/synthetic', label: 'Synthetic monitoring', key: 'synthetic' },
  // Restore test runners; global admins only.
  { to: '/settings/restore-runners', label: 'Restore runners', key: 'runners' },
] as const;

export type SettingsSection = (typeof SECTIONS)[number]['key'];

/** `refresh`: only sections that show collected data (Clusters & agents, Queues, Clouds), never a pure settings form. */
export function SettingsLayout({ current, sub, actions, refresh, children }: { current: SettingsSection; sub: ReactNode; actions?: ReactNode; refresh?: RefreshControlProps; children: ReactNode }) {
  const me = useMaybeMe();
  const sections = SECTIONS.filter((s) => (s.key !== 'users' || me?.auth_mode === 'local') && ((s.key !== 'email' && s.key !== 'runners' && s.key !== 'clouds') || !!me?.permissions.admin_global));
  return (
    <>
      <PageHead title="Settings" sub={sub} actions={actions} refresh={refresh} />
      <div className="settings-grid">
        <nav className="side card" aria-label="Settings sections">
          {sections.map((s) => (
            <Link key={s.key} to={s.to} className={current === s.key ? 'on' : undefined} aria-current={current === s.key ? 'page' : undefined} activeOptions={{ exact: true }}>
              {s.label}
            </Link>
          ))}
        </nav>
        <div className="settings-content">{children}</div>
      </div>
    </>
  );
}
