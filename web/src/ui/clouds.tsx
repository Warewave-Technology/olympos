// Shared parts of the Clouds pages (SPEC §22, docs/design/clouds-*.html): the query keys, the provider tabs, the
// write-access banner of the self-check, the attention and role cells. Every Azure-provided string (names, tags,
// roles, scopes, types) is rendered as React text: never as HTML and never as a link target.
import { Link } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import type { CloudAttention, CloudRoles, CloudSubscriptionList, CloudSubscriptionRow, CloudWriteRole, Environment } from '../api/types';
import { plural, shortId } from '../lib/format';
import { envTone } from './EnvBadge';
import { IconCheck } from './icons';
import { Badge, type Tone } from './kit';
import type { RefreshKeys } from './RefreshControl';

export const cloudsKey = ['clouds'] as const;
export const cloudStatusKey = ['clouds', 'status'] as const;
export const cloudSubscriptionsKey = ['clouds', 'azure', 'subscriptions'] as const;
export const cloudSubscriptionKey = (id: string) => ['clouds', 'azure', 'subscription', id] as const;
export const cloudConnectionKey = ['clouds', 'azure', 'connection'] as const;
export const cloudSettingsKey = ['clouds', 'settings'] as const;

/** What Refresh re-reads on the Clouds overview. */
export const CLOUDS_REFRESH_KEYS = [cloudSubscriptionsKey, cloudStatusKey] as const satisfies RefreshKeys;
/** What Refresh re-reads on a subscription's pages: the subscription (with its inventory), then the list (the banner). */
export const cloudSubscriptionRefreshKeys = (id: string) => [cloudSubscriptionKey(id), cloudSubscriptionsKey] as const satisfies RefreshKeys;

export function useCloudSubscriptions() {
  return useQuery({ queryKey: cloudSubscriptionsKey, queryFn: ({ signal }) => api.get<CloudSubscriptionList>('/clouds/azure/subscriptions', undefined, signal) });
}

/** "8f21…c04a": the first and last four characters of a subscription ID. */
export function shortSubscription(id: string): string {
  return shortId(id, 4, 4);
}

/** The provider tabs: Azure now; AWS and GCP later. */
export function ProviderTabs({ azure }: { azure: number | undefined }) {
  return (
    <nav className="tabs" aria-label="Cloud providers">
      <Link to="/clouds" className="on" aria-current="page">
        Azure{azure !== undefined ? ` · ${plural(azure, 'subscription')}` : ''}
      </Link>
      <button type="button" disabled title="Not supported yet">
        AWS · later
      </button>
      <button type="button" disabled title="Not supported yet">
        GCP · later
      </button>
    </nav>
  );
}

/** The environment of a subscription (its env tag); No env is treated as production. */
export function CloudEnvBadge({ environment }: { environment: Environment }) {
  const noEnv = environment.label === 'No env';
  return (
    <Badge tone={envTone(environment)} title={noEnv ? 'No env tag: treated as production' : undefined}>
      {environment.label}
    </Badge>
  );
}

/**
 * The self-check's banner (SPEC §22.4): the identity Olympos uses holds a role that can write. Collection goes on and
 * Clouds still never writes; the admin should remove the assignment.
 */
export function WriteAccessBanner({ roles }: { roles: CloudWriteRole[] | undefined }) {
  if (!roles || roles.length === 0) return null;
  const [first, ...rest] = roles;
  return (
    <div className="note warn" role="note" aria-label="Write access">
      <b>Olympos&rsquo;s Azure identity can write.</b> It holds <b>{first.role}</b> on <span className="mono wrap">{first.scope}</span>
      {rest.length > 0 && <> (+{rest.length} more)</>}
      {first.actions.length > 0 && (
        <>
          , which allows <span className="mono">{first.actions.join(', ')}</span>
        </>
      )}
      . Clouds still never writes: every call goes through a read-only allowlist. Remove the assignment and keep Reader, Security Reader and Cost Management Reader only.
    </div>
  );
}

export const ATTENTION_LABEL: Record<CloudAttention, string> = {
  aks_not_in_olympos: 'AKS not in Olympos',
  missing_role: 'Reader missing',
  partly_collected: 'Partly collected',
  collection_failed: 'Collection failed',
};
const ATTENTION_TONE: Record<CloudAttention, Tone> = { aks_not_in_olympos: 'warn', missing_role: 'crit', partly_collected: 'warn', collection_failed: 'crit' };

/** The attention badges of a subscription, in the order the server gives them. */
export function CloudAttentionBadges({ s }: { s: Pick<CloudSubscriptionRow, 'attention' | 'aks_not_in_olympos'> }) {
  if (s.attention.length === 0) return null;
  return (
    <span className="inline-sm wrap-gap">
      {s.attention.map((a) => (
        <Badge key={a} tone={ATTENTION_TONE[a] ?? 'mute'}>
          {a === 'aks_not_in_olympos' ? `${s.aks_not_in_olympos} ${ATTENTION_LABEL[a]}` : (ATTENTION_LABEL[a] ?? a)}
        </Badge>
      ))}
    </span>
  );
}

/** The three roles Clouds asks for, as the role matrix names them. */
export const ROLE_NAMES: [keyof CloudRoles, string][] = [
  ['reader', 'Reader'],
  ['security_reader', 'Security Reader'],
  ['cost_management_reader', 'Cost Management Reader'],
];

/** A tick when the role is assigned, a dash when not; both with a text alternative. */
export function RoleTick({ ok, role }: { ok: boolean; role: string }) {
  return ok ? (
    <IconCheck className="ico ico-ok" label={`${role}: assigned`} />
  ) : (
    <span className="muted" role="img" aria-label={`${role}: not assigned`}>
      —
    </span>
  );
}

/** The roles of a subscription, compact: three ticks when all are assigned, else what is missing. */
export function RolesCell({ roles }: { roles: CloudRoles }) {
  if (!roles.reader) return <Badge tone="crit">No Reader</Badge>;
  if (!roles.security_reader && !roles.cost_management_reader) return <Badge tone="warn">Reader only</Badge>;
  return (
    <span className="inline-sm" style={{ gap: 2 }}>
      {ROLE_NAMES.map(([k, name]) => (
        <RoleTick key={k} ok={roles[k]} role={name} />
      ))}
    </span>
  );
}
