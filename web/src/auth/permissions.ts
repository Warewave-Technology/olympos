import type { Me, Permission, Role } from '../api/types';

/** True when the signed-in user has the permission anywhere in scope. Unknown → false (hide). */
export function can(me: Me | null | undefined, perm: Permission): boolean {
  return Boolean(me?.permissions?.[perm]);
}

const ORDER: Role[] = ['admin', 'operator', 'vault-maker', 'vault-approver', 'synthetic-editor', 'security-admin', 'report-admin', 'viewer'];

/**
 * The roles for the sidebar footer ("admin · Entra ID", "operator, vault-approver · Entra ID"). Roles are not
 * ordered (operator and vault-approver allow different things), so every role is shown; admin includes all
 * the others and viewer is implied by any of them, so those are left out.
 */
export function primaryRole(me: Me | null | undefined): string {
  const roles = me?.roles ?? [];
  if (roles.includes('admin')) return 'admin';
  const shown = ORDER.filter((r) => roles.includes(r) && r !== 'viewer');
  if (shown.length > 0) return shown.join(', ');
  return roles.includes('viewer') ? 'viewer' : 'no role';
}

/** Whether p is the signed-in person: by principal ID, as the server's maker ≠ checker rule compares. */
export function isSelf(me: Me | null | undefined, p: { id?: string } | null | undefined): boolean {
  return !!me && !!p?.id && p.id === me.principal.id;
}

/**
 * Roles a guest account may never hold (SPEC §3.2; openapi: vault-approver, synthetic-editor, security-admin, report-admin and admin
 * are refused for guests). A guest synthetic-editor could attach admin-made credentials and see credentialed headers; a guest
 * report-admin would choose what reaches people without an Olympos login.
 */
export const GUEST_FORBIDDEN_ROLES: Role[] = ['vault-approver', 'synthetic-editor', 'security-admin', 'report-admin', 'admin'];
