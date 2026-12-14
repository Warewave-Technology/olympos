import { describe, expect, it } from 'vitest';
import type { Me, Permissions } from '../api/types';
import { can, isSelf, primaryRole } from '../auth/permissions';

const TENANT = 't-1';
function me(perms: Partial<Permissions>, oid = 'me-oid', roles: Me['roles'] = ['viewer']): Me {
  return {
    principal: { id: oid, issuer: `entra:${TENANT}`, subject: oid, tenant_id: TENANT, object_id: oid, upn: 'me@contoso.com', display_name: 'Me', user_type: 'Member', account_enabled: true },
    is_guest: false,
    roles,
    grants: [],
    permissions: { read: true, operate: false, operate_global: false, vault_make: false, vault_approve: false, admin: false, admin_global: false, synthetic_edit: false, synthetic_edit_global: false, ...perms },
    dev_mode: false,
    auth_mode: 'entra',
  };
}
describe('permission gating', () => {
  it('can() is false for unknown users and missing permissions', () => {
    expect(can(null, 'admin')).toBe(false);
    expect(can(undefined, 'read')).toBe(false);
    expect(can(me({}), 'operate')).toBe(false);
    expect(can(me({ operate: true }), 'operate')).toBe(true);
  });

  it('primaryRole shows every role, admin alone, viewer only when it is the only one', () => {
    expect(primaryRole(me({}, 'x', ['viewer', 'operator']))).toBe('operator');
    expect(primaryRole(me({}, 'x', ['vault-maker', 'admin']))).toBe('admin');
    // a restore checker granted operator next to vault-approver sees both
    expect(primaryRole(me({}, 'x', ['vault-approver', 'operator']))).toBe('operator, vault-approver');
    expect(primaryRole(me({}, 'x', ['viewer']))).toBe('viewer');
    expect(primaryRole(me({}, 'x', ['viewer', 'synthetic-editor']))).toBe('synthetic-editor');
    expect(primaryRole(me({}, 'x', ['synthetic-editor', 'operator']))).toBe('operator, synthetic-editor');
    expect(primaryRole(null)).toBe('no role');
  });

  it('isSelf compares principal IDs, as the server does', () => {
    expect(isSelf(me({}, 'p-1'), { id: 'p-1' })).toBe(true);
    expect(isSelf(me({}, 'p-1'), { id: 'p-2' })).toBe(false);
    expect(isSelf(me({}, 'p-1'), { id: '' })).toBe(false);
  });
});
