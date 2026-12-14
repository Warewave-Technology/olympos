// The Vaults v2 mock API (docs/openapi.yaml: GET /vaults/{id}/secrets, the secret detail, POST /change-requests/preflight,
// the coded refusals of POST /change-requests, reuse_warnings), called through the same router the dev mock uses.
import { afterEach, describe, expect, it } from 'vitest';
import type { ChangeRequest, Preflight, SecretDetail, SecretsPage, Vault } from '../api/types';
import * as db from '../mocks/db';
import { match } from '../mocks/handlers';

afterEach(() => localStorage.removeItem('olympos.mock.role'));

async function call(method: string, path: string, query: Record<string, string> = {}, body?: unknown) {
  const m = match(method, path);
  if (!m) throw new Error(`no mock route for ${method} ${path}`);
  return m.h({ method, path, query: new URLSearchParams(query), body }, m.params);
}
const secretsOf = async (vault: Vault, query: Record<string, string> = {}) => {
  const res = await call('GET', `/vaults/${vault.id}/secrets`, query);
  return { status: res.status, page: res.body as SecretsPage };
};
const byEnv = (label: string) => db.vaults.find((v) => v.status === 'configured' && v.environment?.label === label && (db.secrets[v.id] ?? []).length > 0)!;
const draft = (v: Vault, over: Record<string, unknown> = {}) => {
  const s = db.secrets[v.id][0];
  return {
    vault_id: v.id,
    justification: 'Rotate after the incident, ticket OPS-2207',
    items: [{ mount: s.mount, path: s.path, key: 'NEW_KEY', op: 'create', value: 'a-new-value', base_version: s.current_version }],
    ...over,
  };
};

describe('environments on the mock vaults', () => {
  it('has a production, a staging and a no-env vault with secrets', () => {
    expect(byEnv('Production').environment).toEqual({ label: 'Production', tone: 'production', treated_as_production: true });
    expect(byEnv('Staging').environment).toEqual({ label: 'Staging', tone: 'staging', treated_as_production: false });
    expect(byEnv('No env').environment).toEqual({ label: 'No env', tone: 'production', treated_as_production: true });
  });
  it('GET /vaults carries environment and waiting', async () => {
    const res = await call('GET', '/vaults');
    const list = (res.body as { items: Vault[] }).items;
    expect(list.every((v) => v.environment && typeof v.waiting === 'number')).toBe(true);
  });
});

describe('GET /vaults/:id/secrets', () => {
  const prod = () => db.vaults[0];

  it('status=waiting returns only waiting rows, with total', async () => {
    const { status, page } = await secretsOf(prod(), { status: 'waiting' });
    expect(status).toBe(200);
    expect(page.total).toBeGreaterThan(0);
    expect(page.items.length).toBe(page.total);
    expect(page.items.every((r) => r.status === 'waiting' && r.open_request_id)).toBe(true);
    expect(page.counts.waiting).toBe(page.total);
  });

  it('pages, sorts and reports counts and folders over the whole vault', async () => {
    const v = prod();
    const all = (await secretsOf(v, { per_page: '100', sort: 'path', order: 'asc' })).page;
    expect(all.items.map((r) => r.path)).toEqual([...all.items.map((r) => r.path)].sort());
    const p1 = (await secretsOf(v, { per_page: '10', page: '1', sort: 'path', order: 'asc' })).page;
    expect(p1).toMatchObject({ total: all.total, page: 1, per_page: 10 });
    expect(all.folders).toContain('erp/');
    expect(all.folders_truncated).toBe(false);
    const beyond = (await secretsOf(v, { page: '9' })).page;
    expect(beyond.items).toEqual([]);
    expect(beyond.total).toBe(all.total);
    // counts ignore the other filters
    const q = (await secretsOf(v, { q: 'smtp' })).page;
    expect(q.total).toBe(1);
    expect(q.counts).toEqual(all.counts);
  });

  it('filters by q (path or key name), mount, folder, never_changed and changed_before', async () => {
    const v = prod();
    expect((await secretsOf(v, { q: 'PSP_API_KEY' })).page.items.map((r) => r.path)).toEqual(['erp/payments']);
    expect((await secretsOf(v, { folder: 'erp' })).page.items.every((r) => r.path.startsWith('erp/'))).toBe(true);
    expect((await secretsOf(v, { mount: 'nope/' })).page.total).toBe(0);
    expect((await secretsOf(v, { mount: 'kv' })).page.total).toBeGreaterThan(0);
    const old = (await secretsOf(v, { changed_before: new Date(Date.now() - 30 * 86400_000).toISOString() })).page;
    expect(old.items.map((r) => r.path)).toEqual(['shared/smtp']);
    expect(old.counts.not_changed_180d).toBe(0);
    const nc = (await secretsOf(v, { status: 'never_changed' })).page;
    expect(nc.items.every((r) => r.version <= db.secrets[v.id].find((s) => s.path === r.path)!.baseline_version)).toBe(true);
  });

  it('answers 422 with fields for an invalid parameter', async () => {
    const res = await call('GET', `/vaults/${prod().id}/secrets`, { sort: 'colour', per_page: '7' });
    expect(res.status).toBe(422);
    expect((res.body as { fields: Record<string, string> }).fields).toMatchObject({ sort: expect.any(String), per_page: expect.any(String) });
  });
});

describe('secret detail', () => {
  it('has key_info, writers, states and keys_changed on the versions', async () => {
    const v = db.vaults[0];
    const res = await call('GET', `/vaults/${v.id}/secrets/erp/payments`, { mount: 'kv/' });
    const s = res.body as SecretDetail;
    expect(s.environment.label).toBe('Production');
    expect(s.key_info?.length).toBe(s.keys.length);
    expect(s.baseline_version).toBeGreaterThan(0);
    expect(s.open_request_id).toBeTruthy();
    expect(s.written_by.kind).toBe('olympos');
    const versions = s.versions;
    expect(versions[0].written_by.kind).toBe('imported');
    expect(versions.every((x) => ['kept', 'soft_deleted', 'destroyed'].includes(x.state))).toBe(true);
    expect(versions.at(-1)?.keys_changed?.[0]).toMatchObject({ op: expect.any(String), key: expect.any(String) });
    expect(versions[0].keys_changed).toBeNull();
  });
});

describe('POST /change-requests/preflight', () => {
  it('passes for a clean draft, in the documented check order, and never echoes a value', async () => {
    const v = db.vaults[0];
    const res = await call('POST', '/change-requests/preflight', {}, draft(v, { items: [{ mount: 'kv/', path: 'platform/ci', key: 'NEW_KEY', op: 'create', value: 'brand-new', base_version: 3 }] }));
    const p = res.body as Preflight;
    expect(res.status).toBe(200);
    expect(p.ok).toBe(true);
    expect(p.checks.map((c) => c.id)).toEqual(['base_version', 'open_request', 'eligible_approvers', 'reuse', 'expiry']);
    expect(p.environment.label).toBe('Production');
    expect(p.items[0].fingerprint).toMatch(/^hm:/);
    expect(JSON.stringify(p)).not.toContain('brand-new');
  });

  it('fails the reuse check for an own, reused value', async () => {
    const v = db.vaults[0];
    const res = await call('POST', '/change-requests/preflight', {}, draft(v, { items: [{ mount: 'kv/', path: 'platform/ci', key: 'GHCR_TOKEN', op: 'replace', value: db.REUSED_VALUE, base_version: 3 }] }));
    const p = res.body as Preflight;
    const reuse = p.checks.find((c) => c.id === 'reuse')!;
    expect(reuse.ok).toBe(false);
    expect(reuse.blocking).toBe(false);
    expect(reuse.message).toContain('GHCR_TOKEN');
    expect(p.items[0].reused).toBe(true);
    expect(p.checks.at(-1)).toMatchObject({ id: 'expiry', blocking: false });
    expect(p.ok).toBe(true);
  });

  it('fails base_version when the secret moved, and open_request when a request is open', async () => {
    const v = db.vaults[0];
    const moved = (await call('POST', '/change-requests/preflight', {}, draft(v, { items: [{ mount: 'kv/', path: 'platform/ci', key: 'X', op: 'create', value: 'v', base_version: 1 }] }))).body as Preflight;
    expect(moved.ok).toBe(false);
    expect(moved.checks[0]).toMatchObject({ id: 'base_version', ok: false, blocking: true, current_version: 3 });
    expect(moved.checks[0].changed_by).toBeTruthy();
    const locked = (await call('POST', '/change-requests/preflight', {}, draft(v))).body as Preflight;
    expect(locked.checks[1]).toMatchObject({ id: 'open_request', ok: false, blocking: true });
    expect(locked.checks[1].open_request_id).toBeTruthy();
  });

  it('is refused for a viewer', async () => {
    localStorage.setItem('olympos.mock.role', 'viewer');
    expect((await call('POST', '/change-requests/preflight', {}, draft(db.vaults[0]))).status).toBe(403);
  });
});

describe('POST /change-requests refusals', () => {
  const clean = (v: Vault, over: Record<string, unknown> = {}) => draft(v, { items: [{ mount: 'kv/', path: 'platform/ci', key: 'NEW_KEY', op: 'create', value: 'brand-new', base_version: 3 }], ...over });

  it('production without production_confirmed is 422 production_confirmation_required', async () => {
    const res = await call('POST', '/change-requests', {}, clean(byEnv('Production')));
    expect(res.status).toBe(422);
    expect(res.body).toMatchObject({ code: 'production_confirmation_required', error: expect.any(String) });
  });

  it('staging needs no confirmation; production with it opens a request that records it', async () => {
    const stg = byEnv('Staging');
    const s = db.secrets[stg.id][0];
    const staged = await call('POST', '/change-requests', {}, draft(stg, { items: [{ mount: s.mount, path: s.path, key: 'NEW_KEY', op: 'create', value: 'x', base_version: s.current_version }] }));
    expect(staged.status).toBe(201);
    const prod = byEnv('Production');
    const smtp = { mount: 'kv/', path: 'shared/smtp', key: 'NEW_KEY', op: 'create', value: 'brand-new', base_version: 2 };
    const done = await call('POST', '/change-requests', {}, clean(prod, { production_confirmed: true, items: [smtp] }));
    expect(done.status).toBe(201);
    const cr = done.body as ChangeRequest;
    expect(cr).toMatchObject({ mount: 'kv/', path: 'shared/smtp', production_confirmed: true });
    expect(cr.environment.label).toBe('Production');
    expect(JSON.stringify(cr)).not.toContain('brand-new');
  });

  it('an open request on the path is 409 path_locked with open_request_id', async () => {
    const v = db.vaults[0];
    const res = await call('POST', '/change-requests', {}, draft(v, { production_confirmed: true }));
    expect(res.status).toBe(409);
    expect(res.body).toMatchObject({ code: 'path_locked', open_request_id: expect.any(String) });
  });

  it('a moved secret is 409 base_version_moved with current_version and changed_by', async () => {
    const v = byEnv('Staging');
    const s = db.secrets[v.id][1];
    const res = await call('POST', '/change-requests', {}, draft(v, { items: [{ mount: s.mount, path: s.path, key: 'K', op: 'create', value: 'x', base_version: 1 }] }));
    expect(res.status).toBe(409);
    expect(res.body).toMatchObject({ code: 'base_version_moved', current_version: s.current_version });
    expect((res.body as { changed_by: string }).changed_by).toBeTruthy();
  });

  it('the No env vault has approvers, so production confirmation can be exercised there', async () => {
    const v = byEnv('No env');
    const s = db.secrets[v.id][0];
    const res = await call('POST', '/change-requests', {}, draft(v, { items: [{ mount: s.mount, path: s.path, key: 'NEW_KEY', op: 'create', value: 'x', base_version: s.current_version }] }));
    expect(res.body).toMatchObject({ code: 'production_confirmation_required' });
  });

  it('a vault nobody can approve on is 422 no_eligible_approvers', async () => {
    const v = db.noApproversVault;
    const s = db.secrets[v.id][0];
    const res = await call('POST', '/change-requests', {}, draft(v, { production_confirmed: true, items: [{ mount: s.mount, path: s.path, key: 'NEW_KEY', op: 'create', value: 'x', base_version: s.current_version }] }));
    expect(res.status).toBe(422);
    expect(res.body).toMatchObject({ code: 'no_eligible_approvers' });
  });

  it('a reused value is 422 reuse_not_acknowledged with the keys, until acknowledged', async () => {
    const v = db.vaults[0];
    const body = clean(v, { production_confirmed: true, items: [{ mount: 'kv/', path: 'platform/ci', key: 'GHCR_TOKEN', op: 'replace', value: db.REUSED_VALUE, base_version: 3 }] });
    const res = await call('POST', '/change-requests', {}, body);
    expect(res.status).toBe(422);
    expect(res.body).toMatchObject({ code: 'reuse_not_acknowledged', keys: ['GHCR_TOKEN'] });
    const done = await call('POST', '/change-requests', {}, { ...body, reuse_acknowledged: true });
    expect(done.status).toBe(201);
    expect((done.body as ChangeRequest).id).toBeTruthy();
    const warned = db.changeRequests.find((c) => c.id === (done.body as ChangeRequest).id)!;
    expect(warned.reuse_warnings).toEqual([{ key: 'GHCR_TOKEN', version: 2 }]);
  });
});

describe('reuse_warnings on GET /change-requests/:id', () => {
  const withWarning = () => db.changeRequests.find((c) => c.number === 'CR-0142')!;
  it('are shown to someone who may decide it, never in the list, never to the maker', async () => {
    const cr = withWarning();
    expect(cr.maker.object_id).not.toBe(db.people.yigit.object_id);
    const one = (await call('GET', `/change-requests/${cr.id}`)).body as ChangeRequest;
    expect(one.reuse_warnings).toEqual([{ key: expect.any(String), version: expect.any(Number) }]);
    const list = ((await call('GET', '/change-requests')).body as { items: ChangeRequest[] }).items;
    expect(list.find((c) => c.id === cr.id)!.reuse_warnings).toBeUndefined();
    localStorage.setItem('olympos.mock.role', 'maker');
    expect(((await call('GET', `/change-requests/${cr.id}`)).body as ChangeRequest).reuse_warnings).toBeUndefined();
  });
});
