// Coded refusals of POST /change-requests (and preflight): read from the error body and worded for the maker.
import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import type { ChangeRequestRefusal } from '../api/types';
import { refusalAction, refusalMessage, refusalOf } from '../pages/vaults/refusals';

const r = (x: Partial<ChangeRequestRefusal> & Pick<ChangeRequestRefusal, 'code'>): ChangeRequestRefusal => ({ error: 'server text', ...x });

describe('refusalOf', () => {
  it('reads a coded refusal from the ApiError body', () => {
    const body = { error: 'Another change request is open on this secret', code: 'path_locked', open_request_id: '4e1f90a2-0000-4000-8000-000000000000' };
    expect(refusalOf(new ApiError(409, body.error, {}, body))).toEqual(body);
  });
  it('is null for anything else', () => {
    expect(refusalOf(new ApiError(409, 'vault not configured', {}, { error: 'vault not configured' }))).toBeNull();
    expect(refusalOf(new ApiError(422, 'x', {}, { error: 'x', code: 'something_new' }))).toBeNull();
    expect(refusalOf(new Error('boom'))).toBeNull();
    expect(refusalOf(null)).toBeNull();
  });
});

describe('refusalMessage', () => {
  it('path_locked names the open request', () => {
    expect(refusalMessage(r({ code: 'path_locked', open_request_id: '4e1f90a2-1111-4000-8000-000000000000' }))).toBe('CR-4e1f90a2 is open on this secret.');
    expect(refusalMessage(r({ code: 'path_locked' }))).toBe('Another change request is open on this secret.');
  });
  it('base_version_moved names the version and who wrote it', () => {
    expect(refusalMessage(r({ code: 'base_version_moved', current_version: 8, changed_by: 'Selin A. → Mert K.' }))).toBe('Changed to v8 by Selin A. → Mert K., review your draft again');
    expect(refusalMessage(r({ code: 'base_version_moved', current_version: 0 }))).toBe('The secret no longer exists; review your draft again');
  });
  it('uses the server text for the checks it words itself', () => {
    for (const code of ['no_eligible_approvers', 'production_confirmation_required', 'reuse_not_acknowledged'] as const) expect(refusalMessage(r({ code, error: `text of ${code}` }))).toBe(`text of ${code}`);
  });
  it('words rate_limited and vault_unreachable', () => {
    expect(refusalMessage(r({ code: 'rate_limited' }))).toBe('Too many checks in a minute; try again in a few seconds.');
    expect(refusalMessage(r({ code: 'vault_unreachable' }))).toBe('Olympos cannot reach this vault right now. Nothing was sent.');
  });
});

describe('refusalAction', () => {
  it('keeps the draft with a link, goes back to the draft, retries or stays', () => {
    expect(refusalAction(r({ code: 'path_locked' }))).toBe('open_request');
    expect(refusalAction(r({ code: 'base_version_moved' }))).toBe('back_to_draft');
    expect(refusalAction(r({ code: 'rate_limited' }))).toBe('retry');
    expect(refusalAction(r({ code: 'vault_unreachable' }))).toBe('retry');
    for (const code of ['no_eligible_approvers', 'production_confirmation_required', 'reuse_not_acknowledged'] as const) expect(refusalAction(r({ code }))).toBe('stay');
  });
});
