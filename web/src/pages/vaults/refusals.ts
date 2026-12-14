// The coded refusals of POST /change-requests and its preflight (ChangeRequestRefusal in docs/openapi.yaml), read
// from the error body and worded for the maker. The destroy dialog uses them now; the review step (Task 7) adds the
// action each one takes.
import { ApiError } from '../../api/client';
import type { ChangeRequestRefusal, ChangeRequestRefusalCode } from '../../api/types';

const CODES: readonly ChangeRequestRefusalCode[] = ['path_locked', 'base_version_moved', 'no_eligible_approvers', 'production_confirmation_required', 'reuse_not_acknowledged', 'rate_limited', 'vault_unreachable'];

/** The refusal an API error carries, or null for any other error (a validation error, a plain 409, a network error). */
export function refusalOf(err: unknown): ChangeRequestRefusal | null {
  if (!(err instanceof ApiError)) return null;
  const b = err.body as Partial<ChangeRequestRefusal> | null | undefined;
  if (!b || typeof b !== 'object' || !CODES.includes(b.code as ChangeRequestRefusalCode)) return null;
  return { ...b, error: typeof b.error === 'string' ? b.error : err.message } as ChangeRequestRefusal;
}

/** What the maker reads for a refusal. */
export function refusalMessage(r: ChangeRequestRefusal): string {
  switch (r.code) {
    case 'path_locked':
      return r.open_request_id ? `CR-${r.open_request_id.slice(0, 8)} is open on this secret.` : 'Another change request is open on this secret.';
    case 'base_version_moved':
      return !r.current_version ? 'The secret no longer exists; review your draft again' : `Changed to v${r.current_version} by ${r.changed_by || 'outside Olympos'}, review your draft again`;
    case 'rate_limited':
      return 'Too many checks in a minute; try again in a few seconds.';
    case 'vault_unreachable':
      return 'Olympos cannot reach this vault right now. Nothing was sent.';
    default:
      // no_eligible_approvers, production_confirmation_required, reuse_not_acknowledged: the server words them
      return r.error;
  }
}

/** The refusals after which the page's view of the secret is stale (its lock or its version). */
export const refetchesSecret = (r: ChangeRequestRefusal | null) => r?.code === 'path_locked' || r?.code === 'base_version_moved';
