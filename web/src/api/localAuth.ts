// Sign-in of local accounts (docs/design/local-auth.md). These routes are
// outside /api/v1 and run before a session exists, so they carry the
// pre-session CSRF token (cookie olympos_login_csrf, set by GET /auth/local/state).
import { ApiError, CSRF_HEADER, readCookie, request } from './client';
import type { AuthMode } from './types';

export const LOGIN_CSRF_COOKIE = 'olympos_login_csrf';

export interface AuthModeInfo {
  mode: AuthMode;
  dev_login: boolean;
}

export const getAuthMode = () => request<AuthModeInfo>('/auth/mode', { noRedirect: true });

export interface LocalState {
  csrf_token: string;
  has_users: boolean;
}

/** Fetches the login CSRF token (and sets its cookie) and whether any user exists. */
export const getLocalState = () => request<LocalState>('/auth/local/state', { noRedirect: true });

/** POST to /auth/local/<path> with the login CSRF token. 401s are answers here, never a redirect. */
export async function localPost<T>(path: string, body: unknown = {}): Promise<T> {
  let csrf = readCookie(LOGIN_CSRF_COOKIE);
  if (!csrf) csrf = (await getLocalState()).csrf_token;
  const res = await fetch(`/auth/local/${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', [CSRF_HEADER]: csrf },
    body: JSON.stringify(body),
    credentials: 'same-origin',
  }).catch(() => {
    throw new ApiError(0, 'Could not reach the Olympos server. Check your network connection and try again.');
  });
  const text = await res.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    data = undefined;
  }
  if (!res.ok) {
    const d = (data ?? {}) as { error?: string; fields?: Record<string, string> };
    const msg = d.error || (res.status === 429 ? 'Too many attempts; wait a moment and try again.' : `Request failed (${res.status}).`);
    throw new ApiError(res.status, msg, d.fields ?? {}, data);
  }
  return data as T;
}

/** Parses the setup token from a location hash, "#k=<token>". */
export function tokenFromHash(hash: string): string {
  const m = /(?:^#|&)k=([A-Za-z0-9_-]+)/.exec(hash);
  return m ? m[1] : '';
}

export interface SetupState {
  purpose: 'invite' | 'password_reset' | 'mfa_reset';
  username: string;
  display_name: string;
  needs_password: boolean;
  needs_totp: boolean;
  password_set: boolean;
  totp_confirmed: boolean;
  expires_at: string;
}

export interface TOTPEnrollment {
  key: string;
  uri: string;
  qr_png: string;
}

/** Password rules shown live (spec §3.1); the server checks them again, with the common list. */
export function passwordChecks(pw: string, username: string, displayName: string) {
  const n = [...pw.normalize('NFKC')].length;
  const lower = pw.normalize('NFKC').toLowerCase();
  const parts = [username.toLowerCase(), ...displayName.toLowerCase().split(/\s+/).filter((w) => [...w].length >= 3)].filter(Boolean);
  return [
    { ok: n >= 14 && n <= 128, label: n > 128 ? `${n} characters (128 maximum)` : `${n} characters (14 minimum)` },
    { ok: pw !== '' && !parts.some((p) => lower.includes(p)), label: 'Does not contain your username or name' },
  ];
}
