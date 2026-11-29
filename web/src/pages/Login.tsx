import { useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { errorMessage, request } from '../api/client';
import { getAuthMode, getLocalState, localPost } from '../api/localAuth';
import type { Me } from '../api/types';
import logoUrl from '../assets/logo.svg';
import { loginRoute } from '../router';
import { IconMicrosoft } from '../ui/icons';

const ERRORS: Record<string, { title: string; body: string }> = {
  no_access: {
    title: 'You do not have access to Olympos yet',
    body: 'Your sign-in worked, but no Olympos admin has granted your account a role. Ask an admin to add you in Settings › Access, then sign in again.',
  },
  token: {
    title: 'Sign-in was rejected',
    body: 'The Entra ID token did not pass validation (for example it came from another tenant, or it expired). Sign in with an account from your organization’s tenant.',
  },
  state: {
    title: 'Sign-in expired',
    body: 'The sign-in took longer than 10 minutes or was started in another tab. Start again.',
  },
  idp_unavailable: {
    title: 'Microsoft Entra ID is not reachable',
    body: 'The Olympos server could not reach login.microsoftonline.com. Try again in a moment; if it keeps failing, check the server’s outbound network access.',
  },
  idp_error: {
    title: 'Microsoft Entra ID refused the sign-in',
    body: 'Your account may not be assigned to the Olympos enterprise app (assignment is required). Ask your Entra ID admin to assign you.',
  },
  exchange: {
    title: 'Sign-in could not be completed',
    body: 'Exchanging the authorization code with Entra ID failed. Start again; if it keeps failing, check the app registration’s redirect URL.',
  },
  server: {
    title: 'The server could not complete sign-in',
    body: 'The OIDC client secret could not be read from Key Vault. An operator should check the server logs and its managed identity.',
  },
  sso_not_configured: {
    title: 'Single sign-on is not configured',
    body: 'This server has no Entra ID settings. An operator must set olympos.entra in the server configuration.',
  },
};

export function LoginPage() {
  const { error, return_to } = loginRoute.useSearch();
  const returnTo = return_to && return_to.startsWith('/') && !return_to.startsWith('//') ? return_to : '/';
  const err = error ? ERRORS[error] ?? { title: 'Sign-in failed', body: 'Something went wrong during sign-in. Start again.' } : null;

  // Already signed in? Go straight back.
  useEffect(() => {
    if (error) return;
    let cancelled = false;
    request<Me>('/me', { noRedirect: true })
      .then(() => {
        if (!cancelled) window.location.replace(returnTo);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [error, returnTo]);

  // Full fixture mode has no server to sign in against; fallback mode uses the real /auth.
  const mock = import.meta.env.VITE_MOCK === '1';
  const modeQ = useQuery({ queryKey: ['auth-mode'], queryFn: getAuthMode, enabled: !mock, retry: 1, staleTime: Infinity });
  if (!mock && modeQ.data?.mode === 'local') return <LocalLoginPage returnTo={returnTo} />;
  const href = mock ? returnTo : `/auth/login?return_to=${encodeURIComponent(returnTo)}`;

  return (
    <div className="fullpage">
      <main className="login">
        <div className="logo">
          <img src={logoUrl} alt="" width={96} height={84} />
          <span className="wordmark">olympos</span>
          <span className="mono tagline">KUBERNETES FLEET CONTROL</span>
        </div>
        <section className="card" aria-labelledby="signin-t">
          <h1 id="signin-t">Sign in</h1>
          {err && (
            <div className="note crit" role="alert">
              <div className="note-title">{err.title}</div>
              <div>{err.body}</div>
            </div>
          )}
          <a
            className="btn pri"
            href={href}
            onClick={() => {
              if (import.meta.env.VITE_MOCK === '1') localStorage.removeItem('olympos.mock.signedOut');
            }}
          >
            <IconMicrosoft />
            Sign in with Microsoft
          </a>
          <p className="muted" style={{ margin: 0, fontSize: 12.5, lineHeight: 1.55 }}>
            Only accounts from your organization’s Entra ID tenant that an Olympos admin has granted access can sign in.
          </p>
          {import.meta.env.DEV && !mock && (
            <p className="muted small" style={{ margin: 0 }}>
              Development server:{' '}
              <a href={`/auth/dev-login?oid=00000000-0000-0000-0000-00000000ad01&name=Dev%20Admin&upn=dev.admin%40olympos.local&return_to=${encodeURIComponent(returnTo)}`}>
                sign in as Dev Admin
              </a>
            </p>
          )}
        </section>
        <p className="muted small" style={{ margin: 0 }}>
          Olympos {__APP_VERSION__} · self-hosted
        </p>
      </main>
    </div>
  );
}

/** The sign-in frame both modes share. */
export function AuthFrame({ title, children, footer = 'local accounts' }: { title: string; children: React.ReactNode; footer?: string }) {
  return (
    <div className="fullpage">
      <main className="login">
        <div className="logo">
          <img src={logoUrl} alt="" width={96} height={84} />
          <span className="wordmark">olympos</span>
          <span className="mono tagline">KUBERNETES FLEET CONTROL</span>
        </div>
        <section className="card" aria-labelledby="auth-t">
          <h1 id="auth-t">{title}</h1>
          {children}
        </section>
        <p className="muted small" style={{ margin: 0 }}>
          Olympos {__APP_VERSION__} · self-hosted · {footer}
        </p>
      </main>
    </div>
  );
}

/**
 * Local sign-in (docs/design/local-auth.md §3.4): username and password, then a 6-digit code or a recovery
 * code. One generic message for every failure; there is no email reset.
 */
function LocalLoginPage({ returnTo }: { returnTo: string }) {
  const stateQ = useQuery({ queryKey: ['auth-local-state'], queryFn: getLocalState, retry: 1 });
  const [step, setStep] = useState<'password' | 'code'>('password');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [recovery, setRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const codeRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (step === 'code') codeRef.current?.focus();
  }, [step, recovery]);

  const submitPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr('');
    try {
      await localPost('password', { username, password });
      setPassword('');
      setStep('code');
    } catch (x) {
      setErr(errorMessage(x));
    } finally {
      setBusy(false);
    }
  };
  const submitCode = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr('');
    try {
      await localPost('mfa', recovery ? { recovery_code: code } : { code });
      window.location.replace(returnTo);
    } catch (x) {
      setErr(errorMessage(x));
      setCode('');
      // An expired pending sign-in starts over with the password.
      if (/expired; start again/.test(errorMessage(x))) setStep('password');
    } finally {
      setBusy(false);
    }
  };

  if (step === 'code') {
    return (
      <AuthFrame title="Two-step verification">
        <form className="stack-sm" style={{ gap: 14 }} onSubmit={submitCode} noValidate>
          <p className="muted" style={{ margin: 0 }}>
            {recovery ? (
              <>Enter one of your recovery codes for <span className="mono">{username}</span>. Each code works once.</>
            ) : (
              <>Enter the 6-digit code from your authenticator app for <span className="mono">{username}</span>.</>
            )}
          </p>
          {err && (
            <div className="note crit" role="alert">
              {err}
            </div>
          )}
          <div>
            <label className="lbl" htmlFor="li-code">
              {recovery ? 'Recovery code' : 'Code'}
            </label>
            <input
              ref={codeRef}
              id="li-code"
              className="in mono"
              value={code}
              onChange={(e) => setCode(recovery ? e.target.value.toUpperCase() : e.target.value.replace(/\D/g, '').slice(0, 6))}
              inputMode={recovery ? 'text' : 'numeric'}
              autoComplete="one-time-code"
              placeholder={recovery ? 'XXXX-XXXX' : '123456'}
              aria-invalid={!!err}
              required
            />
          </div>
          <button type="submit" className="btn pri" disabled={busy || (recovery ? code.length < 8 : code.length !== 6)}>
            Verify
          </button>
          <div className="inline" style={{ justifyContent: 'space-between' }}>
            <button
              type="button"
              className="btn sm"
              onClick={() => {
                setRecovery((r) => !r);
                setCode('');
                setErr('');
              }}
            >
              {recovery ? 'Use the authenticator code' : 'Use a recovery code'}
            </button>
            <button
              type="button"
              className="btn sm"
              onClick={() => {
                setStep('password');
                setCode('');
                setErr('');
              }}
            >
              Back
            </button>
          </div>
          <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
            This step expires in 5 minutes. 5 wrong attempts lock the account for 15 minutes.
          </p>
        </form>
      </AuthFrame>
    );
  }
  return (
    <AuthFrame title="Sign in">
      {stateQ.data && !stateQ.data.has_users ? (
        <div className="note warn" role="status">
          <div className="note-title">No users yet</div>
          <div>
            Create the first admin on the server: <span className="mono">olympos-server user create --username NAME --admin</span>. It prints a one-time setup link.
            If this install used Entra ID before v0.5, set <span className="mono">auth.mode: entra</span> in the server configuration instead.
          </div>
        </div>
      ) : null}
      {stateQ.isError && (
        <div className="note crit" role="alert">
          {errorMessage(stateQ.error)}
        </div>
      )}
      <form className="stack-sm" style={{ gap: 14 }} onSubmit={submitPassword} noValidate>
        {err && (
          <div className="note crit" role="alert">
            {err}
          </div>
        )}
        <div>
          <label className="lbl" htmlFor="li-user">
            Username
          </label>
          <input id="li-user" className="in" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} required autoFocus />
        </div>
        <div>
          <label className="lbl" htmlFor="li-pw">
            Password
          </label>
          <input id="li-pw" className="in" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </div>
        <button type="submit" className="btn pri" disabled={busy || !username || !password}>
          Continue
        </button>
      </form>
      <p className="muted" style={{ margin: 0, fontSize: 12.5, lineHeight: 1.55 }}>
        Forgot your password or lost your authenticator? Ask an Olympos admin to reset it. There is no email reset.
      </p>
    </AuthFrame>
  );
}
