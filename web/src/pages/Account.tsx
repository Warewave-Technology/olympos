import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../api/client';
import { passwordChecks } from '../api/localAuth';
import type { Account } from '../api/types';
import { useMe } from '../auth/me';
import { clockTime, date, relDateTime } from '../lib/format';
import { Chip, CopyButton, Field, FormError, aria, fieldError, useToast } from '../ui/kit';
import { PageHead } from '../ui/status';

/** "Firefox · Linux" from a user agent, enough to tell sessions apart. */
export function deviceOf(ua: string): string {
  if (!ua) return 'Unknown device';
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : /curl\//.test(ua) ? 'curl' : 'Browser';
  const os = /Windows/.test(ua) ? 'Windows' : /Mac OS X|Macintosh/.test(ua) ? 'macOS' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Linux/.test(ua) ? 'Linux' : '';
  return os ? `${browser} · ${os}` : browser;
}

/** The signed-in local user's own account (docs/design/local-auth.md §4). */
export function AccountPage() {
  const me = useMe();
  const accQ = useQuery({ queryKey: ['account'], queryFn: () => api.get<Account>('/account') });
  if (me.auth_mode !== 'local') {
    return (
      <>
        <PageHead title="Your account" />
        <div className="card pad">Your account is managed in Entra ID.</div>
      </>
    );
  }
  const a = accQ.data;
  return (
    <>
      <PageHead title="Your account" sub="Your account and sign-in security" />
      {accQ.isError && <FormError error={accQ.error} />}
      {a && (
        <div className="stack" style={{ gap: 20 }}>
          <section className="card pad" aria-labelledby="acc-t">
            <h2 id="acc-t" className="section-title">
              Your account
            </h2>
            <dl className="kv">
              <dt>Username</dt>
              <dd className="mono">{a.user.username}</dd>
              <dt>Display name</dt>
              <dd>
                <DisplayName current={a.user.display_name} />
              </dd>
              <dt>Email</dt>
              <dd>{a.user.email || <span className="muted">none</span>} <span className="muted small">· an admin changes it</span></dd>
              <dt>Roles</dt>
              <dd>{me.roles.length ? me.roles.map((r) => <Chip key={r}>{r}</Chip>) : <span className="muted">none</span>}</dd>
            </dl>
          </section>
          <ChangePassword a={a} />
          <TwoStep a={a} />
          <Sessions a={a} />
        </div>
      )}
    </>
  );
}

function DisplayName({ current }: { current: string }) {
  const qc = useQueryClient();
  const [v, setV] = useState(current);
  const save = useMutation({
    mutationFn: () => api.patch('/account', { display_name: v }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['account'] });
      void qc.invalidateQueries({ queryKey: ['me'] });
    },
  });
  return (
    <form
      className="inline"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <label className="sr-only" htmlFor="acc-name">
        Display name
      </label>
      <input id="acc-name" className="in" value={v} onChange={(e) => setV(e.target.value)} style={{ maxWidth: 280 }} />
      <button type="submit" className="btn sm" disabled={v.trim() === current || !v.trim() || save.isPending}>
        Save
      </button>
      {fieldError(save.error, 'display_name') && <span className="field-error">{fieldError(save.error, 'display_name')}</span>}
    </form>
  );
}

function ChangePassword({ a }: { a: Account }) {
  const toast = useToast();
  const qc = useQueryClient();
  const [cur, setCur] = useState('');
  const [code, setCode] = useState('');
  const [next, setNext] = useState('');
  const checks = passwordChecks(next, a.user.username, a.user.display_name);
  const change = useMutation({
    mutationFn: () => api.post('/account/password', { current_password: cur, code, new_password: next }),
    onSuccess: () => {
      setCur('');
      setCode('');
      setNext('');
      toast('Password changed. Your other sessions ended.');
      void qc.invalidateQueries({ queryKey: ['account'] });
    },
  });
  const fe = (n: string) => fieldError(change.error, n);
  return (
    <section className="card pad" aria-labelledby="pw-t">
      <h2 id="pw-t" className="section-title">
        Change password
      </h2>
      <form
        className="stack-sm"
        style={{ gap: 14, maxWidth: 'var(--form-max)' }}
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          change.mutate();
        }}
      >
        <input type="text" name="username" autoComplete="username" value={a.user.username} readOnly hidden />
        <div className="grid-2">
          <Field label="Current password" htmlFor="pw-cur" error={fe('current_password')}>
            <input className="in" type="password" autoComplete="current-password" {...aria('pw-cur', fe('current_password'))} value={cur} onChange={(e) => setCur(e.target.value)} />
          </Field>
          <Field label="Authenticator code" htmlFor="pw-code" error={fe('code')}>
            <input className="in mono" inputMode="numeric" autoComplete="one-time-code" {...aria('pw-code', fe('code'))} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} />
          </Field>
        </div>
        <Field label="New password" htmlFor="pw-new" error={fe('new_password')}>
          <input className="in" type="password" autoComplete="new-password" {...aria('pw-new', fe('new_password'))} value={next} onChange={(e) => setNext(e.target.value)} />
        </Field>
        <ul className="muted small" style={{ margin: 0, paddingLeft: 18 }} aria-label="Password rules">
          {checks.map((c) => (
            <li key={c.label} style={{ color: c.ok ? 'var(--ok-fg)' : undefined }}>
              {c.ok ? '✓ ' : ''}
              {c.label}
            </li>
          ))}
          <li>Not a common password, not your previous one (checked when you save)</li>
        </ul>
        <FormError error={change.error && !fe('current_password') && !fe('code') && !fe('new_password') ? change.error : null} />
        <div className="inline" style={{ justifyContent: 'space-between' }}>
          <span className="muted small">Changing it signs you out on every other device.</span>
          <button type="submit" className="btn pri" disabled={change.isPending || !cur || code.length !== 6 || !checks.every((c) => c.ok)}>
            Change password
          </button>
        </div>
      </form>
    </section>
  );
}

function TwoStep({ a }: { a: Account }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [pw, setPw] = useState('');
  const [code, setCode] = useState('');
  const regen = useMutation({
    mutationFn: () => api.post<{ recovery_codes: string[] }>('/account/recovery-codes', { password: pw, code }),
    onSuccess: () => {
      setPw('');
      setCode('');
      void qc.invalidateQueries({ queryKey: ['account'] });
    },
  });
  const codes = regen.data?.recovery_codes;
  const fe = (n: string) => fieldError(regen.error, n);
  return (
    <section className="card pad" aria-labelledby="mfa-t">
      <h2 id="mfa-t" className="section-title">
        Two-step verification
      </h2>
      <dl className="kv">
        <dt>Authenticator</dt>
        <dd>{a.user.mfa_enrolled ? <>Active{a.user.password_changed_at ? '' : ''}</> : 'Not set up'}</dd>
        <dt>Recovery codes</dt>
        <dd>
          {a.user.recovery_codes_left} of 10 left ·{' '}
          <button type="button" className="btn sm" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
            Generate new codes
          </button>{' '}
          <span className="muted small">(the old ones stop working)</span>
        </dd>
      </dl>
      {open && !codes && (
        <form
          className="stack-sm"
          style={{ gap: 12, maxWidth: 'var(--form-max)', marginTop: 12 }}
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            regen.mutate();
          }}
        >
          <div className="grid-2">
            <Field label="Password" htmlFor="rc-pw" error={fe('current_password')}>
              <input className="in" type="password" autoComplete="current-password" {...aria('rc-pw', fe('current_password'))} value={pw} onChange={(e) => setPw(e.target.value)} />
            </Field>
            <Field label="Authenticator code" htmlFor="rc-code" error={fe('code')}>
              <input className="in mono" inputMode="numeric" autoComplete="one-time-code" {...aria('rc-code', fe('code'))} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} />
            </Field>
          </div>
          <FormError error={regen.error && !fe('current_password') && !fe('code') ? regen.error : null} />
          <div className="end">
            <button type="submit" className="btn pri" disabled={regen.isPending || !pw || code.length !== 6}>
              Generate new codes
            </button>
          </div>
        </form>
      )}
      {codes && (
        <div className="stack-sm" style={{ marginTop: 12 }}>
          <div className="note warn">Your new recovery codes. This is the only time they are shown; the old ones no longer work.</div>
          <ul className="mono" aria-label="New recovery codes" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(120px, 1fr))', gap: '6px 18px', listStyle: 'none', padding: 0, margin: 0 }}>
            {codes.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
          <div className="inline">
            <CopyButton text={codes.join('\n') + '\n'} label="Copy" className="btn sm" />
          </div>
        </div>
      )}
    </section>
  );
}

function Sessions({ a }: { a: Account }) {
  const qc = useQueryClient();
  const end = useMutation({ mutationFn: (id: string) => api.del(`/account/sessions/${id}`), onSuccess: () => void qc.invalidateQueries({ queryKey: ['account'] }) });
  return (
    <section className="card" aria-labelledby="ses-t">
      <div className="card-head">
        <h2 id="ses-t">Sessions</h2>
      </div>
      <div style={{ overflowX: 'auto' }}>
        <table className="t">
          <thead>
            <tr>
              <th>Started</th>
              <th>Device</th>
              <th>IP</th>
              <th>Last active</th>
              <th>
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {a.sessions.map((s) => (
              <tr key={s.id}>
                <td className="mono">{relDateTime(s.created_at)}</td>
                <td title={s.user_agent}>{deviceOf(s.user_agent)}</td>
                <td className="mono">{s.ip || '—'}</td>
                <td className="mono">{s.current ? 'now' : clockTime(s.last_seen_at)}</td>
                <td style={{ textAlign: 'right' }}>
                  {s.current ? (
                    <span className="muted small">This session</span>
                  ) : (
                    <button type="button" className="btn sm" onClick={() => end.mutate(s.id)} disabled={end.isPending}>
                      Sign out
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="card-foot">Sessions end after {a.policy.session_absolute}, or after {a.policy.session_idle} without activity. Password set {a.user.password_changed_at ? date(a.user.password_changed_at) : '—'}.</div>
    </section>
  );
}
