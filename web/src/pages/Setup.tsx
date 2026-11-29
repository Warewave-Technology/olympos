import { useEffect, useRef, useState } from 'react';
import { errorMessage } from '../api/client';
import { localPost, passwordChecks, tokenFromHash, type SetupState, type TOTPEnrollment } from '../api/localAuth';
import { dateTime } from '../lib/format';
import { CopyButton, Spinner } from '../ui/kit';
import { AuthFrame } from './Login';

type Step = 'loading' | 'invalid' | 'password' | 'totp' | 'codes' | 'done';

/**
 * The page behind a one-time link, /setup#k=<token> (docs/design/local-auth.md §3.3): set a password,
 * enroll an authenticator, save the recovery codes. The token is read from the fragment (it never reaches
 * a server log), posted once to claim the link for this browser, and dropped from the address bar.
 */
export function SetupPage() {
  const [step, setStep] = useState<Step>('loading');
  const [st, setSt] = useState<SetupState | null>(null);
  const [err, setErr] = useState('');
  const claimed = useRef(false);
  useEffect(() => {
    // Once: a second claim racing the first (React's development double effect) would find the
    // link already claimed without this browser's cookie yet.
    if (claimed.current) return;
    claimed.current = true;
    const token = tokenFromHash(window.location.hash);
    // Take the token out of the address bar (and its history entry).
    if (window.location.hash) window.history.replaceState(null, '', window.location.pathname);
    const claim = token ? localPost<SetupState>('setup/claim', { token }) : localPost<SetupState>('setup/state');
    claim
      .then((s) => {
        setSt(s);
        setStep(s.needs_password && !s.password_set ? 'password' : s.needs_totp && !s.totp_confirmed ? 'totp' : 'codes');
      })
      .catch((e) => {
        setErr(errorMessage(e));
        setStep('invalid');
      });
  }, []);

  if (step === 'loading') {
    return (
      <AuthFrame title="Set up your account">
        <Spinner label="Opening your link" />
      </AuthFrame>
    );
  }
  if (step === 'invalid' || !st) {
    return (
      <AuthFrame title="This link does not work">
        <div className="note crit" role="alert">
          {err || 'This link is not valid any more.'}
        </div>
        <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
          A link works once, in one browser, and expires. An Olympos admin can give you a new one.
        </p>
      </AuthFrame>
    );
  }
  const title = st.purpose === 'password_reset' ? 'Choose a new password' : st.purpose === 'mfa_reset' ? 'Set up a new authenticator' : 'Set up your account';
  return (
    <AuthFrame title={title}>
      <Steps st={st} step={step} />
      <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
        For <span className="mono">{st.username}</span> ({st.display_name}). This link works once and expires {dateTime(st.expires_at)}.
      </p>
      {step === 'password' && <PasswordStep st={st} onDone={(done) => setStep(done ? 'done' : 'totp')} />}
      {step === 'totp' && <TOTPStep onDone={(codes) => { setCodes(codes); setStep('codes'); }} />}
      {step === 'codes' && <CodesStep initial={codesRef.current} onDone={() => setStep('done')} />}
      {step === 'done' && (
        <div className="stack-sm">
          <div className="note ok" role="status">
            {st.purpose === 'password_reset' ? 'Your new password is set.' : st.purpose === 'mfa_reset' ? 'Your new authenticator is set up.' : 'Your account is ready.'}{' '}
            Sign in with your username, password and a code from your authenticator.
            {st.purpose === 'invite' && ' If you have no role yet, an admin grants one on Settings › Access.'}
          </div>
          <a className="btn pri" href="/login">
            Go to sign-in
          </a>
        </div>
      )}
    </AuthFrame>
  );
}

// The codes of the confirm step, kept out of React state history.
const codesRef: { current: string[] } = { current: [] };
function setCodes(c: string[]) {
  codesRef.current = c;
}

function Steps({ st, step }: { st: SetupState; step: Step }) {
  const all = [st.needs_password && 'password', st.needs_totp && 'totp', st.needs_totp && 'codes'].filter(Boolean) as Step[];
  if (all.length < 2) return null;
  const label: Record<string, string> = { password: 'Password', totp: 'Authenticator', codes: 'Recovery codes' };
  const at = step === 'done' ? all.length : all.indexOf(step);
  return (
    <ol className="inline-sm muted small" aria-label="Setup steps" style={{ listStyle: 'none', padding: 0, margin: 0, gap: 14 }}>
      {all.map((s, i) => (
        <li key={s} aria-current={i === at ? 'step' : undefined} style={{ color: i === at ? 'var(--fg-strong)' : undefined, fontWeight: i === at ? 600 : undefined }}>
          {i < at ? '✓' : i + 1} {label[s]}
        </li>
      ))}
    </ol>
  );
}

function PasswordStep({ st, onDone }: { st: SetupState; onDone: (done: boolean) => void }) {
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const checks = passwordChecks(pw, st.username, st.display_name);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pw !== pw2) {
      setErr('The two passwords differ.');
      return;
    }
    setBusy(true);
    setErr('');
    try {
      const r = await localPost<{ done?: boolean }>('setup/password', { password: pw });
      onDone(!!r.done);
    } catch (x) {
      const f = (x as { fields?: Record<string, string> }).fields;
      setErr(f?.password ?? errorMessage(x));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="stack-sm" style={{ gap: 14 }} onSubmit={submit} noValidate>
      {/* The username field lets password managers save the new password for the right account. */}
      <input type="text" name="username" autoComplete="username" value={st.username} readOnly hidden />
      <div>
        <label className="lbl" htmlFor="su-pw">
          New password
        </label>
        <input id="su-pw" className="in" type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} aria-describedby="su-rules" autoFocus />
      </div>
      <ul id="su-rules" className="muted small" style={{ margin: 0, paddingLeft: 18 }}>
        {checks.map((c) => (
          <li key={c.label} style={{ color: c.ok ? 'var(--ok-fg)' : undefined }}>
            {c.ok ? '✓ ' : ''}
            {c.label}
          </li>
        ))}
        <li>Not a common password (checked when you continue)</li>
        <li>Any characters, spaces too; a few unrelated words work well</li>
      </ul>
      <div>
        <label className="lbl" htmlFor="su-pw2">
          Repeat it
        </label>
        <input id="su-pw2" className="in" type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} />
      </div>
      {err && (
        <div className="note crit" role="alert">
          {err}
        </div>
      )}
      <button type="submit" className="btn pri" disabled={busy || !checks.every((c) => c.ok) || !pw2}>
        Continue
      </button>
    </form>
  );
}

function TOTPStep({ onDone }: { onDone: (codes: string[]) => void }) {
  const [en, setEn] = useState<TOTPEnrollment | null>(null);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    localPost<TOTPEnrollment>('setup/totp')
      .then(setEn)
      .catch((e) => setErr(errorMessage(e)));
  }, []);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr('');
    try {
      const r = await localPost<{ recovery_codes: string[] }>('setup/totp/confirm', { code });
      onDone(r.recovery_codes);
    } catch (x) {
      setErr(errorMessage(x));
      setCode('');
    } finally {
      setBusy(false);
    }
  };
  if (!en) return err ? <div className="note crit" role="alert">{err}</div> : <Spinner label="Making your authenticator key" />;
  return (
    <form className="stack-sm" style={{ gap: 14 }} onSubmit={submit} noValidate>
      <div className="muted small">1. Scan with an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password, Aegis…).</div>
      <img src={en.qr_png} alt="QR code of your authenticator key" width={200} height={200} style={{ background: '#fff', padding: 8, borderRadius: 8, alignSelf: 'center' }} />
      <div className="muted small">2. Can't scan? Enter this key:</div>
      <div className="inline" style={{ justifyContent: 'space-between' }}>
        <span className="mono" style={{ fontSize: 15, letterSpacing: '.04em' }}>
          {en.key}
        </span>
        <CopyButton text={en.key.replace(/ /g, '')} label="Copy key" className="btn sm" />
      </div>
      <div>
        <label className="lbl" htmlFor="su-code">
          3. Type the 6-digit code it shows
        </label>
        <input
          id="su-code"
          className="in mono"
          inputMode="numeric"
          autoComplete="one-time-code"
          value={code}
          onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
          placeholder="123456"
        />
      </div>
      {err && (
        <div className="note crit" role="alert">
          {err}
        </div>
      )}
      <button type="submit" className="btn pri" disabled={busy || code.length !== 6}>
        Verify and continue
      </button>
    </form>
  );
}

function CodesStep({ initial, onDone }: { initial: string[]; onDone: () => void }) {
  const [codes, setCodesState] = useState<string[]>(initial);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  useEffect(() => {
    // A reload after the authenticator step: new codes (the earlier ones were never seen).
    if (codes.length === 0)
      localPost<{ recovery_codes: string[] }>('setup/recovery-codes')
        .then((r) => setCodesState(r.recovery_codes))
        .catch((e) => setErr(errorMessage(e)));
  }, [codes.length]);
  const text = codes.join('\n') + '\n';
  const download = () => {
    const url = URL.createObjectURL(new Blob([`Olympos recovery codes. Each works once.\n\n${text}`], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'olympos-recovery-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
  };
  const finish = async () => {
    setBusy(true);
    setErr('');
    try {
      await localPost('setup/finish');
      codesRef.current = [];
      onDone();
    } catch (x) {
      setErr(errorMessage(x));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="stack-sm" style={{ gap: 14 }}>
      <h2 style={{ margin: 0, fontSize: 15 }}>Save your recovery codes</h2>
      <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>
        Each code works once, instead of the authenticator. This is the only time they are shown. Olympos stores only their hashes.
      </p>
      {codes.length > 0 ? (
        <ul className="mono" aria-label="Recovery codes" style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '6px 18px', listStyle: 'none', padding: 0, margin: 0, fontSize: 14 }}>
          {codes.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
      ) : (
        !err && <Spinner label="Making your recovery codes" />
      )}
      <div className="inline">
        <CopyButton text={text} label="Copy" className="btn sm" />
        <button type="button" className="btn sm" onClick={download} disabled={codes.length === 0}>
          Download .txt
        </button>
      </div>
      <label className="chk">
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        <span>I stored these codes somewhere safe</span>
      </label>
      {err && (
        <div className="note crit" role="alert">
          {err}
        </div>
      )}
      <button type="button" className="btn pri" disabled={!saved || busy || codes.length === 0} onClick={() => void finish()}>
        Finish
      </button>
    </div>
  );
}
