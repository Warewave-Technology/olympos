// Settings › Email (docs/design/settings-email.html; scheduled-reports.md decision 15, local-auth.md §6): the SMTP
// server everything that sends email shares, for global admins only. Encryption is STARTTLS or implicit TLS, never
// plain; the certificate is always verified (the system CAs plus an optional private CA); sign-in is a password or
// none (relay by source address). Send test shows the mail server's reply code. A change emits smtp.config_changed.
// When the config file sets the server (email.smtp), the page shows it read-only.
//
// The password is write-only: it lives only in its password input (DOM), never in React state, a query cache or a
// URL. It is read when the request leaves and the field is emptied once it is saved. Nothing ever shows it again.
// It stays with the server it was entered for: a new server, port, encryption, username or private CA asks for it
// again (the server refuses the change without it), so the stored password is never sent to another server.
import { useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, api } from '../../api/client';
import type { EmailSettings, EmailSettingsInput, EmailTestResult } from '../../api/types';
import { useCan } from '../../auth/me';
import { dateTime, shortDate } from '../../lib/format';
import { IconCheck } from '../../ui/icons';
import { Badge, ErrorState, Field, ForbiddenState, FormError, Loading, Modal, aria, useAction, useToast } from '../../ui/kit';
import { TagInput } from '../../ui/TagInput';
import { SettingsLayout } from './SettingsLayout';

const MB = 1 << 20;
const emailKey = ['settings', 'email'] as const;

type Form = Omit<EmailSettingsInput, 'password' | 'max_attachment_bytes'> & { max_mb: string };

function toForm(s: EmailSettings): Form {
  return {
    host: s.host,
    port: s.port,
    encryption: s.encryption,
    auth: s.auth,
    username: s.username,
    from_name: s.from_name,
    from_address: s.from_address,
    reply_to: s.reply_to,
    allowed_domains: s.allowed_domains,
    ca_pem: s.ca_pem,
    max_mb: String(Math.round((s.max_attachment_bytes || 10 * MB) / MB)),
  };
}

/** The fields a stored password is bound to changed from the saved settings. */
function serverChanged(f: Form, s: EmailSettings): boolean {
  return (
    f.host.trim().toLowerCase() !== s.host ||
    (Number(f.port) || 0) !== s.port ||
    f.encryption !== s.encryption ||
    f.username.trim() !== s.username ||
    f.ca_pem.trim() !== s.ca_pem
  );
}

function validDomain(v: string): string | null {
  return /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$/i.test(v) ? null : `"${v}" is not a domain such as contoso.com (list subdomains one by one; an international domain in its xn-- form).`;
}

export function EmailSettingsPage() {
  const admin = useCan('admin_global');
  const q = useQuery({ queryKey: emailKey, queryFn: () => api.get<EmailSettings>('/settings/email'), enabled: admin });
  return (
    <SettingsLayout current="email" sub="Outgoing email for scheduled reports">
      {!admin ? (
        <ForbiddenState what="Settings › Email (admin with scope all)" />
      ) : q.isPending ? (
        <Loading label="Loading the email settings…" />
      ) : q.isError ? (
        <ErrorState what="the email settings" error={q.error} onRetry={() => q.refetch()} />
      ) : (
        <EmailForm key={q.data.updated_at ?? 'new'} s={q.data} />
      )}
    </SettingsLayout>
  );
}

function EmailForm({ s }: { s: EmailSettings }) {
  const [f, setF] = useState<Form>(() => toForm(s));
  const set = (p: Partial<Form>) => setF((x) => ({ ...x, ...p }));
  const pw = useRef<HTMLInputElement>(null);
  const [replacing, setReplacing] = useState(!s.password_set);
  const [showCA, setShowCA] = useState(!!s.ca_pem);
  const [testing, setTesting] = useState(false);
  const save = useAction<EmailSettings>();
  const qc = useQueryClient();
  const toast = useToast();
  const locked = s.source === 'config';
  const fields = save.error instanceof ApiError ? save.error.fields : {};
  const moved = s.password_set && serverChanged(f, s);
  const typing = !s.password_set || replacing || moved;

  const onSave = async () => {
    const password = pw.current?.value ?? '';
    const body: EmailSettingsInput = { ...f, port: Number(f.port) || 0, max_attachment_bytes: Math.round(Number(f.max_mb) * MB) || 0 };
    if (f.auth === 'password' && password) body.password = password;
    const r = await save.run(() => api.put<EmailSettings>('/settings/email', body));
    if (!r) return;
    if (pw.current) pw.current.value = '';
    qc.setQueryData(emailKey, r);
    toast('Saved the email settings.');
  };

  const setEncryption = (encryption: Form['encryption']) =>
    setF((x) => ({ ...x, encryption, port: (x.port === 587 && encryption === 'tls') || (x.port === 465 && encryption === 'starttls') || !x.port ? (encryption === 'tls' ? 465 : 587) : x.port }));

  return (
    <section className="card pad-lg stack" aria-labelledby="em-t">
      <div className="spread">
        <div className="head-text">
          <h2 id="em-t">Email (SMTP)</h2>
          <div className="desc">Used for scheduled reports. Olympos sends; your mail server signs (DKIM, SPF, DMARC) and delivers.</div>
        </div>
        {s.last_test && (
          <Badge tone={s.last_test.ok ? 'ok' : 'crit'} title={`${s.last_test.code} ${s.last_test.reply}`}>
            Last test {shortDate(s.last_test.at)} · {s.last_test.ok ? 'accepted' : `refused${s.last_test.code ? ` (${s.last_test.code})` : ''}`}
          </Badge>
        )}
      </div>
      {locked && (
        <div className="note" role="note">
          Set in the config file (<span className="mono">email.smtp</span>): change it there and restart the server. Send test still works.
        </div>
      )}
      <FormError error={save.error} />
      <fieldset className="stack" disabled={locked} style={{ border: 0, padding: 0, margin: 0 }}>
        <legend className="sr-only">SMTP server</legend>
        <div className="grid-2">
          <Field label="Server" htmlFor="em-host" error={fields.host}>
            <input className="in mono" value={f.host} onChange={(e) => set({ host: e.target.value })} placeholder="smtp.contoso.com" {...aria('em-host', fields.host)} />
          </Field>
          <Field label="Port" htmlFor="em-port" error={fields.port}>
            <input className="in mono" type="number" min={1} max={65535} value={f.port || ''} onChange={(e) => set({ port: Number(e.target.value) })} {...aria('em-port', fields.port)} />
          </Field>
        </div>
        <fieldset className="pills" aria-label="Encryption" style={{ border: 0, padding: 0, margin: 0 }}>
          <legend className="lbl">Encryption</legend>
          <label className="chk">
            <input type="radio" name="em-enc" checked={f.encryption === 'starttls'} onChange={() => setEncryption('starttls')} /> STARTTLS (required)
          </label>
          <label className="chk">
            <input type="radio" name="em-enc" checked={f.encryption === 'tls'} onChange={() => setEncryption('tls')} /> TLS (implicit, 465)
          </label>
        </fieldset>
        {fields.encryption && (
          <div className="field-error" role="alert">
            {fields.encryption}
          </div>
        )}
        <fieldset className="pills" aria-label="Sign-in" style={{ border: 0, padding: 0, margin: 0 }}>
          <legend className="lbl">Sign-in</legend>
          <label className="chk">
            <input type="radio" name="em-auth" checked={f.auth === 'password'} onChange={() => set({ auth: 'password' })} /> Username and password
          </label>
          <label className="chk">
            <input type="radio" name="em-auth" checked={f.auth === 'none'} onChange={() => set({ auth: 'none' })} /> No authentication (relay by IP)
          </label>
        </fieldset>
        {f.auth === 'password' && (
          <div className="grid-2">
            <Field label="Username" htmlFor="em-user" error={fields.username}>
              <input className="in mono" value={f.username} onChange={(e) => set({ username: e.target.value })} autoComplete="off" {...aria('em-user', fields.username)} />
            </Field>
            <Field
              label="Password"
              htmlFor="em-pw"
              error={fields.password}
              hint={
                !typing
                  ? `Stored encrypted${s.password_set_at ? ` · set ${shortDate(s.password_set_at)}` : ''}`
                  : moved
                    ? 'Enter the password again: the server, port, encryption, username or private CA changed, and the stored password is never sent to another server.'
                    : 'Encrypted with the Olympos key and never shown again.'
              }
            >
              {!typing ? (
                <span className="inline-sm" style={{ flexWrap: 'nowrap', width: '100%' }}>
                  <input id="em-pw" className="in" value="••••••••" readOnly aria-describedby="em-pw-hint" />
                  <button type="button" className="btn sm" onClick={() => setReplacing(true)} disabled={locked}>
                    Replace
                  </button>
                </span>
              ) : (
                <input ref={pw} type="password" className="in" autoComplete="new-password" {...aria('em-pw', fields.password, true)} />
              )}
            </Field>
          </div>
        )}
        <div className="grid-2">
          <Field label="From" htmlFor="em-from" error={fields.from_address ?? fields.from_name} hint="The sender name and address. The mail server must be allowed to send as it.">
            <span className="inline-sm" style={{ flexWrap: 'nowrap', width: '100%' }}>
              <input className="in" value={f.from_name} onChange={(e) => set({ from_name: e.target.value })} placeholder="Olympos" aria-label="Sender name" style={{ maxWidth: 160 }} />
              <input className="in mono" value={f.from_address} onChange={(e) => set({ from_address: e.target.value })} placeholder="olympos@contoso.com" style={{ flex: 1 }} {...aria('em-from', fields.from_address, true)} />
            </span>
          </Field>
          <Field label="Reply-To · optional" htmlFor="em-reply" error={fields.reply_to}>
            <input className="in mono" value={f.reply_to} onChange={(e) => set({ reply_to: e.target.value })} placeholder="platform@contoso.com" {...aria('em-reply', fields.reply_to)} />
          </Field>
        </div>
        <Field label="Allowed recipient domains" htmlFor="em-dom" error={fields.allowed_domains} hint="Reports go only to addresses in these domains, matched exactly: list a subdomain on its own. Checked when a report is saved and again when it is sent.">
          <TagInput id="em-dom" mode="values" value={f.allowed_domains} onChange={(v) => set({ allowed_domains: v.map((x) => x.toLowerCase()) })} validate={validDomain} placeholder="contoso.com" listLabel="Allowed domains" readOnly={locked} aria-describedby="em-dom-hint" />
        </Field>
        <div>
          <div className="lbl">Certificate</div>
          <div className="chk">
            <IconCheck className="ico ico-ok" /> Always verified, against the system CAs{s.ca.length ? ` and ${s.ca.map((c) => c.subject).join(', ')}` : ''}.
            {!showCA && !locked && (
              <button type="button" className="btn sm" onClick={() => setShowCA(true)} style={{ marginLeft: 8 }}>
                Add a private CA
              </button>
            )}
          </div>
          {showCA && (
            <Field label="Private CA (PEM)" htmlFor="em-ca" error={fields.ca_pem} hint="Added to the system CAs, for a mail server whose certificate an internal CA issued.">
              <textarea className="in mono" rows={5} value={f.ca_pem} onChange={(e) => set({ ca_pem: e.target.value })} placeholder="-----BEGIN CERTIFICATE-----" {...aria('em-ca', fields.ca_pem, true)} />
            </Field>
          )}
        </div>
        <Field label="Attachment limit" htmlFor="em-max" error={fields.max_attachment_bytes} hint="A larger PDF is left in the archive, and the email says so.">
          <span className="inline-sm" style={{ flexWrap: 'nowrap', width: '100%' }}>
            <input className="in mono" type="number" min={0} max={100} value={f.max_mb} onChange={(e) => set({ max_mb: e.target.value })} style={{ maxWidth: 100 }} {...aria('em-max', fields.max_attachment_bytes, true)} />
            <span className="muted small">MB</span>
          </span>
        </Field>
      </fieldset>
      <p className="muted small" style={{ margin: 0 }}>
        Plain, unencrypted SMTP is not offered. A report is “accepted by mail server” once the server answers 2xx; bounces are not tracked.
        {s.updated_at ? ` Saved ${dateTime(s.updated_at)}.` : ''}
      </p>
      <div className="inline">
        <button type="button" className="btn" onClick={() => setTesting(true)} disabled={!s.configured}>
          Send test
        </button>
        {!locked && (
          <button type="button" className="btn pri" onClick={() => void onSave()} disabled={save.pending}>
            {save.pending ? 'Saving…' : 'Save'}
          </button>
        )}
      </div>
      {testing && <TestDialog domains={s.allowed_domains} onClose={() => setTesting(false)} />}
    </section>
  );
}

function TestDialog({ domains, onClose }: { domains: string[]; onClose: () => void }) {
  const [to, setTo] = useState('');
  const send = useAction<EmailTestResult>();
  const [res, setRes] = useState<EmailTestResult | null>(null);
  const qc = useQueryClient();
  const onSend = async () => {
    setRes(null);
    const r = await send.run(() => api.post<EmailTestResult>('/settings/email/test', { to }));
    if (r) {
      setRes(r);
      void qc.invalidateQueries({ queryKey: emailKey });
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title="Send a test email"
      description={`To an address in an allowed domain (${domains.join(', ') || 'none yet'}). The mail server's reply code is shown.`}
    >
      <Field label="To" htmlFor="em-to" error={send.error instanceof ApiError ? send.error.fields.to : undefined}>
        <input className="in mono" value={to} onChange={(e) => setTo(e.target.value)} placeholder={`you@${domains[0] ?? 'contoso.com'}`} {...aria('em-to')} />
      </Field>
      {!(send.error instanceof ApiError && send.error.fields.to) && <FormError error={send.error} />}
      <div aria-live="polite">
        {res &&
          (res.ok ? (
            <div className="note ok" role="status">
              <IconCheck className="ico" /> Accepted by the mail server: <span className="mono">{res.code} {res.reply}</span>
            </div>
          ) : (
            <div className="note crit" role="status">
              <b>Not sent{res.code ? ` (${res.code})` : ''}.</b> {res.error} {res.reply && <span className="mono">{res.reply}</span>}
            </div>
          ))}
      </div>
      <div className="foot-actions">
        <button type="button" className="btn" onClick={onClose}>
          Close
        </button>
        <button type="button" className="btn pri" onClick={() => void onSend()} disabled={!to.trim() || send.pending}>
          {send.pending ? 'Sending…' : 'Send test'}
        </button>
      </div>
    </Modal>
  );
}
