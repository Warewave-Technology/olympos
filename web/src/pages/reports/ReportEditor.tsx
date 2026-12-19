// Report editor (docs/design/reports-editor.html): the type, name and scope (with the live cluster count), the
// schedule and the period it covers, the thresholds, the process owner, the archive destination, the delivery
// (recipients in the allowed domains, email + PDF, Slack, Send test to me) and a preview from live data. The scope
// must lie inside the user's report-admin scope; the server checks it on save, on preview and on a test send, and
// checks the recipients' domains on save and again at send time.
import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, api, buildUrl, requestText } from '../../api/client';
import type { Destination, ItemList, ReportCadence, ReportDefinition, ReportDefinitionInput, ReportDeliveryOptions, ReportSendTestResult, ReportThresholds, ReportType } from '../../api/types';
import { useMe } from '../../auth/me';
import { can } from '../../auth/permissions';
import { timeZones } from '../../lib/cron';
import { plural } from '../../lib/format';
import { matchesSelector } from '../../lib/labels';
import { reportEditorRoute } from '../../router';
import { useClusterList } from '../../ui/clusterScope';
import { IconCheck } from '../../ui/icons';
import { ErrorState, ForbiddenState, FormError, Loading, Modal, aria, useAction, useToast } from '../../ui/kit';
import { subscriptionLabels, useCloudSubscriptions } from '../../ui/clouds';
import { CADENCE_LABEL, CLOUD_TYPES, LATER_TYPES, REPORT_TYPE_DESC, REPORT_TYPE_LABEL, ReportFrame, THRESHOLD_ROWS, WEEKDAYS, coversText, nextReport, ordinal } from '../../ui/reports';
import { Select } from '../../ui/Select';
import { PageHead } from '../../ui/status';
import { ScopeInput, TagInput } from '../../ui/TagInput';
import { reportKeys, useReportDefinitions } from './ReportsPage';

type Draft = Omit<ReportDefinitionInput, 'thresholds' | 'archive_destination_id' | 'enabled' | 'slack_channel_id'> & {
  id?: string;
  thresholds: ReportThresholds;
  archive_destination_id: string;
  enabled: boolean;
  slack_channel_id: string;
};

function fromDefinition(d: ReportDefinition): Draft {
  return {
    id: d.id,
    name: d.name,
    type: d.type,
    scope_selector: d.scope_selector === 'all' ? '' : d.scope_selector,
    cadence: d.cadence,
    send_day: d.send_day,
    send_time: d.send_time,
    timezone: d.timezone,
    thresholds: d.thresholds,
    process_owner: d.process_owner,
    archive_destination_id: d.archive_destination_id ?? '',
    enabled: d.enabled,
    recipients: d.recipients ?? [],
    email: d.email,
    attach_pdf: d.attach_pdf,
    slack_channel_id: d.slack_channel_id ?? '',
  };
}

function blank(defaults: ReportThresholds, scope: string): Draft {
  return {
    name: '',
    type: 'executive',
    scope_selector: scope,
    cadence: 'monthly',
    send_day: 1,
    send_time: '08:00',
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
    thresholds: defaults,
    process_owner: 'Platform team',
    archive_destination_id: '',
    enabled: true,
    recipients: [],
    email: false,
    attach_pdf: true,
    slack_channel_id: '',
  };
}

function toInput(d: Draft): ReportDefinitionInput {
  return {
    name: d.name,
    type: d.type,
    scope_selector: d.scope_selector.trim() || 'all',
    cadence: d.cadence,
    send_day: d.send_day,
    send_time: d.send_time,
    timezone: d.timezone,
    // an emptied cell is left out, so the server applies its default
    thresholds: Object.fromEntries(Object.entries(d.thresholds).filter(([, v]) => !Number.isNaN(v))),
    process_owner: d.process_owner,
    archive_destination_id: d.archive_destination_id || null,
    enabled: d.enabled,
    recipients: d.recipients,
    email: d.email,
    attach_pdf: d.attach_pdf,
    slack_channel_id: d.slack_channel_id || null,
  };
}

export function ReportEditorPage() {
  const search = reportEditorRoute.useSearch();
  const me = useMe();
  const defs = useReportDefinitions();
  if (!can(me, 'report_edit')) return <ForbiddenState what="the report editor (it needs the report-admin role)" />;
  if (defs.isPending) return <Loading label="Loading reports…" />;
  if (defs.isError) return <ErrorState what="reports" error={defs.error} onRetry={() => defs.refetch()} />;
  const editing = search.definition ? defs.data.items.find((d) => d.id === search.definition) : undefined;
  if (search.definition && !editing) return <ErrorState what="this report" error={new ApiError(404, 'Not found, or outside your report-admin scope.')} />;
  // A report-admin without scope all starts from its own scope: "all" would be refused.
  const own = me.grants.find((g) => g.role === 'report-admin')?.scope;
  const start = !can(me, 'report_edit_global') && own && own !== 'all' ? own : '';
  return <Editor key={editing?.id ?? 'new'} initial={editing ? fromDefinition(editing) : blank(defs.data.default_thresholds, start)} />;
}

function Editor({ initial }: { initial: Draft }) {
  const me = useMe();
  const global = can(me, 'report_edit_global');
  const [d, setD] = useState<Draft>(initial);
  const [preview, setPreview] = useState<string | null>(null);
  const set = (p: Partial<Draft>) => setD((x) => ({ ...x, ...p }));
  const save = useAction<ReportDefinition>();
  const qc = useQueryClient();
  const toast = useToast();
  const navigate = useNavigate();
  const { q: clustersQ, list: clusters } = useClusterList();
  const destQ = useQuery({ queryKey: ['destinations'], queryFn: () => api.get<ItemList<Destination>>('/destinations') });
  const optsQ = useQuery({ queryKey: ['reports', 'delivery-options'], queryFn: () => api.get<ReportDeliveryOptions>('/reports/delivery-options') });
  const sendTest = useAction<ReportSendTestResult>();
  const [tested, setTested] = useState<ReportSendTestResult | null>(null);
  // The fields the server refused, from Save, Preview or Send test to me: all three check the same definition.
  const [previewFields, setPreviewFields] = useState<Record<string, string>>({});
  const fields: Record<string, string> = { ...previewFields, ...fieldsOf(sendTest.error), ...fieldsOf(save.error) };
  const zones = useMemo(() => timeZones(), []);
  const next = nextReport(d.cadence, d.send_day, d.send_time, d.timezone);
  const scope = d.scope_selector.trim();
  const matching = clusters.filter((c) => !scope || matchesSelector(scope, c.labels ?? {})).length;
  // The cloud subscriptions the scope covers (the executive summary and the cloud report), from those the user may
  // read: only once Azure is connected.
  const subsQ = useCloudSubscriptions();
  const cloud = CLOUD_TYPES.includes(d.type) && !!subsQ.data?.connected;
  const subs = subsQ.data?.items ?? [];
  const matchingSubs = subs.filter((s) => !scope || matchesSelector(scope, subscriptionLabels(s))).length;
  const scopeCount = (n: number) => plural(n, 'cluster') + (cloud ? ` and ${plural(scope ? matchingSubs : subs.length, 'subscription')}` : '');
  const ownScopes = me.grants.filter((g) => g.role === 'report-admin' || g.role === 'admin').map((g) => g.scope);

  const setCadence = (cadence: ReportCadence) => setD((x) => ({ ...x, cadence, send_day: cadence === 'weekly' ? Math.min(x.send_day, 7) : x.send_day }));
  const setThreshold = (k: keyof ReportThresholds, v: string) => setD((x) => ({ ...x, thresholds: { ...x.thresholds, [k]: v === '' ? Number.NaN : Number(v) } }));

  const onSave = async () => {
    const body = toInput(d);
    const r = await save.run(() => (d.id ? api.put<ReportDefinition>(`/reports/definitions/${d.id}`, body) : api.post<ReportDefinition>('/reports/definitions', body)));
    if (!r) {
      window.scrollTo?.({ top: 0 });
      return;
    }
    void qc.invalidateQueries({ queryKey: reportKeys.definitions });
    toast(`Saved ${r.name}.`);
    void navigate({ to: '/reports' });
  };

  const onSendTest = async () => {
    setTested(null);
    const r = await sendTest.run(() => api.post<ReportSendTestResult>('/reports/send-test', toInput(d)));
    if (r) setTested(r);
  };
  const testable = !!optsQ.data?.email.configured && !!optsQ.data.me;

  const previewUrl = () => {
    const { archive_destination_id: _, ...rest } = toInput(d);
    return buildUrl('/reports/preview', { definition: JSON.stringify(rest) });
  };

  const types = Object.keys(REPORT_TYPE_LABEL) as ReportType[];
  const rows = THRESHOLD_ROWS.filter((r) => r.types.includes(d.type));
  return (
    <>
      <PageHead
        crumbs={
          <>
            <Link to="/reports">Reports</Link> / {d.id ? initial.name : 'New report'}
          </>
        }
        title={d.id ? 'Edit report' : 'New report'}
        actions={
          <>
            <Link to="/reports" className="btn">
              Cancel
            </Link>
            <button type="button" className="btn" onClick={() => void onSendTest()} disabled={!testable || sendTest.pending} title={testable ? `Sends this report, from live data, to ${optsQ.data?.me} only` : undefined}>
              {sendTest.pending ? 'Sending…' : 'Send test to me'}
            </button>
            <button type="button" className="btn" onClick={() => setPreview(previewUrl())}>
              Preview
            </button>
            <button type="button" className="btn pri" onClick={() => void onSave()} disabled={save.pending}>
              {save.pending ? 'Saving…' : 'Save'}
            </button>
          </>
        }
      />
      <FormError error={save.error} />
      <div className="editor-cols">
        <div className="editor-main">
          <section className="card pad-lg stack-sm" aria-labelledby="rep-h">
            <h2 id="rep-h">Report</h2>
            <fieldset className="opts report-types">
              <legend className="sr-only">Report type</legend>
              {types.map((t) => (
                <label className="opt" key={t}>
                  <input type="radio" name="rtype" checked={d.type === t} onChange={() => set(t === 'cloud' ? { type: t, cadence: 'monthly' } : { type: t })} />
                  <span>
                    <span className="t1">{REPORT_TYPE_LABEL[t]}</span>
                    <span className="t2">{REPORT_TYPE_DESC[t]}</span>
                  </span>
                </label>
              ))}
              {LATER_TYPES.map((t) => (
                <label className="opt" key={t.id}>
                  <input type="radio" name="rtype" disabled />
                  <span>
                    <span className="t1">{t.label}</span>
                    <span className="t2">{t.desc}</span>
                  </span>
                </label>
              ))}
            </fieldset>
            {fields.type && (
              <div className="field-error" role="alert">
                {fields.type}
              </div>
            )}
            <div className="grid-2">
              <div>
                <label className="lbl" htmlFor="rn">
                  Name
                </label>
                <input className="in" value={d.name} onChange={(e) => set({ name: e.target.value })} maxLength={120} placeholder="Monthly executive summary" {...aria('rn', fields.name)} />
                {fields.name && (
                  <div className="field-error" id="rn-err" role="alert">
                    {fields.name}
                  </div>
                )}
              </div>
              <div>
                <label className="lbl" htmlFor="rpo">
                  Process owner
                </label>
                <input className="in" value={d.process_owner} onChange={(e) => set({ process_owner: e.target.value })} maxLength={80} {...aria('rpo', fields.process_owner, true)} />
                {fields.process_owner ? (
                  <div className="field-error" id="rpo-err" role="alert">
                    {fields.process_owner}
                  </div>
                ) : (
                  <div className="field-hint" id="rpo-hint">
                    The team that owns process actions (such as “review the patch process”). Other actions go to the cluster’s team label.
                  </div>
                )}
              </div>
            </div>
            <div>
              <label className="lbl" htmlFor="rs">
                Scope
              </label>
              <ScopeInput
                id="rs"
                value={d.scope_selector}
                onChange={(v) => set({ scope_selector: v })}
                placeholder={global ? (cloud ? 'All clusters and subscriptions · add env=prod' : 'All clusters · add team=payments') : 'add team=payments'}
                hideCount
                error={fields.scope_selector}
                hintId="rs-hint"
              />
              <div className="spread small" style={{ marginTop: 6 }}>
                <span className="muted" id="rs-hint">
                  {global
                    ? CLOUD_TYPES.includes(d.type)
                      ? 'All clusters and cloud subscriptions, or those whose labels match: env=prod covers the subscriptions tagged env=prod, team labels none.'
                      : 'All clusters, or the clusters whose labels match.'
                    : `Must lie inside your report-admin scope: ${ownScopes.join(' or ')}.`}
                </span>
                <span className="muted" aria-live="polite">
                  {clustersQ.isPending || (CLOUD_TYPES.includes(d.type) && subsQ.isPending)
                    ? ''
                    : scope
                      ? `Matches ${scopeCount(matching)} today`
                      : `All ${cloud ? 'clusters and subscriptions' : 'clusters'} · ${scopeCount(clusters.length)} today`}
                </span>
              </div>
              {fields.scope_selector && (
                <div className="field-error" role="alert">
                  {fields.scope_selector}
                </div>
              )}
            </div>
          </section>

          <section className="card pad-lg stack-sm" aria-labelledby="sch-h">
            <div className="spread">
              <h2 id="sch-h">Schedule</h2>
              <label className="chk">
                <input type="checkbox" checked={d.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> Enabled
              </label>
            </div>
            <div className="pills" role="group" aria-label="Cadence">
              {(Object.keys(CADENCE_LABEL) as ReportCadence[]).map((c) => (
                <button key={c} type="button" className="pill" aria-pressed={d.cadence === c} onClick={() => setCadence(c)}>
                  {CADENCE_LABEL[c]}
                </button>
              ))}
            </div>
            <div className="grid-3">
              <div>
                <label className="lbl" htmlFor="rd">
                  Send on
                </label>
                <Select
                  id="rd"
                  value={String(d.send_day)}
                  onChange={(v) => set({ send_day: Number(v) })}
                  options={
                    d.cadence === 'weekly'
                      ? WEEKDAYS.map((w, i) => ({ value: String(i + 1), label: w }))
                      : Array.from({ length: 28 }, (_, i) => ({ value: String(i + 1), label: `${ordinal(i + 1)} day${d.cadence === 'quarterly' ? ' of the quarter’s first month' : ''}` }))
                  }
                  invalid={!!fields.send_day}
                />
                {fields.send_day && (
                  <div className="field-error" role="alert">
                    {fields.send_day}
                  </div>
                )}
              </div>
              <div>
                <label className="lbl" htmlFor="rt">
                  At
                </label>
                <input className="in mono" type="time" value={d.send_time} onChange={(e) => set({ send_time: e.target.value })} {...aria('rt', fields.send_time)} />
                {fields.send_time && (
                  <div className="field-error" id="rt-err" role="alert">
                    {fields.send_time}
                  </div>
                )}
              </div>
              <div>
                <label className="lbl" htmlFor="tz">
                  Time zone
                </label>
                <Select id="tz" value={d.timezone} onChange={(v) => set({ timezone: v })} options={zones.map((z) => ({ value: z, label: z }))} searchable searchLabel="Filter time zones" invalid={!!fields.timezone} />
                {fields.timezone && (
                  <div className="field-error" role="alert">
                    {fields.timezone}
                  </div>
                )}
              </div>
            </div>
            <div>
              <label className="lbl" htmlFor="rc">
                Covers
              </label>
              <input id="rc" className="in" value={coversText(d.cadence)} readOnly />
            </div>
            <div className="muted small" aria-live="polite">
              {!d.enabled ? 'Disabled: no reports are made. Enabling it again starts from the next send time; the periods in between are not made.' : next ? `Next: ${next.at} · covers ${next.covers}` : ''}
            </div>
            <div className="muted small">
              The numbers cover the same dates as whole UTC days, so a period’s edges are off by the time zone’s offset. State at period end is read from the night after it ends.
            </div>
          </section>

          <section className="card pad-lg stack-sm" aria-labelledby="thr-h">
            <h2 id="thr-h">Thresholds</h2>
            <p className="muted small" style={{ margin: 0 }}>
              Status colours in the report come only from these rules, so the same numbers always give the same status. A count of 0 turns its condition off; an empty cell is the
              default.
            </p>
            {fields.thresholds && (
              <div className="field-error" role="alert">
                {fields.thresholds}
              </div>
            )}
            <div className="table-wrap">
              <table className="t" aria-label="Thresholds">
                <thead>
                  <tr>
                    <th>Area</th>
                    <th>Metric</th>
                    <th>Watch when</th>
                    <th>Act when</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={`${r.area}-${r.metric}`}>
                      <td>{r.area}</td>
                      <td className="wrap">{r.metric}</td>
                      {[r.watch, r.act].map((c, i) => (
                        <td key={i}>
                          {'text' in c ? (
                            <span className="muted">{c.text}</span>
                          ) : (
                            <ThresholdInput
                              id={`th-${c.key}`}
                              label={`${r.area} ${i === 0 ? 'Watch' : 'Act'}: ${r.metric}`}
                              prefix={c.prefix}
                              unit={c.unit}
                              step={c.step}
                              value={d.thresholds[c.key]}
                              onChange={(v) => setThreshold(c.key, v)}
                              error={fields[`thresholds.${c.key}`]}
                            />
                          )}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>

        <aside className="editor-side">
          <DeliveryCard d={d} set={set} fields={fields} opts={optsQ.data} loading={optsQ.isPending} onSendTest={() => void onSendTest()} testing={sendTest.pending} testable={testable} tested={tested} testError={sendTest.error} />
          <section className="card pad-lg stack-sm" aria-labelledby="arc-h">
            <h2 id="arc-h">Archive</h2>
            <div>
              <label className="lbl" htmlFor="ad">
                Destination
              </label>
              <Select
                id="ad"
                value={d.archive_destination_id}
                onChange={(v) => set({ archive_destination_id: v })}
                placeholder={destQ.isPending ? 'Loading destinations…' : 'Choose a destination'}
                options={(destQ.data?.items ?? []).map((x) => ({ value: x.id, label: x.name }))}
                invalid={!!fields.archive_destination_id}
                aria-describedby="ad-hint"
              />
              {fields.archive_destination_id ? (
                <div className="field-error" role="alert">
                  {fields.archive_destination_id}
                </div>
              ) : (
                <div className="field-hint" id="ad-hint">
                  Required: a report is viewed from its archive only. Objects are kept for the report tier (7 years by default), locked where the destination locks objects.
                </div>
              )}
            </div>
            <div className="chk">
              <IconCheck className="ico ico-ok" /> Signed with the Olympos report key (Key Vault)
            </div>
            <div className="chk">
              <IconCheck className="ico ico-ok" /> Snapshot of the period; later data changes do not alter it
            </div>
          </section>
          <section className="card pad-lg stack-sm" aria-labelledby="pre-h">
            <h2 id="pre-h">Preview</h2>
            <p className="muted small" style={{ margin: 0 }}>
              Builds this report from live data for the last full period, without saving, signing or archiving it.
            </p>
            <button type="button" className="btn self-start" onClick={() => setPreview(previewUrl())}>
              Preview report
            </button>
          </section>
        </aside>
      </div>
      {preview && <PreviewDialog url={preview} onClose={() => setPreview(null)} onFields={setPreviewFields} />}
    </>
  );
}

/** A recipient chip: an address, as the server checks it (it checks again, with the allowed domains, on save). */
function recipientError(domains: string[]) {
  return (v: string): string | null => {
    if (/[\r\n]/.test(v)) return 'No line breaks.';
    if (!/^[^\s@<>",;]+@[a-z0-9.-]+\.[a-z][a-z0-9-]*$/i.test(v)) return `"${v}" is not an address such as name@example.com.`;
    const domain = v.slice(v.lastIndexOf('@') + 1).toLowerCase();
    if (domains.length && !domains.includes(domain)) return `${domain} is not an allowed recipient domain (Settings › Email).`;
    return null;
  };
}

function DeliveryCard({
  d,
  set,
  fields,
  opts,
  loading,
  onSendTest,
  testing,
  testable,
  tested,
  testError,
}: {
  d: Draft;
  set: (p: Partial<Draft>) => void;
  fields: Record<string, string>;
  opts?: ReportDeliveryOptions;
  loading: boolean;
  onSendTest: () => void;
  testing: boolean;
  testable: boolean;
  tested: ReportSendTestResult | null;
  testError: unknown;
}) {
  const configured = !!opts?.email.configured;
  const domains = opts?.email.allowed_domains ?? [];
  const locals = (opts?.local_users ?? []).filter((u) => !d.recipients.includes(u.email));
  const channels = opts?.slack_channels ?? [];
  return (
    <section className="card pad-lg stack-sm" aria-labelledby="del-h">
      <h2 id="del-h">Recipients</h2>
      <div>
        <label className="lbl" htmlFor="rr">
          Email addresses
        </label>
        <TagInput
          id="rr"
          mode="values"
          value={d.recipients}
          onChange={(v) => set({ recipients: v.map((x) => x.toLowerCase()) })}
          validate={recipientError(domains)}
          placeholder={configured ? 'name@' + (domains[0] ?? 'example.com') : 'Email is not configured'}
          disabled={!configured}
          listLabel="Recipients"
          max={50}
          aria-invalid={!!fields.recipients}
          aria-describedby="rr-hint"
        />
        {fields.recipients && (
          <div className="field-error" role="alert">
            {fields.recipients}
          </div>
        )}
      </div>
      {locals.length > 0 && (
        <div>
          <label className="lbl" htmlFor="rlu">
            Add a local user
          </label>
          <Select id="rlu" value="" onChange={(v) => v && set({ recipients: [...d.recipients, v] })} placeholder="Choose a user with an email" options={locals.map((u) => ({ value: u.email, label: `${u.name} · ${u.email}` }))} />
        </div>
      )}
      <label className="chk">
        <input type="checkbox" checked={d.email} onChange={(e) => set({ email: e.target.checked })} disabled={!configured} /> Email
      </label>
      <label className="chk" style={{ marginLeft: 22 }}>
        <input type="checkbox" checked={d.attach_pdf} onChange={(e) => set({ attach_pdf: e.target.checked })} disabled={!configured || !d.email} /> Attach the PDF
      </label>
      <div>
        <label className="lbl" htmlFor="rsl">
          Slack · summary and PDF
        </label>
        <Select
          id="rsl"
          value={d.slack_channel_id}
          onChange={(v) => set({ slack_channel_id: v })}
          options={[{ value: '', label: 'No Slack post' }, ...channels.map((c) => ({ value: c.id, label: c.name }))]}
          invalid={!!fields.slack_channel_id}
          aria-describedby="rsl-hint"
        />
        {fields.slack_channel_id ? (
          <div className="field-error" role="alert">
            {fields.slack_channel_id}
          </div>
        ) : (
          <div className="field-hint" id="rsl-hint">
            {channels.length
              ? 'A channel an admin allowed to carry reports (Settings › Notifications); the Slack app needs files:write. The post and its PDF stay in Slack under its retention.'
              : 'No Slack channel may carry reports yet: an admin allows one in Settings › Notifications.'}
          </div>
        )}
      </div>
      <p className="muted small" id="rr-hint" style={{ margin: 0 }}>
        {loading
          ? 'Loading the email settings…'
          : configured
            ? `Sent over SMTP from ${opts?.email.from} (Settings › Email). Only addresses in ${domains.join(', ') || 'no domain yet'} can be added; others are refused. “Sent” means accepted by the mail server.`
            : 'Email is not configured: an admin sets the SMTP server in Settings › Email. Slack works without it.'}
      </p>
      <p className="muted small" style={{ margin: 0 }}>
        Recipients need no Olympos access: a report holds only names and aggregate numbers.
      </p>
      <button type="button" className="btn self-start" onClick={onSendTest} disabled={!testable || testing}>
        {testing ? 'Sending…' : 'Send test to me'}
      </button>
      <div className="muted small" aria-live="polite">
        {!loading && !testable && configured && 'Your account has no email address, so there is nowhere to send a test.'}
        {testable && !tested && `Goes only to ${opts?.me}, from live data, and is in the activity log.`}
        {tested &&
          (tested.ok ? (
            <span>
              <IconCheck className="ico ico-ok" /> Accepted by the mail server for {tested.to} ({tested.code}).
            </span>
          ) : (
            <span className="field-error">
              Not sent to {tested.to}
              {tested.code ? ` (${tested.code} ${tested.reply})` : ''}: {tested.error}
            </span>
          ))}
      </div>
      <FormError error={testError} />
    </section>
  );
}

function ThresholdInput({ id, label, prefix, unit, step, value, onChange, error }: { id: string; label: string; prefix: string; unit: string; step: number; value: number; onChange: (v: string) => void; error?: string }) {
  return (
    <div>
      <span className="inline-sm" style={{ flexWrap: 'nowrap' }}>
        <span className="mono muted">{prefix}</span>
        <input className="in mono threshold-in" type="number" min={0} step={step} value={Number.isNaN(value) ? '' : value} onChange={(e) => onChange(e.target.value)} aria-label={label} {...aria(id, error)} />
        {unit && <span className="muted small">{unit}</span>}
      </span>
      {error && (
        <div className="field-error" id={`${id}-err`} role="alert">
          {error}
        </div>
      )}
    </div>
  );
}

/** The preview from live data, framed from the server (its page brings its own sandboxing policy). */
function fieldsOf(error: unknown): Record<string, string> {
  return error instanceof ApiError ? error.fields : {};
}

/** The editor's names of the definition's fields, for a refusal shown over the form. */
const FIELD_LABELS: Record<string, string> = {
  name: 'Name',
  type: 'Report type',
  process_owner: 'Process owner',
  scope_selector: 'Scope',
  cadence: 'Schedule',
  send_day: 'Send on',
  send_time: 'At',
  timezone: 'Time zone',
  recipients: 'Email addresses',
  email: 'Email',
  slack_channel_id: 'Slack',
  archive_destination_id: 'Archive destination',
  thresholds: 'Thresholds',
};

function fieldLabel(key: string): string {
  if (key.startsWith('thresholds.')) {
    const row = THRESHOLD_ROWS.find((r) => [r.watch, r.act].some((c) => 'key' in c && c.key === key.slice('thresholds.'.length)));
    return row ? `Thresholds: ${row.area}, ${row.metric}` : 'Thresholds';
  }
  return FIELD_LABELS[key] ?? key;
}

function PreviewDialog({ url, onClose, onFields }: { url: string; onClose: () => void; onFields: (f: Record<string, string>) => void }) {
  const q = useQuery({
    queryKey: ['reports', 'preview', url],
    // Asked first, so that a refusal (the scope, a field) shows as a message rather than inside the frame.
    queryFn: () => requestText(url),
    retry: false,
    gcTime: 0,
  });
  // A refused field is highlighted in the form too, and cleared by a preview that works.
  useEffect(() => {
    if (q.isError) onFields(fieldsOf(q.error));
    else if (q.isSuccess) onFields({});
  }, [q.isError, q.isSuccess, q.error, onFields]);
  const refused = Object.entries(fieldsOf(q.error));
  return (
    <Modal open onClose={onClose} size="xl" eyebrow="Preview" title="Report preview" description="Live data for the last full period. Not signed or archived: the report made on the send day may differ.">
      {q.isPending ? (
        <Loading label="Building the preview…" />
      ) : q.isError ? (
        refused.length > 0 ? (
          // The form is behind this dialog: say which fields, not "the highlighted fields".
          <div className="note crit" role="alert">
            <b>The report cannot be previewed yet.</b> Fix these fields, then preview again; they are highlighted in the form:
            <ul className="note-list">
              {refused.map(([k, v]) => (
                <li key={k}>
                  <b>{fieldLabel(k)}</b>: {v}
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <FormError error={q.error} />
        )
      ) : (
        <ReportFrame src={url} html={q.data.text} title="Report preview" />
      )}
    </Modal>
  );
}
