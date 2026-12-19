// A subscription's Security tab (docs/design/clouds-security.html, SPEC §22.7, C2): the findings of every posture
// source, merged per resource and rule, filtered, sorted and paged on the server with the state in the URL. A row
// opens its detail (remediation, acceptance); Accept and Remove acceptance are row actions for security-admin.
// Every Azure string is plain text.
import { useState } from 'react';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { CloudFinding, CloudFindingPage, CloudPostureSource, CloudSubscription } from '../../api/types';
import { ago, date, dateTime, plural } from '../../lib/format';
import { CLOUD_FINDING_SEVERITIES, CLOUD_FINDING_STATES, cloudSubscriptionRoute } from '../../router';
import { ArmType, cloudFindingsKey, cloudSubscriptionKey, cloudSubscriptionsKey, PostureSourceNotes, SeverityBadge, SOURCE_LABEL, SOURCE_ORDER, SourceLabels } from '../../ui/clouds';
import { DataTable, type Column } from '../../ui/DataTable';
import { aria, Badge, EmptyState, Field, fieldError, FormError, Modal, useAction, useNow, useToast } from '../../ui/kit';
import { Select } from '../../ui/Select';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';
import { UrlFilterInput } from '../vaults/KeysTable';

/** The page sizes and sorts the findings endpoint accepts. */
const SIZES = [25, 50, 100];
const SORTS = ['severity', 'first_seen', 'resource', 'title'];
const DEFAULTS = { sort: 'severity', dir: 'asc' as const, size: 50 };
const DAY = 864e5;
/** An acceptance lasts 30 days unless changed, and at most 365. */
const DEFAULT_DAYS = 30;
const MAX_DAYS = 365;

const SEVERITY_OPTION: Record<(typeof CLOUD_FINDING_SEVERITIES)[number], string> = { high: 'High', medium: 'Medium', low: 'Low' };
const STATE_OPTION: Record<(typeof CLOUD_FINDING_STATES)[number], string> = { new: 'New', open: 'Open', accepted: 'Accepted', resolved: 'Resolved' };
/** Subscription-scope findings (RBAC, the identity's write access) have no inventory type of their own. */
const SUBSCRIPTION_TYPE = 'microsoft.resources/subscriptions';

export function FindingState({ f }: { f: CloudFinding }) {
  switch (f.state) {
    case 'new':
      return <Badge tone="info">New</Badge>;
    case 'open':
      return <Badge tone="warn">Open</Badge>;
    case 'accepted':
      return <Badge tone="mute">Accepted until {f.accepted ? date(f.accepted.until) : '—'}</Badge>;
    case 'resolved':
      return <Badge tone="ok">Resolved{f.resolved_at ? ` ${date(f.resolved_at)}` : ''}</Badge>;
    default:
      return <Badge>{String(f.state)}</Badge>;
  }
}

/** The resource of a finding: its name, and its ARM type below. */
function ResourceCell({ f }: { f: CloudFinding }) {
  return (
    <>
      <span className="mono" title={f.resource_id}>
        {f.resource_type === SUBSCRIPTION_TYPE ? 'Subscription' : f.resource_name}
      </span>
      <div className="muted small mono">
        <ArmType type={f.resource_type} />
      </div>
    </>
  );
}

export function SecurityTab({ s }: { s: CloudSubscription }) {
  const search = cloudSubscriptionRoute.useSearch();
  const set = useSetSearch();
  const t = useTableUrlState('', DEFAULTS);
  const size = SIZES.includes(t.size) ? t.size : DEFAULTS.size;
  const sort = SORTS.includes(t.sort) ? t.sort : DEFAULTS.sort;
  const [open, setOpen] = useState<CloudFinding | null>(null);
  const [accepting, setAccepting] = useState<CloudFinding | null>(null);
  const qc = useQueryClient();
  const toast = useToast();
  const unaccept = useAction<CloudFinding>();
  const params = {
    state: search.state,
    severity: search.severity,
    source: search.source,
    quick: search.quick,
    type: search.type,
    q: search.q,
    sort,
    dir: t.dir,
    page: t.page + 1,
    per_page: size,
  };
  const q = useQuery({
    queryKey: [...cloudFindingsKey(s.subscription_id), params],
    queryFn: ({ signal }) => api.get<CloudFindingPage>(`/clouds/azure/subscriptions/${encodeURIComponent(s.subscription_id)}/findings`, params, signal),
    placeholderData: keepPreviousData,
  });
  const d = q.data;
  const canAccept = !!d?.can_accept;
  const filtered = !!(search.q || search.severity || search.source || search.type || search.state || search.quick);

  /** After an acceptance changed: the findings, the subscription's counts and the overview re-read. */
  const changed = async () => {
    await Promise.all([qc.invalidateQueries({ queryKey: cloudSubscriptionKey(s.subscription_id) }), qc.invalidateQueries({ queryKey: cloudSubscriptionsKey })]);
  };
  const removeAcceptance = async (f: CloudFinding) => {
    const res = await unaccept.run(() => api.del<CloudFinding>(`/clouds/azure/subscriptions/${encodeURIComponent(s.subscription_id)}/findings/${encodeURIComponent(f.id)}/acceptance`));
    if (!res) return;
    await changed();
    toast('Acceptance removed');
  };

  const types = [...new Set([...s.types.map((x) => x.key), SUBSCRIPTION_TYPE, ...(search.type ? [search.type] : [])])].sort();
  const columns: Column<CloudFinding>[] = [
    { id: 'severity', header: 'Severity', sortValue: (f) => f.severity, cell: (f) => <SeverityBadge severity={f.severity} /> },
    { id: 'resource', header: 'Resource', sortValue: (f) => f.resource_name, className: 'wrap', style: { minWidth: 180 }, cell: (f) => <ResourceCell f={f} /> },
    {
      id: 'title',
      header: 'Finding',
      sortValue: (f) => f.title,
      className: 'wrap break',
      style: { minWidth: 240 },
      cell: (f) => (
        <>
          <div>{f.title}</div>
          <div className="muted small mono">{f.rule_id}</div>
        </>
      ),
    },
    { id: 'sources', header: 'Source', cell: (f) => <SourceLabels sources={f.sources} /> },
    { id: 'first_seen', header: 'Since', sortValue: (f) => f.first_seen, defaultDir: 'desc', className: 'mono', cell: (f) => date(f.first_seen) },
    { id: 'state', header: 'State', cell: (f) => <FindingState f={f} /> },
    {
      id: 'actions',
      header: 'Actions',
      srOnlyHeader: true,
      align: 'actions',
      hidden: !canAccept,
      cell: (f) =>
        f.state === 'accepted' ? (
          <button type="button" className="btn sm" disabled={unaccept.pending} aria-label={`Remove acceptance of ${f.title} on ${f.resource_name}`} onClick={() => void removeAcceptance(f)}>
            Remove acceptance
          </button>
        ) : f.state === 'resolved' ? null : (
          <button type="button" className="btn sm" aria-label={`Accept ${f.title} on ${f.resource_name}`} onClick={() => setAccepting(f)}>
            Accept
          </button>
        ),
    },
  ];
  const c = d?.counts;
  const n = (k: keyof NonNullable<typeof c>) => (c ? ` · ${c[k]}` : '');
  const quickPill = (label: string, pressed: boolean, onClick: () => void) => (
    <button type="button" className="pill" aria-pressed={pressed} onClick={onClick}>
      {label}
    </button>
  );
  return (
    <>
      <PostureSourceNotes s={s} />
      <section className="card">
        <div className="dt-bar">
          <UrlFilterInput value={search.q ?? ''} onChange={(v) => set({ q: v || undefined, page: undefined })} placeholder="Filter by resource or finding" label="Filter findings" width={260} />
          <Select
            size="sm"
            inline
            prefix="Severity"
            aria-label="Severity"
            className={search.severity ? 'act' : undefined}
            value={search.severity ?? ''}
            options={[{ value: '', label: 'any' }, ...CLOUD_FINDING_SEVERITIES.map((v) => ({ value: v, label: SEVERITY_OPTION[v] }))]}
            onChange={(v) => set({ severity: v || undefined, page: undefined })}
          />
          <Select
            size="sm"
            inline
            prefix="Source"
            aria-label="Source"
            className={search.source ? 'act' : undefined}
            value={search.source ?? ''}
            options={[{ value: '', label: 'any' }, ...SOURCE_ORDER.map((v) => ({ value: v, label: SOURCE_LABEL[v] }))]}
            onChange={(v) => set({ source: (v || undefined) as CloudPostureSource | undefined, page: undefined })}
          />
          <Select
            size="sm"
            inline
            prefix="Resource type"
            aria-label="Resource type"
            className={search.type ? 'act' : undefined}
            value={search.type ?? ''}
            options={[{ value: '', label: 'any' }, ...types.map((x) => ({ value: x, label: x }))]}
            onChange={(v) => set({ type: v || undefined, page: undefined })}
          />
          <Select
            size="sm"
            inline
            prefix="State"
            aria-label="State"
            className={search.state ? 'act' : undefined}
            value={search.state ?? ''}
            options={[{ value: '', label: 'unresolved' }, ...CLOUD_FINDING_STATES.map((v) => ({ value: v, label: STATE_OPTION[v] }))]}
            onChange={(v) => set({ state: v || undefined, page: undefined })}
          />
        </div>
        <div className="pills dt-quick" role="group" aria-label="Quick filters">
          <span className="muted" style={{ fontSize: 12 }}>
            Quick:
          </span>
          {quickPill(`Exposed to the internet${n('exposed')}`, search.quick === 'exposed', () => set({ quick: search.quick === 'exposed' ? undefined : 'exposed', page: undefined }))}
          {quickPill(`New this week${n('new')}`, search.state === 'new', () => set({ state: search.state === 'new' ? undefined : 'new', page: undefined }))}
          {quickPill(`RBAC${n('rbac')}`, search.quick === 'rbac', () => set({ quick: search.quick === 'rbac' ? undefined : 'rbac', page: undefined }))}
          {quickPill(`Accepted${n('accepted')}`, search.state === 'accepted', () => set({ state: search.state === 'accepted' ? undefined : 'accepted', page: undefined }))}
        </div>
        <FormError error={unaccept.error} />
        <DataTable
          label="Findings"
          what="findings"
          rows={d?.items}
          total={d?.total}
          filtered={filtered}
          loading={q.isPending}
          error={q.isError && !d ? q.error : undefined}
          onRetry={() => void q.refetch()}
          columns={columns}
          rowKey={(f) => f.id}
          sort={{ id: sort, dir: t.dir }}
          onSortChange={t.setSort}
          page={t.page}
          onPageChange={t.setPage}
          size={size}
          onSizeChange={t.setSize}
          pageSizes={SIZES}
          onRowClick={setOpen}
          rowLabel={(f) => `Open ${f.title} on ${f.resource_type === SUBSCRIPTION_TYPE ? 'the subscription' : f.resource_name}`}
          empty={<NoFindings s={s} />}
          noMatch={<NoMatch state={search.state} quick={search.quick} />}
        />
        <div className="card-foot">
          Sources: <b>Olympos</b> built-in rules, which run on every subscription with Reader alone; <b>Defender</b> recommendations (free CSPM or paid plans); <b>Policy</b> non-compliance; <b>Advisor</b> recommendations. The same issue
          from two sources is shown once with both labels. Accepting a finding needs security-admin, a reason and an end date at most 365 days ahead; it opens again then.
        </div>
      </section>
      {open && <FindingDialog f={open} onClose={() => setOpen(null)} />}
      {accepting && (
        <AcceptDialog
          subscriptionId={s.subscription_id}
          f={accepting}
          onClose={() => setAccepting(null)}
          onAccepted={async () => {
            setAccepting(null);
            await changed();
            toast('Finding accepted');
          }}
        />
      )}
    </>
  );
}

/** No finding at all, with no filter: none yet, or none open. */
function NoFindings({ s }: { s: CloudSubscription }) {
  const now = useNow(60_000);
  if (!s.posture_at)
    return (
      <EmptyState title="No findings yet">
        Posture runs every hour once the subscription is monitored: Olympos&rsquo;s own rules, and Defender, Policy and Advisor where the identity can read them. The first run&rsquo;s findings show here.
      </EmptyState>
    );
  return <EmptyState title="No open findings">The last posture run, {ago(s.posture_at, now)}, found nothing open on this subscription. Resolved findings stay under State › Resolved.</EmptyState>;
}

/** No finding matches the filter: say what the filter was. */
function NoMatch({ state, quick }: { state?: string; quick?: string }) {
  if (quick === 'exposed') return <EmptyState title="Nothing exposed">No finding of this filter marks a resource as reachable from the internet.</EmptyState>;
  if (quick === 'rbac') return <EmptyState title="No RBAC findings">No finding of this filter is about role assignments, custom roles or the identity&rsquo;s own write access.</EmptyState>;
  switch (state) {
    case 'new':
      return <EmptyState title="No new findings">Nothing of this filter was first seen in the last 7 days and is still open.</EmptyState>;
    case 'accepted':
      return <EmptyState title="No accepted findings">No open finding of this filter is accepted. An accepted finding stays listed with its reason until its end date.</EmptyState>;
    case 'resolved':
      return <EmptyState title="No resolved findings">A finding is resolved when a posture run no longer sees it. Resolved findings are kept 90 days after their resource is deleted.</EmptyState>;
    default:
      return <EmptyState title="No finding matches">Clear the filter or choose any.</EmptyState>;
  }
}

function FindingDialog({ f, onClose }: { f: CloudFinding; onClose: () => void }) {
  return (
    <Modal open onClose={onClose} eyebrow={<SeverityBadge severity={f.severity} />} title={f.title} size="wide">
      <div className="stack">
        <dl className="kv">
          <dt>Resource</dt>
          <dd>
            <span className="mono">{f.resource_type === SUBSCRIPTION_TYPE ? 'Subscription' : f.resource_name}</span>
            <div className="muted small mono wrap">{f.resource_id}</div>
          </dd>
          <dt>Type</dt>
          <dd className="mono">{f.resource_type}</dd>
          <dt>Rule</dt>
          <dd className="mono wrap">{f.rule_id}</dd>
          <dt>Source</dt>
          <dd>
            <SourceLabels sources={f.sources} />
          </dd>
          <dt>Exposed</dt>
          <dd>{f.exposed ? <Badge tone="crit">Reachable from the internet</Badge> : 'No'}</dd>
          <dt>State</dt>
          <dd>
            <FindingState f={f} />
          </dd>
          <dt>First seen</dt>
          <dd className="mono">{dateTime(f.first_seen)}</dd>
          <dt>Last seen</dt>
          <dd className="mono">{dateTime(f.last_seen)}</dd>
          {f.resolved_at && (
            <>
              <dt>Resolved</dt>
              <dd className="mono">{dateTime(f.resolved_at)}</dd>
            </>
          )}
        </dl>
        <section aria-labelledby="fd-rem">
          <h3 id="fd-rem" className="lbl">
            Remediation
          </h3>
          <p style={{ margin: 0 }}>{f.remediation || <span className="muted">The source gives none.</span>}</p>
        </section>
        {f.accepted && (
          <section aria-labelledby="fd-acc">
            <h3 id="fd-acc" className="lbl">
              Accepted
            </h3>
            <dl className="kv">
              <dt>Why</dt>
              <dd className="wrap">{f.accepted.reason}</dd>
              <dt>Until</dt>
              <dd className="mono">{date(f.accepted.until)}</dd>
              <dt>By</dt>
              <dd className="mono">{f.accepted.by || '—'}</dd>
              <dt>On</dt>
              <dd className="mono">{dateTime(f.accepted.at)}</dd>
            </dl>
          </section>
        )}
      </div>
    </Modal>
  );
}

/** yyyy-mm-dd in local time, for <input type="date">. */
function dateInput(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

/** The chosen day at the current time of day, never past 365 days from now. */
function untilOf(day: string): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!m) return null;
  const now = new Date();
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), now.getHours(), now.getMinutes(), now.getSeconds());
  return new Date(Math.min(d.getTime(), Date.now() + MAX_DAYS * DAY - 60_000)).toISOString();
}

function AcceptDialog({ subscriptionId, f, onClose, onAccepted }: { subscriptionId: string; f: CloudFinding; onClose: () => void; onAccepted: () => void | Promise<void> }) {
  const [reason, setReason] = useState('');
  const [until, setUntil] = useState(() => dateInput(Date.now() + DEFAULT_DAYS * DAY));
  const act = useAction<CloudFinding>();
  const fe = (k: string) => fieldError(act.error, k);
  const save = async () => {
    const res = await act.run(() =>
      api.put<CloudFinding>(`/clouds/azure/subscriptions/${encodeURIComponent(subscriptionId)}/findings/${encodeURIComponent(f.id)}/acceptance`, { reason: reason.trim(), until: untilOf(until) ?? until }),
    );
    if (res) await onAccepted();
  };
  return (
    <Modal
      open
      onClose={onClose}
      closeOnBackdrop={false}
      eyebrow={f.resource_type === SUBSCRIPTION_TYPE ? 'Subscription' : f.resource_name}
      title="Accept finding"
      description={
        <>
          <b>{f.title}</b>. An accepted finding stays listed with its reason and leaves the open counts until its end date; then it opens again. Every acceptance is in the activity log.
        </>
      }
    >
      <form
        noValidate
        className="stack-sm"
        style={{ gap: 14 }}
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        {!fe('reason') && !fe('until') && <FormError error={act.error} />}
        <Field label="Reason" htmlFor="acc-reason" error={fe('reason')} hint="Why the risk is accepted, 3 to 500 characters. Shown with the finding.">
          <textarea className="in" rows={3} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} {...aria('acc-reason', fe('reason'), true)} />
        </Field>
        <Field label="Accepted until" htmlFor="acc-until" error={fe('until')} hint={`Default ${plural(DEFAULT_DAYS, 'day')}; at most ${MAX_DAYS} days ahead.`}>
          <input
            className="in mono"
            type="date"
            min={dateInput(Date.now() + DAY)}
            max={dateInput(Date.now() + MAX_DAYS * DAY)}
            style={{ maxWidth: 220 }}
            value={until}
            onChange={(e) => setUntil(e.target.value)}
            {...aria('acc-until', fe('until'), true)}
          />
        </Field>
        <div className="foot-actions">
          <span />
          <div className="inline">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn pri" disabled={act.pending || !reason.trim() || !until}>
              {act.pending ? 'Accepting…' : 'Accept'}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}
