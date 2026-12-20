// A subscription's Cost tab (docs/design/clouds-cost.html, dialog-cloud-cost-alerts.html, SPEC §22.7, C3): month to
// date against the same days last month, the forecast, the budget (Azure's when there is one, else the Olympos
// budget), idle and orphaned resources, the daily bar chart of the month, the breakdown by service, resource group or
// AKS cluster, and the cost alert rules. Actual or amortized and the grouping are in the URL. Cost data lags Azure by
// 8–24 hours: the last day with data is said, and today is never shown as actual. Every Azure string is plain text.
import { useState } from 'react';
import { Link } from '@tanstack/react-router';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { CloudBudget, CloudCost, CloudCostGroup, CloudCostGroupBy, CloudCostRule, CloudCostRuleId, CloudCostRules, CloudIdleResource, CloudSubscription } from '../../api/types';
import { ago, date, plural } from '../../lib/format';
import { CLOUD_COST_GROUPS, cloudSubscriptionRoute } from '../../router';
import { BarChart, type ChartBar } from '../../ui/BarChart';
import {
  ArmType,
  BudgetMeter,
  budgetPct,
  budgetSource,
  cloudCostAlertsKey,
  cloudCostKey,
  cloudSubscriptionKey,
  cloudSubscriptionsKey,
  CostChange,
  costChangePct,
  costMoney,
  dayLabel,
  lastMonthSameDays,
  monthName,
  noCostReason,
  parseDay,
} from '../../ui/clouds';
import { DataTable, type Column } from '../../ui/DataTable';
import { aria, Badge, EmptyState, ErrorState, Field, fieldError, FormError, Loading, Modal, useAction, useNow, useToast } from '../../ui/kit';
import { Select } from '../../ui/Select';
import { useSetSearch, useTableUrlState } from '../../ui/tableState';

const GROUP_LABEL: Record<CloudCostGroupBy, [string, string, string]> = {
  // option, column header, table noun
  service: ['service', 'Service', 'services'],
  resource_group: ['resource group', 'Resource group', 'resource groups'],
  aks: ['AKS cluster', 'AKS cluster', 'AKS clusters'],
};
const SIZES = [25, 50, 100];
const DEFAULTS = { sort: 'mtd', dir: 'desc' as const, size: 25 };

export function CostTab({ s }: { s: CloudSubscription }) {
  const search = cloudSubscriptionRoute.useSearch();
  const set = useSetSearch();
  const now = useNow(60_000);
  const view = search.view ?? 'actual';
  const group = search.group ?? 'service';
  const id = s.subscription_id;
  const params = { view, group };
  const q = useQuery({
    queryKey: [...cloudCostKey(id), params],
    queryFn: ({ signal }) => api.get<CloudCost>(`/clouds/azure/subscriptions/${encodeURIComponent(id)}/cost`, params, signal),
    placeholderData: keepPreviousData,
  });
  const rules = useQuery({ queryKey: cloudCostAlertsKey(id), queryFn: ({ signal }) => api.get<CloudCostRules>(`/clouds/azure/subscriptions/${encodeURIComponent(id)}/cost-alerts`, undefined, signal) });
  const [alertsOpen, setAlertsOpen] = useState(false);
  const [budgetOpen, setBudgetOpen] = useState(false);

  if (q.isPending) return <Loading label="Loading the cost…" />;
  if (q.isError && !q.data) return <ErrorState what="the cost" error={q.error} onRetry={() => void q.refetch()} />;
  const d = q.data!;
  const reason = noCostReason(d);
  const cur = d.currency;
  const on = rules.data?.rules.filter((r) => r.enabled).length;
  const alertsButton = (
    <button type="button" className="btn sm" onClick={() => setAlertsOpen(true)} disabled={!rules.data}>
      Cost alerts{on !== undefined ? ` · ${on}` : ''}
    </button>
  );

  return (
    <>
      {d.status === 'failed' && d.up_to && (
        <div className="note crit" role="note" aria-label="Cost read">
          <b>The last cost read failed.</b> {d.error} The numbers are from the read before.
        </div>
      )}
      {d.status === 'partial' && (
        <div className="note warn" role="note" aria-label="Cost read">
          <b>Cost was partly read.</b> {d.error || 'Some of Cost Management’s answers were missing; the totals may be low.'}
        </div>
      )}
      {reason ? (
        <section className="card" aria-labelledby="cost-t">
          <div className="card-head">
            <h2 id="cost-t">Daily cost</h2>
            {alertsButton}
          </div>
          <EmptyState title={d.status === 'forbidden' ? 'Cost Management Reader missing' : d.status === 'failed' ? 'The cost read failed' : 'No cost yet'}>
            {reason}
          </EmptyState>
        </section>
      ) : (
        <>
          <CostKpis d={d} />
          <section className="card" aria-labelledby="daily-t">
            <div className="card-head">
              <div>
                <h2 id="daily-t">Daily cost · {monthName(d.month ?? d.up_to)}</h2>
                <div className="desc">
                  Cost data up to {dayLabel(d.up_to)}
                  {d.cost_at && <> · read {ago(d.cost_at, now)}</>}
                </div>
              </div>
              <div className="cost-controls">
                <span className="inline-sm" role="group" aria-label="Cost view">
                  <button type="button" className="pill" aria-pressed={view === 'actual'} onClick={() => set({ view: undefined })}>
                    Actual
                  </button>
                  <button type="button" className="pill" aria-pressed={view === 'amortized'} onClick={() => set({ view: 'amortized' })}>
                    Amortized
                  </button>
                </span>
                {alertsButton}
              </div>
            </div>
            <div className="card-body">
              <DailyChart d={d} />
            </div>
            <div className="card-foot">
              Azure cost data lags 8–24 hours; today is not shown.{' '}
              {view === 'amortized'
                ? 'Amortized spreads reservations and savings plans over their term; Azure forecasts actual cost only.'
                : d.forecast_note === 'not_enough_data'
                  ? 'Azure forecasts a subscription once it has enough days of cost; until then there is no forecast.'
                  : 'Dashed bars are the forecast.'}
              {d.daily_budget_pace !== undefined && ' The dashed line is the daily budget pace: the budget divided by the days of the month.'}
            </div>
          </section>
          <div className="cols-2">
            <Breakdown d={d} group={group} onGroup={(g) => set({ group: g === 'service' ? undefined : g, sort: undefined, order: undefined, page: undefined })} />
            <IdleCard d={d} />
          </div>
        </>
      )}
      <BudgetCard d={d} onEdit={() => setBudgetOpen(true)} />
      {alertsOpen && rules.data && <CostAlertsDialog subscription={s} view={rules.data} currency={cur} onClose={() => setAlertsOpen(false)} />}
      {budgetOpen && <BudgetDialog subscription={s} d={d} onClose={() => setBudgetOpen(false)} />}
    </>
  );
}

// ------------------------------------------------------------ KPIs and chart

function CostKpis({ d }: { d: CloudCost }) {
  const cur = d.currency;
  const used = budgetPct(d.mtd, d.budget?.amount);
  return (
    <section className="stats four" aria-label="Cost">
      <div className="card stat">
        <div className="k">Month to date</div>
        <div className="v">{costMoney(d.mtd, cur)}</div>
        <div className="d">
          <CostChange now={d.mtd} last={d.last_month_same_days} /> vs {lastMonthSameDays(d.up_to!)}
        </div>
      </div>
      <div className="card stat">
        <div className="k">Forecast · {monthName(d.month ?? d.up_to)}</div>
        <div className={`v${d.forecast !== undefined && d.budget && d.forecast > d.budget.amount ? ' crit' : ''}`}>{costMoney(d.forecast, cur)}</div>
        <div className="d">
          {d.forecast === undefined && d.view === 'amortized'
            ? 'Azure forecasts the actual view only · '
            : d.forecast === undefined && d.forecast_note === 'not_enough_data'
              ? 'no forecast yet: Azure needs more days of cost · '
              : d.forecast === undefined
                ? 'no forecast from Azure · '
                : ''}
          {d.budget ? (
            <>
              budget {costMoney(d.budget.amount, cur)} ({budgetSource(d.budget)})
            </>
          ) : (
            'no budget'
          )}
        </div>
      </div>
      <div className="card stat">
        <div className="k">Budget used</div>
        <div className={`v${used !== undefined && used >= 100 ? ' crit' : used !== undefined && used >= 80 ? ' warn' : ''}`}>{used !== undefined ? `${used} %` : '—'}</div>
        <div className="d">{d.budget ? <BudgetMeter pct={used} label={`${used} % of the ${budgetSource(d.budget)} used`} /> : 'set a budget below to see it'}</div>
      </div>
      <div className="card stat">
        <div className="k">Idle and orphaned</div>
        <div className={`v${d.idle_total > 0 ? ' warn' : ''}`}>{costMoney(d.idle_total, d.currency)}/mo</div>
        <div className="d">{plural(d.idle.length, 'resource')}</div>
      </div>
    </section>
  );
}

function DailyChart({ d }: { d: CloudCost }) {
  const cur = d.currency;
  const upTo = d.up_to!;
  const spike = d.days.find((x) => x.spike && x.actual !== undefined && x.day <= upTo);
  const bars: ChartBar[] = d.days.map((x) => {
    // never today, never after up_to: those are forecast or empty
    const actual = x.day <= upTo ? x.actual : undefined;
    const isSpike = !!x.spike && actual !== undefined;
    return {
      key: x.day,
      tick: String(parseDay(x.day).d),
      label: dayLabel(x.day),
      value: actual ?? x.forecast ?? null,
      kind: actual !== undefined ? 'actual' : 'forecast',
      highlight: isSpike,
      note: isSpike ? 'daily spike' : undefined,
    };
  });
  return (
    <BarChart
      bars={bars}
      label={`Daily cost in ${monthName(d.month ?? upTo)}, ${d.view}`}
      format={(v) => costMoney(v, cur)}
      line={d.daily_budget_pace !== undefined ? { value: d.daily_budget_pace, text: `daily budget pace ${costMoney(d.daily_budget_pace, cur)}` } : undefined}
      annotation={spike ? `${dayLabel(spike.day)}: ${costMoney(spike.actual, cur)}, a service above its 14-day median` : undefined}
    />
  );
}

// ------------------------------------------------------------ breakdown and idle

function Breakdown({ d, group, onGroup }: { d: CloudCost; group: CloudCostGroupBy; onGroup: (g: CloudCostGroupBy) => void }) {
  const t = useTableUrlState('', DEFAULTS);
  const size = SIZES.includes(t.size) ? t.size : DEFAULTS.size;
  const [option, header, noun] = GROUP_LABEL[group];
  const cur = d.currency;
  // the rows of the view asked for: while another grouping loads, the previous rows stay
  const rows = d.group === group ? d.groups : undefined;
  const columns: Column<CloudCostGroup>[] = [
    { id: 'key', header, sortValue: (g) => g.key, className: group === 'service' ? 'wrap' : 'mono wrap', cell: (g) => g.key || <span className="muted">(none)</span> },
    { id: 'mtd', header: 'Cost', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (g) => g.mtd, cell: (g) => costMoney(g.mtd, cur) },
    {
      id: 'change',
      header: 'vs last month',
      headerText: 'Change vs the same days last month',
      align: 'num',
      className: 'mono',
      defaultDir: 'desc',
      hidden: group === 'aks',
      sortValue: (g) => costChangePct(g.mtd, g.last_month_same_days) ?? null,
      cell: (g) => <CostChange now={g.mtd} last={g.last_month_same_days} arrow={false} />,
    },
  ];
  return (
    <section className="card" aria-labelledby="by-t">
      <div className="card-head">
        <h2 id="by-t">By {option} · MTD</h2>
        <Select
          size="sm"
          inline
          prefix="Group by"
          aria-label="Group by"
          value={group}
          options={CLOUD_COST_GROUPS.map((g) => ({ value: g, label: GROUP_LABEL[g][0] }))}
          onChange={(v) => onGroup(v as CloudCostGroupBy)}
        />
      </div>
      <DataTable
        label={`Cost by ${option}`}
        what={noun}
        rows={rows}
        loading={!rows}
        columns={columns}
        rowKey={(g) => g.key}
        sort={{ id: columns.some((c) => c.id === t.sort && !c.hidden) ? t.sort : DEFAULTS.sort, dir: t.dir }}
        onSortChange={t.setSort}
        page={t.page}
        onPageChange={t.setPage}
        size={size}
        onSizeChange={t.setSize}
        pageSizes={SIZES}
        empty={
          group === 'aks' ? (
            <EmptyState title="No AKS cost">The last inventory found no AKS cluster in this subscription, or none has cost this month.</EmptyState>
          ) : (
            <EmptyState title="No cost this month">Cost Management returned no cost by {option} for this month yet.</EmptyState>
          )
        }
      />
      <div className="card-foot">
        {group === 'aks'
          ? 'An AKS cluster’s cost is its own resource and every resource in its node resource group, this month.'
          : `The top 100 ${noun} this month, against the same days of the month before.`}
      </div>
    </section>
  );
}

function IdleCard({ d }: { d: CloudCost }) {
  const cur = d.currency;
  const columns: Column<CloudIdleResource>[] = [
    {
      id: 'resource',
      header: 'Resource',
      sortValue: (r) => r.resource_name,
      className: 'wrap',
      cell: (r) => (
        <>
          <span className="mono" title={r.resource_id}>
            {r.resource_name}
          </span>
          <div className="muted small mono">
            <ArmType type={r.resource_type} />
          </div>
        </>
      ),
    },
    { id: 'what', header: 'What', className: 'wrap', cell: (r) => r.title },
    { id: 'since', header: 'Since', className: 'mono', sortValue: (r) => r.first_seen, cell: (r) => date(r.first_seen) },
    { id: 'cost', header: 'Cost', align: 'num', className: 'mono', defaultDir: 'desc', sortValue: (r) => r.monthly_cost, cell: (r) => `${costMoney(r.monthly_cost, cur)} / mo` },
  ];
  return (
    <section className="card" aria-labelledby="idle-t">
      <div className="card-head">
        <div>
          <h2 id="idle-t">Idle and orphaned</h2>
          <div className="desc">Open hygiene findings with this month&rsquo;s cost, projected to the month.</div>
        </div>
      </div>
      <DataTable
        label="Idle and orphaned"
        what="idle resources"
        rows={d.idle}
        columns={columns}
        rowKey={(r) => `${r.resource_id}|${r.rule_id}`}
        initialSort={{ id: 'cost', dir: 'desc' }}
        pageSize={false}
        empty={<EmptyState title="Nothing idle or orphaned">The last posture run found no unattached disk, unused public IP, old snapshot or other idle resource.</EmptyState>}
      />
      <div className="card-foot">Olympos only lists them. Deleting is up to you, in Azure.</div>
    </section>
  );
}

// ------------------------------------------------------------ budget

function BudgetCard({ d, onEdit }: { d: CloudCost; onEdit: () => void }) {
  const ob = d.olympos_budget;
  const azure = d.budget?.source === 'azure' ? d.budget : undefined;
  return (
    <section className="card" aria-labelledby="budget-t">
      <div className="card-head">
        <div>
          <h2 id="budget-t">Budget</h2>
          <div className="desc">The monthly budget that Budget used, the daily budget pace and the budget alerts measure against. An Azure budget, when there is one, wins over the Olympos budget.</div>
        </div>
        {d.can_edit && (
          <button type="button" className="btn sm" onClick={onEdit}>
            {ob ? 'Change Olympos budget' : 'Set Olympos budget'}
          </button>
        )}
      </div>
      <div className="card-body stack-sm">
        {azure ? (
          <p style={{ margin: 0 }}>
            <b>{budgetSource(azure)}</b>: {costMoney(azure.amount, d.currency, true)} a month, read from Azure (read-only). It is the budget used here.
            {ob && <> The Olympos budget of {costMoney(ob.amount, ob.currency, true)} is kept and applies when the Azure budget is gone.</>}
          </p>
        ) : ob ? (
          <p style={{ margin: 0 }}>
            <b>Olympos budget</b>: {costMoney(ob.amount, ob.currency, true)} a month. Set in Olympos for this subscription; an Azure budget would win over it.
          </p>
        ) : (
          <p className="muted" style={{ margin: 0 }}>
            No budget. Olympos reads the subscription&rsquo;s Azure budget when there is one; otherwise an Olympos budget can be set for it
            {d.can_edit ? '' : ' by an operator on the subscription'}.
          </p>
        )}
      </div>
    </section>
  );
}

function BudgetDialog({ subscription, d, onClose }: { subscription: CloudSubscription; d: CloudCost; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const ob = d.olympos_budget;
  const fixed = d.currency;
  const [amount, setAmount] = useState(ob ? String(ob.amount) : '');
  const [currency, setCurrency] = useState(fixed ?? ob?.currency ?? 'EUR');
  const save = useAction<CloudBudget>();
  const remove = useAction<true>();
  const fe = (k: string) => fieldError(save.error, k);
  const id = subscription.subscription_id;
  const path = `/clouds/azure/subscriptions/${encodeURIComponent(id)}/budget`;
  const changed = async () => {
    await Promise.all([qc.invalidateQueries({ queryKey: cloudSubscriptionKey(id) }), qc.invalidateQueries({ queryKey: cloudSubscriptionsKey })]);
  };
  const submit = async () => {
    const res = await save.run(() => api.put<CloudBudget>(path, { amount: amount.trim() === '' ? NaN : Number(amount), currency: currency.trim().toUpperCase() }));
    if (!res) return;
    await changed();
    toast(`Olympos budget set to ${costMoney(res.amount, res.currency, true)} a month`);
    onClose();
  };
  const del = async () => {
    const ok = await remove.run(() => api.del<void>(path).then(() => true as const));
    if (!ok) return;
    await changed();
    toast('Olympos budget removed');
    onClose();
  };
  return (
    <Modal
      open
      onClose={onClose}
      closeOnBackdrop={false}
      eyebrow={subscription.name}
      title={ob ? 'Change Olympos budget' : 'Set Olympos budget'}
      description={
        d.budget?.source === 'azure' ? (
          <>
            The Azure budget <b>{d.budget.name}</b> wins while it exists; this budget applies when it is gone.
          </>
        ) : (
          'A monthly budget for this subscription, kept in Olympos. An Azure budget, when there is one, wins over it.'
        )
      }
    >
      <form
        noValidate
        className="stack-sm"
        style={{ gap: 14 }}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        {!fe('amount') && !fe('currency') && <FormError error={save.error ?? remove.error} />}
        <Field label="Monthly budget" htmlFor="budget-amount" error={fe('amount')} hint="For the whole month, in the subscription’s cost currency.">
          <input className="in mono" type="number" min={0.01} max={1e9} step={0.01} style={{ maxWidth: 220 }} value={amount} onChange={(e) => setAmount(e.target.value)} {...aria('budget-amount', fe('amount'), true)} />
        </Field>
        <Field label="Currency" htmlFor="budget-currency" error={fe('currency')} hint={fixed ? 'The subscription’s cost currency.' : 'A three-letter code; it must be the currency the subscription’s cost is in.'}>
          <input
            className="in mono"
            maxLength={3}
            style={{ maxWidth: 120 }}
            value={currency}
            readOnly={!!fixed}
            onChange={(e) => setCurrency(e.target.value)}
            {...aria('budget-currency', fe('currency'), true)}
          />
        </Field>
        <div className="foot-actions">
          {ob ? (
            <button type="button" className="btn danger" onClick={() => void del()} disabled={remove.pending || save.pending}>
              {remove.pending ? 'Removing…' : 'Remove budget'}
            </button>
          ) : (
            <span />
          )}
          <div className="inline">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn pri" disabled={save.pending || remove.pending}>
              {save.pending ? 'Saving…' : 'Save'}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}

// ------------------------------------------------------------ cost alert rules

const RULE_ORDER: CloudCostRuleId[] = ['budget', 'forecast', 'daily_spike', 'new_costly_resource', 'idle_resource'];
const RULE_LABEL: Record<CloudCostRuleId, string> = {
  budget: 'Budget',
  forecast: 'Forecast',
  daily_spike: 'Daily spike',
  new_costly_resource: 'New costly resource',
  idle_resource: 'Idle resource',
};

/** What a rule watches, in words (the read-only view). */
function ruleText(r: CloudCostRule, cur: string | undefined): string {
  const p = r.params;
  switch (r.rule) {
    case 'budget':
      return `Actual reaches ${(p.thresholds ?? []).map((t) => `${t} %`).join(', ') || '—'} of the monthly budget`;
    case 'forecast':
      return 'The month’s forecast is above the budget';
    case 'daily_spike':
      return `A service’s day is above ${p.factor ?? '—'}× its 14-day median and ${costMoney(p.min_increase ?? 0, cur)} more`;
    case 'new_costly_resource':
      return `A new resource costs more than ${costMoney(p.monthly_cost ?? 0, cur)} a month within its first ${plural(p.within_days ?? 0, 'day')}`;
    case 'idle_resource':
      return `An idle or orphaned resource costs more than ${costMoney(p.monthly_cost ?? 0, cur)} a month`;
    default:
      return r.rule;
  }
}

interface RuleForm {
  enabled: boolean;
  thresholds: string;
  factor: string;
  min_increase: string;
  monthly_cost: string;
  within_days: string;
}

const num = (v: string) => (v.trim() === '' ? NaN : Number(v));

function toForm(r: CloudCostRule): RuleForm {
  const p = r.params;
  return {
    enabled: r.enabled,
    thresholds: (p.thresholds ?? []).join(', '),
    factor: p.factor !== undefined ? String(p.factor) : '',
    min_increase: p.min_increase !== undefined ? String(p.min_increase) : '',
    monthly_cost: p.monthly_cost !== undefined ? String(p.monthly_cost) : '',
    within_days: p.within_days !== undefined ? String(p.within_days) : '',
  };
}

function fromForm(rule: CloudCostRuleId, f: RuleForm): CloudCostRule {
  switch (rule) {
    case 'budget':
      return { rule, enabled: f.enabled, params: { thresholds: f.thresholds.split(/[\s,;%]+/).filter(Boolean).map(Number) } };
    case 'daily_spike':
      return { rule, enabled: f.enabled, params: { factor: num(f.factor), min_increase: num(f.min_increase) } };
    case 'new_costly_resource':
      return { rule, enabled: f.enabled, params: { monthly_cost: num(f.monthly_cost), within_days: num(f.within_days) } };
    case 'idle_resource':
      return { rule, enabled: f.enabled, params: { monthly_cost: num(f.monthly_cost) } };
    default:
      return { rule, enabled: f.enabled, params: {} };
  }
}

function CostAlertsDialog({ subscription, view, currency, onClose }: { subscription: CloudSubscription; view: CloudCostRules; currency: string | undefined; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const id = subscription.subscription_id;
  const rules = RULE_ORDER.map((k) => view.rules.find((r) => r.rule === k)).filter((r): r is CloudCostRule => !!r);
  const [form, setForm] = useState<Record<string, RuleForm>>(() => Object.fromEntries(rules.map((r) => [r.rule, toForm(r)])));
  const save = useAction<CloudCostRules>();
  const edit = view.can_edit;
  const cur = currency ?? '';
  const patch = (rule: CloudCostRuleId, p: Partial<RuleForm>) => setForm((f) => ({ ...f, [rule]: { ...f[rule], ...p } }));
  const submit = async () => {
    const body = { rules: rules.map((r) => fromForm(r.rule, form[r.rule])) };
    const res = await save.run(() => api.put<CloudCostRules>(`/clouds/azure/subscriptions/${encodeURIComponent(id)}/cost-alerts`, body));
    if (!res) return;
    qc.setQueryData(cloudCostAlertsKey(id), res);
    await qc.invalidateQueries({ queryKey: cloudCostKey(id) });
    toast('Cost alerts saved');
    onClose();
  };
  const fe = (rule: CloudCostRuleId) => fieldError(save.error, `rules.${rule}`);
  const input = (rule: CloudCostRuleId, k: keyof Omit<RuleForm, 'enabled'>, label: string, width: number, extra: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <input
      className="in mono"
      style={{ width }}
      aria-label={label}
      aria-invalid={fe(rule) ? true : undefined}
      aria-describedby={fe(rule) ? `rule-${rule}-err` : undefined}
      value={form[rule][k]}
      onChange={(e) => patch(rule, { [k]: e.target.value })}
      inputMode="decimal"
      {...extra}
    />
  );
  const when = (r: CloudCostRule) => {
    if (!edit) return ruleText(r, currency);
    switch (r.rule) {
      case 'budget':
        return (
          <span className="when">
            Actual reaches {input('budget', 'thresholds', 'Budget thresholds (%)', 120)} % of the monthly budget
          </span>
        );
      case 'forecast':
        return <span className="when">The month&rsquo;s forecast is above the budget</span>;
      case 'daily_spike':
        return (
          <span className="when">
            A service&rsquo;s day is above {input('daily_spike', 'factor', 'Spike factor', 70)} × its 14-day median and {input('daily_spike', 'min_increase', 'Spike minimum increase', 90)} {cur} more
          </span>
        );
      case 'new_costly_resource':
        return (
          <span className="when">
            A new resource costs more than {input('new_costly_resource', 'monthly_cost', 'New resource monthly cost', 90)} {cur} a month within its first{' '}
            {input('new_costly_resource', 'within_days', 'Within days', 60, { inputMode: 'numeric' })} days
          </span>
        );
      case 'idle_resource':
        return (
          <span className="when">
            An idle or orphaned resource costs more than {input('idle_resource', 'monthly_cost', 'Idle resource monthly cost', 90)} {cur} a month
          </span>
        );
      default:
        return r.rule;
    }
  };
  const general = save.error && !RULE_ORDER.some((r) => fe(r)) ? save.error : null;
  return (
    <Modal
      open
      onClose={onClose}
      closeOnBackdrop={!edit}
      size="xl"
      eyebrow={subscription.name}
      title="Cost alerts"
      description="Checked after each cost read. Each rule sends at most one event a day; a budget threshold at most once a month."
    >
      <div className="stack-sm" style={{ gap: 14 }}>
        <FormError error={general} />
        <div className="table-wrap" style={{ overflowX: 'auto' }}>
          <table className="t cost-rules" aria-label="Cost alert rules">
            <thead>
              <tr>
                <th scope="col">Rule</th>
                <th scope="col">When</th>
                <th scope="col">{edit ? 'On' : 'State'}</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.rule}>
                  <th scope="row" style={{ fontWeight: 500, whiteSpace: 'nowrap' }}>
                    {RULE_LABEL[r.rule] ?? r.rule}
                  </th>
                  <td className="wrap">
                    {when(r)}
                    {fe(r.rule) && (
                      <div className="field-error" id={`rule-${r.rule}-err`} role="alert">
                        {fe(r.rule)}
                      </div>
                    )}
                  </td>
                  <td>
                    {edit ? (
                      <input type="checkbox" aria-label={`${RULE_LABEL[r.rule]} alert on`} checked={form[r.rule].enabled} onChange={(e) => patch(r.rule, { enabled: e.target.checked })} />
                    ) : r.enabled ? (
                      <Badge tone="ok">On</Badge>
                    ) : (
                      <Badge tone="mute">Off</Badge>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="note" role="note">
          Where the events go is set in <Link to="/settings/notifications">Settings › Notifications</Link> (the cost events). The budget comes from the Azure budget when there is one; otherwise from the Olympos budget.
          {!edit && ' Operators on the subscription change these rules.'}
        </div>
        <div className="foot-actions">
          <span />
          <div className="inline">
            {edit ? (
              <>
                <button type="button" className="btn" onClick={onClose}>
                  Cancel
                </button>
                <button type="button" className="btn pri" disabled={save.pending} onClick={() => void submit()}>
                  {save.pending ? 'Saving…' : 'Save'}
                </button>
              </>
            ) : (
              <button type="button" className="btn" onClick={onClose}>
                Close
              </button>
            )}
          </div>
        </div>
      </div>
    </Modal>
  );
}
