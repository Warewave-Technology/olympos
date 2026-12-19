#import "common.typ": *

// Template 5's cloud parts: the executive page's Cloud block and the cloud
// report's Cloud cost and Cloud posture pages, as cloud.html.

// A line under a cell's value, as the HTML's ".cs".
#let cell-sub(t) = block(above: 2.25pt, text(size: 7.9pt, fill: sub-ink, t))

#let budget-table(change-header, rows) = tab(
  (1fr, auto, auto, auto, auto, 60pt),
  align: (left, right, right, right, right, left),
  ("Subscription", "Cost", change-header, "Forecast", "Budget", "Of budget"),
  rows.map(r => (
    { r.Subscription; cell-sub(r.Env) },
    r.Cost,
    r.Change,
    r.Forecast,
    r.Budget,
    rag(r.Class, r.Pct),
  )),
)

#let increases(x) = {
  h2("Top services by increase")
  let rows = items(x.Increases)
  if rows.len() == 0 {
    sub("No service cost more than the period before.")
  } else {
    tab((1fr, auto, auto), align: (left, right, right), ("Service", "Cost", "Increase"), rows.map(r => (
      { r.Service; cell-sub(r.Subscription) },
      r.Cost,
      r.Change,
    )))
  }
}

#let execcloud(x) = parts(
  kpis(x.KPIs),
  {
    h2(x.Title)
    let rows = items(x.Rows)
    if rows.len() == 0 {
      sub(x.Empty)
    } else {
      budget-table(x.ChangeHeader, rows)
      if x.More != "" { sub(x.More) }
    }
  },
  two(chart(x.Trend), increases(x)),
)

#let budgets(x) = {
  h2(x.BudgetTitle)
  let rows = items(x.Budgets)
  if rows.len() == 0 {
    sub(x.Empty)
  } else {
    budget-table(x.ChangeHeader, rows)
    if x.BudgetsMore != "" { sub(x.BudgetsMore) }
  }
}

#let idle(x) = {
  h2(x.IdleTitle)
  let rows = items(x.Idle)
  if rows.len() > 0 {
    tab((1fr, auto), align: (left, right), ("Resource", "A month"), rows.map(r => (
      { monotext(r.Resource); cell-sub(r.Where) },
      r.Monthly,
    )))
    if x.IdleMore != "" { sub(x.IdleMore) }
  }
  sub(x.IdleNote)
}

#let cloudcost(x) = parts(
  lead(x.Lead),
  kpis(x.KPIs),
  two(chart(x.Trend), increases(x)),
  budgets(x),
)

#let posture(x) = {
  h2("Posture by subscription")
  let rows = items(x.Rows)
  if rows.len() == 0 {
    sub(x.Empty)
  } else {
    // Fixed widths: the headings wrap, the names keep their room.
    tab((1fr, 40pt, 44pt, 34pt, 34pt, 50pt, 38pt, 46pt, 40pt), align: (left,) + (right,) * 8,
      ("Subscription", "Secure score", "Defender plans", "High open", "Over 30 d", "Opened / resolved", "Exposed", "AKS not in Olympos", "Risky changes"),
      rows.map(r => (
        { r.Subscription; cell-sub(r.Env) },
        r.Score,
        r.Defender,
        r.High,
        r.Old,
        r.Findings,
        r.Exposed,
        r.AKS,
        r.Changes,
      )))
    if x.More != "" { sub(x.More) }
  }
}

#let cloudposture(x) = parts(
  kpis(x.KPIs),
  posture(x),
  idle(x),
)
