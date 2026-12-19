#import "common.typ": *

#let attention(x) = {
  h2("Needs attention")
  let rows = items(x.Attention)
  if rows.len() == 0 {
    sub("Nothing needs attention this period.")
  } else {
    tab((auto, auto, 1fr, 70pt, 92pt), ("Database", "Cluster", "Issue", "Target RPO", "Worst gap"), rows.map(r => (
      monotext(r.Database),
      monotext(r.Cluster),
      r.Issue,
      monotext(r.RPO),
      text(fill: if r.GapBad { bad-ink } else { ink }, monotext(r.Gap)),
    )))
    if x.More != "" { sub(x.More) }
  }
}

#let engines(x) = {
  h2("By engine")
  let rows = items(x.Engines)
  tab((1fr, auto, auto, auto), align: (left, right, right, right), ("Engine", "Databases", "Run success", "Restore-tested"),
    if rows.len() == 0 {
      ((table.cell(colspan: 4, align: left)[No databases discovered.],),)
    } else {
      rows.map(e => (e.Engine, e.Targets, e.Success, e.RestoreTested))
    })
}

// A line under a cell's value, as the HTML's ".tab .sub".
#let cell-sub(t) = block(above: 2.25pt, text(size: 7.9pt, fill: sub-ink, t))

#let restore-tests(x) = {
  h2("Restore tests")
  let rows = items(x.RestoreTests)
  if rows.len() == 0 {
    sub("No job has restore tests turned on.")
  } else {
    tab((1fr, auto, 1.3fr, auto), ("Job", "Last test", "Result", "Backup age"), rows.map(r => (
      { monotext(r.Job); cell-sub(r.Where) },
      monotext(r.Tested),
      {
        rag(r.Class, r.Result)
        if r.Cleanup { h(3pt); rag("r", "Cleanup pending") }
        if r.Reason != "" { cell-sub(r.Reason) }
      },
      monotext(r.Age),
    )))
    if x.TestsMore != "" { sub(x.TestsMore) }
  }
}

#let backups(x) = parts(
  kpis(x.KPIs),
  attention(x),
  two(..items(x.Trends).map(chart)),
  engines(x),
  restore-tests(x),
)
