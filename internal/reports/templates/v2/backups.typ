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

#let backups(x) = parts(
  kpis(x.KPIs),
  attention(x),
  two(..items(x.Trends).map(chart)),
  engines(x),
)
