#import "common.typ": *

#let images(x) = {
  h2("Riskiest images")
  let rows = items(x.Images)
  if rows.len() == 0 {
    sub("No open critical CVE in a running image.")
  } else {
    tab((1fr, auto, auto), align: (left, right, left), ("Image", "Crit.", "Fix"), rows.map(i => (
      monotext(i.Image),
      i.Critical,
      monotext(i.Fix),
    )))
  }
}

#let evidence(x) = {
  h2("Change and access evidence")
  tab((1fr, 1.4fr, 70pt), ("Control", "This period", "Status"), (items(x.Evidence) + items(x.Runtime)).map(e => (
    e.Control,
    e.Period,
    rag(e.Class, e.Status),
  )))
}

#let scores(x) = {
  h2("CIS benchmark by cluster (kube-bench)")
  let rows = items(x.Scores)
  if rows.len() == 0 {
    sub("No kube-bench run this period.")
  } else {
    tab((1fr, auto, auto), align: (left, right, right), ("Cluster", "Score", "vs " + x.PrevName), rows.map(s => (
      monotext(s.Cluster),
      s.Score,
      text(fill: trend-ink(s.Trend), s.Change),
    )))
  }
}

#let security(x) = parts(
  kpis(x.KPIs),
  two(chart(x.Trend), images(x)),
  evidence(x),
  scores(x),
)
