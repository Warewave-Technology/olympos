#import "common.typ": *

#let lead(segments) = block(text(size: 10.1pt, fill: ink, par(leading: 0.62em,
  items(segments).map(s => if s.at("strong", default: false) { strong(s.text) } else { s.text }).join())))

#let areas(x) = {
  h2("Status by area")
  tab((90pt, 70pt, 1fr, 80pt), ("Area", "Status", "What happened", x.ChangeHeader), items(x.Areas).map(a => (
    strong(a.Area),
    rag(a.Class, a.Status),
    a.Text,
    text(fill: trend-ink(a.Trend), a.Change),
  )))
}

#let actions(x) = {
  h2(x.ActionsTitle)
  if x.NoActions != "" {
    sub(x.NoActions)
  } else {
    tab((16.5pt, 1fr, 90pt, 45pt), ("", "Action", "Owner", "Due"), items(x.Actions).map(a => (
      text(font: display, weight: 700, fill: accent, str(a.N)),
      a.Text,
      a.Owner,
      monotext(a.Due),
    )))
  }
}

#let executive(x) = parts(
  lead(x.Lead),
  kpis(x.KPIs),
  areas(x),
  actions(x),
  two(..items(x.Trends).map(chart)),
)
