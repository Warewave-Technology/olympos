// The parts every PDF page uses: the light print palette (spec §9), the
// fonts, the heading, the footer, the KPI tiles, the tables and the trend
// charts. Sizes are the HTML's in pt (1 px = 0.75 pt on A4).
//
// Every string here comes from data.json and is shown as text: Typst never
// parses a string as markup or code unless it is passed to eval(), which
// these templates never call.

#let paper = rgb("#fbf1c7")
#let panel = rgb("#f2e5bc")
#let ink = rgb("#3c3836")
#let ink-strong = rgb("#282828")
#let muted = rgb("#7c6f64")
#let sub-ink = rgb("#665c54")
#let dd-ink = rgb("#504945")
#let rule-strong = rgb("#bdae93")
#let rule = rgb("#e0d2a8")
#let foot-rule = rgb("#d5c4a1")
#let accent = rgb("#af3a03")
#let good-ink = rgb("#5f5c0a")
#let bad-ink = rgb("#7c0e0e")

// Status chips: background and text of On track, Watch, Act and no data.
#let rag-colors = (
  g: (rgb("#e3e3a6"), rgb("#5f5c0a")),
  a: (rgb("#f5dba0"), rgb("#7a5410")),
  r: (rgb("#f3c1b3"), rgb("#7c0e0e")),
  n: (rgb("#ebdbb2"), rgb("#665c54")),
)
// Trend bars: muted, the last bar in its area's status colour, no data.
#let bar-colors = (
  m: rgb("#a89984"),
  sg: rgb("#79740e"),
  sa: rgb("#d79921"),
  sr: rgb("#cc241d"),
  sn: rgb("#a89984"),
)

#let sans = "Inter"
#let display = "Space Grotesk"
#let mono = "JetBrains Mono"

// A list from the data: JSON null (a nil slice) is an empty list.
#let items(x) = if x == none { () } else { x }

#let gap = 13.5pt

// The page's parts, a gap between them.
#let parts(..xs) = xs.pos().filter(x => x != none).join(v(gap, weak: true))

#let h2(t) = block(below: 4.5pt, text(size: 9.75pt, weight: 700, tracking: 0.06em, fill: muted, upper(t)))

#let sub(t) = block(above: 4.5pt, text(size: 9pt, fill: sub-ink, t))

// Technical values: no ligatures, so "//" or "->" in a name prints as typed.
#let monotext(t) = text(font: mono, size: 7.9pt, ligatures: false, features: (calt: 0), t)

#let trend-ink(t) = if t == "good" { good-ink } else if t == "bad" { bad-ink } else { ink }

#let rag(class, label) = {
  let (bg, fg) = rag-colors.at(class, default: rag-colors.n)
  box(fill: bg, inset: (x: 6pt, y: 2.25pt), radius: 3pt, text(size: 8.25pt, weight: 700, tracking: 0.04em, fill: fg, upper(label)))
}

#let logo = grid(
  columns: 2,
  column-gutter: 6pt,
  align: horizon,
  image("logo.svg", height: 19.5pt),
  text(font: display, weight: 700, size: 13.5pt, fill: ink, "olympos"),
)

#let head(x) = grid(
  columns: (1fr, auto),
  column-gutter: 12pt,
  align: (left + top, right + top),
  {
    h2(x.Kicker)
    block(above: 4.5pt, text(font: display, weight: 700, size: 21pt, tracking: -0.02em, fill: ink-strong, x.Heading))
  },
  logo,
)

#let foot(f) = block(width: 100%, stroke: (top: 0.75pt + foot-rule), inset: (top: 7.5pt), text(size: 7.5pt, fill: muted, grid(
  columns: (1fr, auto, auto),
  column-gutter: 9pt,
  f.Text,
  text(font: mono, ligatures: false, features: (calt: 0), f.Note),
  "Page " + str(f.Page) + " of " + str(f.Pages),
)))

// The KPI tiles: four in a row, all as tall as the tallest.
#let kpis(list) = layout(size => {
  let tiles = items(list).map(k => stack(
    spacing: 5pt,
    text(size: 7.9pt, tracking: 0.05em, fill: muted, upper(k.Label)),
    text(font: display, size: 19.5pt, weight: 700, fill: ink-strong, k.Value),
    text(size: 8.25pt, fill: trend-ink(k.Trend), k.Note),
  ))
  let tile(body, height: auto) = block(width: (size.width - 3 * 7.5pt) / 4, height: height, fill: panel, radius: 6pt,
    inset: (x: 10.5pt, y: 9pt), body)
  let tall = tiles.fold(0pt, (h, t) => calc.max(h, measure(tile(t)).height))
  grid(columns: (1fr,) * 4, column-gutter: 7.5pt, ..tiles.map(t => tile(t, height: tall)))
})

// A table in the style of the HTML's .tab: header row, rules below rows.
#let tab(columns, align: left, header, rows) = table(
  columns: columns,
  align: align,
  inset: (x: 6pt, y: 5.25pt),
  stroke: (_, y) => if y == 0 { (bottom: 1.1pt + rule-strong) } else { (bottom: 0.75pt + rule) },
  table.header(..header.map(h => text(size: 7.9pt, weight: 600, tracking: 0.04em, fill: muted, upper(h)))),
  ..rows.flatten(),
)

#let bar-height = 52.5pt

#let bar(b) = if b.Class == "nd" {
  rect(width: 100%, height: bar-height, stroke: (top: (paint: rule-strong, thickness: 0.75pt, dash: "dashed"), x: (paint: rule-strong, thickness: 0.75pt, dash: "dashed")))
} else {
  rect(width: 100%, height: bar-height * b.Height / 100, fill: bar-colors.at(b.Class, default: bar-colors.m), radius: (top: 2.25pt))
}

#let chart(c) = block(breakable: false, {
  h2(c.Title)
  let bars = items(c.Bars)
  if bars.len() > 0 {
    grid(
      columns: (1fr,) * bars.len(),
      rows: (bar-height, auto),
      column-gutter: 4.5pt,
      row-gutter: 3pt,
      ..bars.map(b => align(bottom, bar(b))),
      ..bars.map(b => align(center, text(size: 7.1pt, fill: muted, b.Label))),
    )
  }
  if c.Note != "" { sub(c.Note) }
})

#let two(..xs) = grid(columns: (1fr, 1fr), column-gutter: 18pt, ..xs)

// The lead sentence, its strong segments in bold.
#let lead(segments) = block(text(size: 10.1pt, fill: ink, par(leading: 0.62em,
  items(segments).map(s => if s.at("strong", default: false) { strong(s.text) } else { s.text }).join())))
