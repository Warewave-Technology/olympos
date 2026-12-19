// Report template version 1, the PDF. It renders the same view of the
// snapshot as report.html (render.go's newView), read from data.json, so
// the PDF and the HTML print the same strings. The data is never Typst
// source: the templates show its strings as text and never pass them to
// eval(), a path, a label or a link. A change to what a snapshot renders to
// is a new version, as for the HTML (report.html).
#import "common.typ": *
#import "executive.typ": executive
#import "backups.typ": backups
#import "security.typ": security
#import "cloud.typ": execcloud, cloudcost, cloudposture
#import "definitions.typ": definitions

#let data = json("data.json")

#set document(title: data.Title)
#set page(paper: "a4", fill: paper, margin: (top: 34.5pt, x: 39pt, bottom: 60pt), footer-descent: 14pt)
#set text(font: sans, size: 8.6pt, fill: ink, lang: "en", hyphenate: false)
#set smartquote(enabled: false)
#set strong(delta: 300)

// One section of the report: its own page (more if it does not fit), its
// heading, and its footer on every page.
#let section(x, body) = page(footer: foot(x.Foot), {
  head(x)
  v(gap)
  body(x)
})

#if data.Executive != none { section(data.Executive, executive) }
#if data.ExecCloud != none { section(data.ExecCloud, execcloud) }
#if data.Backups != none { section(data.Backups, backups) }
#if data.Security != none { section(data.Security, security) }
#if data.CloudCost != none { section(data.CloudCost, cloudcost) }
#if data.CloudPosture != none { section(data.CloudPosture, cloudposture) }
#if data.Definitions != none { section(data.Definitions, definitions) }
