#import "common.typ": *

// The same text as definitions.html: a test compares the two.
#let terms(days) = (
  ("Period", "The report's period in its time zone, counted as the same dates in UTC days (" + days + "). Olympos rolls its numbers up once a day per UTC day."),
  ("No data", "A number Olympos had no data for is shown as \"no data\", never as zero. \"Data for part of the period only\" means some days had none."),
  ("Backup run success", "Succeeded ÷ (succeeded + partial + failed + missed) scheduled runs in the period. A retried run counts once, with its last attempt. Dry runs and manual runs are not counted. Partial is not success."),
  ("Coverage", "Discovered databases (not gone) with at least one enabled backup job ÷ all discovered databases, at period end."),
  ("RPO met", "Databases whose longest gap between recovery points (successful runs, any destination) during the period is within their target RPO. The default RPO is 1.5 × the longest interval of the job's schedule."),
  ("Restore-tested (90 d)", "Databases with at least one successful restore of their backups (into any target), or a passed or partly tested restore test, in the 90 days before period end."),
  ("Availability and SLO met", "Passed ÷ (passed + failed) runs of customer-facing scenarios; runs skipped while a probe was offline are not counted. A scenario meets its SLO when its availability is at least its SLO target."),
  ("Critical CVE MTTR", "The mean time from first seen to resolved of the critical CVEs in running images resolved during the period; resolved means no running image of the cluster has it."),
  ("Fixable criticals and policy violations", "Open critical CVEs with a fixed version available, and open Kyverno failures, at period end."),
  ("CIS score", "The mean kube-bench score (passed ÷ (passed + failed) checks) of each cluster's latest run in the period."),
  ("Secret changes approved", "Applied change requests with a second-person approval ÷ applied changes, changes found outside Olympos included."),
  ("Access review", "People with active grants at period end, grants added and removed in the period, stale grants and guests with approver roles. All-cluster reports only."),
  ("Runtime incidents", "Incidents opened in the period by severity, and the median time to acknowledge. Open at period end: open over 4 h and not acknowledged. Closed unacknowledged: went quiet (24 h without events) before anyone acknowledged it. Sensors as they are when the report is made, once down for an hour."),
  ("End of life", "A cluster's Kubernetes minor version past its upstream end of life at period end; \"within 90 days\" is of period end."),
  ("Owners and due dates", "An action's owner is the team label of the affected clusters (the team with the most, \"+N teams\" for the others, \"Unassigned\" without a label); process actions go to the report's process owner. Act actions are due 14 days after the period; Watch actions by the next report."),
)

#let definitions(x) = parts(
  {
    h2("How the numbers are computed")
    set text(size: 8.2pt)
    set par(leading: 0.5em)
    for (term, desc) in terms(x.Days) {
      // Template 4's longer Restore-tested text: 5pt, not 5.5pt, keeps the page one page.
      block(above: 5pt, below: 0pt, text(weight: 600, term))
      block(above: 2.25pt, below: 0pt, text(fill: dd-ink, desc))
    }
  },
  {
    h2("Thresholds of this report")
    // Template 3 has more rows: smaller text keeps the page one page.
    set text(size: 8.2pt)
    tab((1.5fr, 1fr, 1fr), ("Area", "Watch", "Act"), items(x.Thresholds).map(t => (t.Area, t.Watch, t.Act)))
  },
)
