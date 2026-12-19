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
  ("Owners and due dates", "An action's owner is the team label of the affected clusters (the team with the most, \"+N teams\" for the others, \"Unassigned\" without a label); process actions, and the Cloud area's, go to the report's process owner. Act actions are due 14 days after the period; Watch actions by the next report."),
)

// Template 5: the cloud terms.
#let cloud-terms = (
  ("Cloud cost", "The actual cost Azure Cost Management reports for the cloud subscriptions of the scope, per UTC day. It lags by up to a day, so the last days of a period can be missing. Amounts are in each subscription's currency; totals only when the subscriptions share one."),
  ("Forecast and budget", "As they are when the report is made: the month's cost to date and Cost Management's forecast of the days left, against the subscription's monthly Azure budget (the smallest), else its Olympos budget."),
  ("Cloud posture", "Findings of the Olympos rules, Defender for Cloud, Azure Policy and Advisor, open at period end; accepted ones are left out. Open over 30 days: first seen more than 30 days before period end. Exposed resources are reachable from the internet. Idle and orphaned resources, the secure score and the Defender plans are as they are when the report is made."),
)

// The terms a report gives: the cloud report's are the period's, no
// data's and the cloud ones.
#let shown(x) = {
  let all = terms(x.Days)
  let out = if x.ClusterTerms { all } else { all.slice(0, 2) }
  if x.CloudTerms { out + cloud-terms } else { out }
}

// The executive summary's page has both lists: smaller text keeps it one
// page.
#let size(x) = if x.ClusterTerms and x.CloudTerms { 7.8pt } else { 8.2pt }

#let definitions(x) = parts(
  {
    h2("How the numbers are computed")
    set text(size: size(x))
    set par(leading: 0.5em)
    for (term, desc) in shown(x) {
      // Template 5: the term runs into its text, so the executive
      // summary's longer list (the cloud terms) keeps the page one page.
      block(above: 4.5pt, below: 0pt, { text(weight: 600, term); h(4.5pt); text(fill: dd-ink, desc) })
    }
  },
  {
    h2("Thresholds of this report")
    // Template 3 has more rows: smaller text keeps the page one page.
    set text(size: size(x))
    tab((1.5fr, 1fr, 1fr), ("Area", "Watch", "Act"), items(x.Thresholds).map(t => (t.Area, t.Watch, t.Act)))
  },
)
