# Scheduled reports

A scheduled report sums up one week, month or quarter for leadership: the status of each area (on track, watch,
act), what changed since the period before and what to do next. Olympos makes it on its send day, signs it, keeps
it in an archive destination, where it stays as evidence of what Olympos saw for that period, and then sends it by
email and to Slack. The design is in [`design/scheduled-reports.md`](design/scheduled-reports.md).

Reports are new in v0.6.

## Who can do what

| Role | Can |
|---|---|
| `report-admin` | Read, like a viewer, in its scope; create, edit, enable, disable and preview the report definitions whose scope lies inside its own; view and download their archived reports; retry a failed archive |
| `admin` | The same for every report; with scope `all`, reports over all clusters |

Other roles do not see *Reports*. A guest account cannot hold `report-admin`, and a guest's grant gives none of
it: a report reaches people who may have no Olympos login, so a guest does not choose what it covers.

**A report's scope never exceeds yours.** A report shows its scope's data to everyone who reads it, whatever
their own grants, so:

- a report over **all clusters** needs `report-admin` (or `admin`) with scope `all`;
- a report over a **label selector** needs the role through a grant whose scope contains the selector. With
  `report-admin` on `team=payments`, `team=payments` and `team=payments,env=prod` are allowed, but `env=prod`
  or `team in (payments,data)` are not: a cluster labelled later could fall into them from outside your scope.

You see, edit and view only the reports inside your scope; the others do not appear.

**A report holds its scope's clusters only**, in every figure:

- *vs previous period* comes from the previous report only when that report had the same scope and type.
  After a report is narrowed (from all clusters to `team=payments`, say) or changes type, the previous period
  is computed again for the new scope, so the clusters it no longer covers never appear;
- an image is named as a workload of the report's clusters references it, never by the registry, project or tag
  another cluster reported for the same image;
- `report.json` lists at most 25 of each kind of thing (databases without a job, risky images, namespaces
  without default-deny, unacknowledged incidents and so on): those the report ranks first, production first.
  It counts them all, and the report's sentences and tables use the counts.

**The owner is whoever saved the report last.** Every time a report is made, Olympos checks that its owner
still holds `report-admin` (or `admin`) over its scope. When they no longer do (the grant was revoked or
narrowed, the account was disabled or went stale), that report is **not made**: the run fails, holds no data, and
the event [`report.scope_refused`](findings-and-events.md#events-and-notifications) goes out. Olympos does not
make a smaller report from what is left, since it would look complete. The definition stays enabled: once someone
with the scope opens it and saves it (and so becomes its owner), the next period is made again. The period that
was refused stays without a report.

## Make a report

**Reports › New report** opens the editor.

![The report editor: type, name, scope, schedule and thresholds](images/reports-03-editor.png)

1. **Report.** Pick the type:
   - *Executive summary*: one page with the lead sentence, four figures, the status of every area and the top
     five actions, then the backups and security pages and the definitions;
   - *Backups & recoverability*;
   - *Security & compliance*;
   - *Cloud cost & posture* (v0.10, monthly by default): the Azure subscriptions of [Clouds](clouds.md) in scope,
     on a *Cloud cost* and a *Cloud posture* page ([below](#cloud-cost-and-posture)).

   *Availability* and *Platform lifecycle* come later. Give the report a **name** (no line breaks: it is in the
   email subject) and a **process owner**, the team that owns process actions such as
   "review the patch process"; other actions go to the team label of the clusters they are about.
2. **Scope.** Add label chips (`team=payments`), or *Advanced selector* for a full label selector. The line under
   it says how many clusters match today, and for the *Executive summary* and *Cloud cost & posture*, once Azure
   is connected, how many Azure subscriptions. Without chips the report covers all clusters and subscriptions,
   which only a `report-admin` with scope `all` may save. A subscription is matched by its labels
   `olympos.io/subscription=<id>` and `env=<its env tag>` ([Clouds › Who can see what](clouds.md#who-can-see-what)):
   `env=prod` covers the prod subscriptions, and a scope of other cluster labels, such as `team=payments`, covers
   none.
3. **Schedule.** Weekly reports cover Monday to Sunday and are sent on the weekday you pick in the week after;
   monthly and quarterly reports are sent on a day (1 to 28) of the month after, at the time and in the time
   zone you pick. The editor shows when the next report is sent and which period it covers. A disabled report
   makes nothing; enabling it again (or changing when it is sent) starts from the next send time, without the
   periods in between.
4. **Thresholds.** The status of each area comes only from these values, so the same numbers always give the
   same status. A count of 0 turns its condition off. The rules behind them are in the
   [design](design/scheduled-reports.md#status-and-top-actions-the-rules-milestone-c-as-built). Besides the time
   to fix critical CVEs, Security is at least *Watch* when a critical CVE has a fix not deployed, a credential is
   in a ConfigMap, a production namespace has no default-deny, or (in all-cluster reports) a grant is stale or a
   guest holds an approver role. Runtime counts the incidents that went quiet without anyone acknowledging them
   (a critical one is *Act*, a high one *Watch*), and at period end it counts an incident only once it has been
   open for 4 hours and a sensor once it has been down for an hour. **Cloud** (from template 5) is *Act* when a
   subscription's forecast for the month is above `cloud_forecast_act_pct` (100 %) of its budget, and *Watch*
   above `cloud_forecast_watch_pct` (90 %), when production subscriptions have at least `cloud_exposed_prod_watch`
   (1) exposed resource, or when a high cloud finding has been open more than 30 days.
5. **Archive.** Pick the **destination** the report is archived to; it is required, because a report is viewed
   from its archive only. Any destination works (Azure Blob, S3, NFS): reports go under
   `<prefix>/reports/<report id>/` and are kept for the report tier, 7 years by default
   ([install › Archived scheduled reports](install.md#archived-scheduled-reports)). The server needs the Key Vault
   key `olympos-report-signing` ([install › The report signing key](install.md#the-report-signing-key)).
6. **Recipients** ([below](#who-receives-a-report)). Add email addresses, one chip each; in local mode, with
   scope `all`, the list also offers the local users that have an email. Only addresses in the **allowed recipient
   domains** of *Settings › Email* can be added. Tick **Email** to send it to them, and **Attach the PDF** to
   attach it. Pick a **Slack** channel to post the summary and the PDF there; the channels are those an admin
   marked *May carry reports* in *Settings › Notifications*.

   ![Recipients: addresses in the allowed domains, email with the PDF, a Slack channel](images/reports-04-recipients.png)
7. **Preview** builds the report from live data for the last full period, in a dialog, without saving, signing or
   archiving it. The report made on the send day may differ: data still arrives, and some facts are read at the
   time the report is made. **Send test to me** emails the same live report, with its PDF, to your own address
   only (your local account's email, or your Entra UPN), marked *[Test]*. It is in the activity log, and it never
   goes to the recipients or to Slack. It shows the mail server's reply code; its reply text only to an admin with
   scope `all` (*Settings › Email*'s *Send test* shows it in full).
   A server makes at most two previews or test sends at once, each for at most 30 seconds; another one
   says to try again in a few seconds.
8. **Save.** Every create, edit, enable and disable is in the activity log, with the scope and the recipients.
   An install holds at most 200 reports and one person owns at most 25 (`reports.maxDefinitions` and
   `reports.maxDefinitionsPerOwner` in the [configuration](configuration.md#reports)). Disabled reports count:
   a report is never deleted, so disable those you no longer need and ask an admin to raise the limit.

## Who receives a report

**Recipients see the report whatever their Olympos access**: most have no Olympos sign-in at all. A report holds
names (clusters, namespaces, workloads, databases, images, vaults, scenarios, nodes) and aggregate numbers only,
never a secret, a credential, a command line or a response body. So two people decide:

- an **admin** decides *where* reports may go: the allowed recipient domains in *Settings › Email* (matched
  exactly: `contoso.com` does not allow `mail.contoso.com`, which is listed on its own), and the Slack channels
  that may carry reports, marked *May carry reports* in *Settings › Notifications* ([Slack](#slack-and-its-retention));
- a **report-admin** decides *what* a report covers (inside their own scope) and *who* of those receives it.

![Settings › Email: the mail server, the private CA and the allowed recipient domains](images/reports-06-settings-email.png)

Your scope limits what a report shows, not who receives it: an address in an allowed domain can receive a report
whatever its owner's grants. The domains and the Slack channel's mark are checked when the report is saved and
again when it is sent, so an address whose domain an admin removed is not sent to (its delivery fails with
"refused at send time"), and nothing is posted to a channel whose mark an admin took back.

A recipient is a plain address. Addresses that ask a mail server to relay elsewhere are refused: a `%` or `!` in
the part before the `@` (`user%other.example@contoso.com`), or a source route (`@relay:user@contoso.com`). In
local sign-in mode the editor offers the local users with an address in the allowed domains, to a `report-admin`
(or `admin`) with scope `all` only, who may list users anyway; anyone else types the exact address.

## How a report is sent

Once a report is archived, Olympos sends it **from the archive**: the email and the Slack post are made from the
archived, verified snapshot and carry the archived PDF, never a new rendering. A report that cannot be archived is
not sent.

**Email** goes over SMTP, through the server in *Settings › Email*, always encrypted (STARTTLS or TLS, with a
verified certificate). One email per report, to all its recipients:

- the subject says the period, the report and what needs attention: *Olympos · November 2026 Monthly executive
  summary — 2 areas need action* (or *1 area to watch*, *all on track*);
- the body has a line per area (its status and what happened), **Open in Olympos** (it needs an Olympos sign-in:
  there are no public links) and the report's signed hash. A plain-text version is in the same email;
- the **PDF** is attached, unless *Attach the PDF* is off or the PDF is larger than the attachment limit (10 MB by
  default): then the email says the PDF is in the Olympos archive.

Each address ends **accepted** or **failed**. *Accepted* means the mail server accepted it (an SMTP 2xx), not that
it reached the mailbox: Olympos reads no bounces. A server that defers an address (a 4xx, such as greylisting) is
tried again after 1, 5 and 15 minutes, for that address only; still deferred then, it fails. A refusal (a 5xx,
such as an unknown user) fails at once. The reply code is kept for each address.

**Slack** gets one message in the chosen channel: the report's name and period, a line per area with its status,
and the PDF. A failed post is tried again for about two hours. The Slack app needs the `files:write` scope
([install › Slack](install.md#slack)).

Sending happens apart from the notifications: a slow mail server or Slack delays no alert. Each address is tried
at most four times, and a Slack post eight, even when Olympos stops in the middle of a send; then it fails. So a
recipient can get a report twice only when Olympos stops between the mail server's answer and recording it, and
never more than four times.

When every recipient has ended, the report is **sent** (all accepted), **partial** or **failed**, and
[`report.sent` or `report.failed`](findings-and-events.md#events-and-notifications) goes out once.
`report.failed` says how many addresses failed, with their reply codes, and which Slack channel, but names no
address: the channels it is routed to may be read by more people than the report. Each address and its reply are
in the report's row in *Reports*.

### Slack and its retention

A report posted to Slack is a message and a file in Slack, and **it stays there under your workspace's Slack
retention**, outside Olympos: Olympos cannot delete or expire it, and deleting the report's archive or the
notification channel does not remove it. Whoever can read the channel can read the report, including the members
of another organisation in a Slack Connect channel, and anyone it is shared on to.

So an admin marks the channels that may carry reports, as the allowed domains do for email: in *Settings ›
Notifications*, *May carry reports* on the channel (only an admin with scope `all` can change it, and only an admin
can change the Slack ID of a channel that carries reports). No channel carries reports until it is marked. Mark
only channels whose members may read every report sent there, whose retention suits the reports, and that are not
shared with another organisation unless it may read them. The mark and its changes are in the activity log.

The bot token is shared with the notifications. With `files:write`, a compromised server could upload files to any
channel the bot is in, whatever the marks: invite the Olympos app only to the channels it needs.

**After an outage only the latest report is sent.** When Olympos was down on send days, it makes every missed
report on start, each for its own period, and archives them all; it sends only the latest one of each report
definition. The others are in the archive, marked *not sent (late)*.

## Read a report

**Reports › Schedules** lists your reports with their scope, schedule, recipients, last report (with its delivery:
*sent*, *1 failed*, *sending*) and next send time.

![Reports › Schedules](images/reports-01-schedules.png)

**Reports › Archive** lists the reports made, newest first, with their delivery (*Email 2 · Slack*, *Email 1 · 1
failed*):

![Reports › Archive](images/reports-02-archive.png)

| Signature | Means |
|---|---|
| *Signed* | Archived: signed with `olympos-report-signing`, written and read back verified. *View* and *PDF* open it |
| *Archiving* | Being written; a failed attempt is tried again, 1, 2, 4 … minutes apart |
| *Archive failed* | Not archived after 10 attempts (`report.archive_failed`). Fix the destination or the key, then **Retry archive** |
| *Not made* | No report for this period: the reason is under it (for example the owner's scope, above) |
| *Waiting for data* | The send time has come, but the period's last day is not rolled up yet (about 90 minutes after it ends, UTC) |

**View** reads the report from its archive, never from live data, so it shows the numbers of its period however
the data changed since. Olympos shows it only after the signature, the period and the SHA-256 of `report.json`
and `report.pdf` verify; the page then says **Signature verified**, with the key version that signed it. A report
that does not verify, or one of whose archived files was deleted, is not shown at all, `report.verification_failed`
goes out, and it is not sent. When the archive's storage or Key Vault does not answer, the page says to try again
later and the delivery waits. **Download PDF** serves the archived PDF, verified the same way.

![An archived report: Signature verified, with the key version and the hash of report.json](images/reports-05-view.png)

**Retry archive** gives a failed archive a new round of attempts with the same signed files. It is in the activity
log.

### Restore tests on the backups page

The backups page (of *Backups & recoverability*, and of the *Executive summary*) has a **Restore tests** section
after *By engine*, from template 4. It lists the jobs in scope that have [restore tests](restore.md#restore-tests)
on, or had a test that finished in the period:

- the job, with its cluster and engine;
- its last test that finished before the period's end, and its result: *Passed*, *Partly tested*, *Failed*,
  *Missed*, *Cancelled*, or *Not tested yet*, with *Cleanup pending* when a test's data is still on a runner. A
  partly tested, failed or missed test says why in one line: its error's
  [safe reason](restore.md#events), which can name a database or a backup object, but never quotes a value or
  the test server's message. The whole error is in the test's result, in Olympos;
- the age of the backup that test proved, when the test started (a test that never started has none).

The worst come first: failed, missed, partly tested, not tested yet, cancelled, passed. The page shows four, and
counts the rest under the table; `report.json` lists up to 25, with the total. A failed test and a pending cleanup
also add a row to *Needs attention*.

![The Restore tests section of an archived backups report: two failed tests with their safe reasons, two passed](images/restore-tests-07-report.png)

**Restore-tested (90 d)** counts a database as restore-tested when, in the 90 days before the period's end, a
restore of its backups succeeded or a restore test of its job passed or was partly tested. The *By engine* column
and the untested databases count the same way. Before template 4 only restores counted. A report made by an
earlier version keeps its numbers. The first report after the upgrade does not compare with such a report: it
works out the previous period again, restore tests counted, so its trend compares like with like.

### Cloud cost and posture

From template 5 (v0.10), a report whose scope covers Azure subscriptions of [Clouds](clouds.md) reads them too:

- The **Executive summary** gets the **Cloud** area in *Status by area* and a **Cloud** page after its first page:
  the cost of the period against the period before, exposed resources and their trend, AKS clusters not in
  Olympos, high findings open more than 30 days, the forecast against the budget per subscription (worst first),
  the cost trend of six periods and the services whose cost rose most. Without a subscription in scope (or
  without Clouds) neither appears. Its top actions (`CL1`–`CL5`: budget, production exposure, old high findings,
  AKS not in Olympos, idle cost) go to the report's process owner, since a subscription has no team.
- **Cloud cost & posture** has two pages. *Cloud cost*: the cost of the period and its six-period trend, the
  forecast and budget per subscription, the top five services by increase. *Cloud posture*: per subscription the
  secure score and Defender coverage, high findings open (and over 30 days), findings opened and resolved in the
  period, exposed resources, AKS clusters not in Olympos and risky changes; and the idle and orphaned resources
  with their monthly cost.

Amounts are in the subscriptions' currency; when the subscriptions in scope bill in different currencies, the
report shows amounts per subscription and no totals. A period with no cost data shows *no data*, never 0. The
cost of a period is Azure's actual cost as Cost Management reported it when the report was made; the forecast,
budget, secure score, Defender plans and idle cost are as they are on the day the report is made. Findings are
counted as they were at the period's end; an accepted finding does not count as open.

A report never holds a finding's title or remediation text from Azure, who made a risky change, a subscription's
tags or a resource's properties: only names and numbers. A report made with template 4 or earlier keeps its pages
and has no Cloud parts; the first report after the upgrade works out its previous period's cloud figures again.

## Fields the reports read

- **Target RPO** of a backup job (backup wizard, *Destination & schedule*): the longest gap between two recovery
  points the database may have. Reports count RPO met against it. Empty, it is 1.5 × the longest interval of the
  schedule.
- **Tier** and **SLO target** of a synthetic scenario (scenario editor, *Basics*): Availability counts
  customer-facing scenarios, and a scenario below its SLO target is *SLO missed*. New and existing scenarios are
  customer-facing at 99.9 % until you change them.

## Try it in the lab

The kind lab ([test/e2e](../test/e2e/README.md)) has a mail server and a Slack of its own, so that nothing leaves
it: Mailpit (STARTTLS, a certificate of the lab CA, a password) and a fake Slack API, which the lab server posts to
instead of Slack. `TestM13ScheduledReports` sets *Settings › Email* up on Mailpit and makes a monthly executive
summary and a team's backups report for a shortened period, from the lab's data. It checks the archive on the
Object Lock bucket, the verified view (a changed `report.json` is refused), the email and its PDF, the Slack post,
and that no canary of the lab is in any of them. `cd web && pnpm reports-tour` takes the screenshots of this page
from what the test leaves.
