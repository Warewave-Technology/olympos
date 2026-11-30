# Scheduled reports

A scheduled report sums up one week, month or quarter for leadership: the status of each area (on track, watch,
act), what changed since the period before and what to do next. Olympos makes it on its send day, signs it and
keeps it in an archive destination, where it stays as evidence of what Olympos saw for that period. The design is
in [`design/scheduled-reports.md`](design/scheduled-reports.md).

Reports are new in v0.6. This release makes, signs and archives them, and shows them in Olympos. **Sending them**
by email (SMTP) and to Slack comes in a later step of v0.6; until then there are no recipients, and reports are
read under *Reports › Archive*.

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

**The owner is whoever saved the report last.** Every time a report is made, Olympos checks that its owner
still holds `report-admin` (or `admin`) over its scope. When they no longer do (the grant was revoked or
narrowed, the account was disabled or went stale), that report is **not made**: the run fails, holds no data, and
the event [`report.scope_refused`](findings-and-events.md#events-and-notifications) goes out. Olympos does not
make a smaller report from what is left, since it would look complete. The definition stays enabled: once someone
with the scope opens it and saves it (and so becomes its owner), the next period is made again. The period that
was refused stays without a report.

## Make a report

**Reports › New report** opens the editor.

1. **Report.** Pick the type:
   - *Executive summary*: one page with the lead sentence, four figures, the status of every area and the top
     five actions, then the backups and security pages and the definitions;
   - *Backups & recoverability*;
   - *Security & compliance*.

   *Availability* and *Platform lifecycle* come later. Give the report a **name** (no line breaks: from the
   delivery step on it is an email subject) and a **process owner**, the team that owns process actions such as
   "review the patch process"; other actions go to the team label of the clusters they are about.
2. **Scope.** Add label chips (`team=payments`), or *Advanced selector* for a full label selector. The line under
   it says how many clusters match today. Without chips the report covers all clusters, which only a
   `report-admin` with scope `all` may save.
3. **Schedule.** Weekly reports cover Monday to Sunday and are sent on the weekday you pick in the week after;
   monthly and quarterly reports are sent on a day (1 to 28) of the month after, at the time and in the time
   zone you pick. The editor shows when the next report is sent and which period it covers. A disabled report
   makes nothing; enabling it again (or changing when it is sent) starts from the next send time, without the
   periods in between.
4. **Thresholds.** The status of each area comes only from these values, so the same numbers always give the
   same status. A count of 0 turns its condition off. The rules behind them are in the
   [design](design/scheduled-reports.md#status-and-top-actions-the-rules-milestone-c-as-built); the Runtime rules
   are approved provisionally and reviewed again before v0.6 ships.
5. **Archive.** Pick the **destination** the report is archived to; it is required, because a report is viewed
   from its archive only. Any destination works (Azure Blob, S3, NFS): reports go under
   `<prefix>/reports/<report id>/` and are kept for the report tier, 7 years by default
   ([install › Archived scheduled reports](install.md#archived-scheduled-reports)). The server needs the Key Vault
   key `olympos-report-signing` ([install › The report signing key](install.md#the-report-signing-key)).
6. **Preview** builds the report from live data for the last full period, in a dialog, without saving, signing or
   archiving it. The report made on the send day may differ: data still arrives, and some facts are read at the
   time the report is made.
7. **Save.** Every create, edit, enable and disable is in the activity log, with the scope.

## Read a report

**Reports › Schedules** lists your reports with their scope, schedule, last report and next send time.
**Reports › Archive** lists the reports made, newest first:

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
that does not verify is not shown at all, and `report.verification_failed` goes out. **Download PDF** serves the
archived PDF, verified the same way.

**Retry archive** gives a failed archive a new round of attempts with the same signed files. It is in the activity
log.

## Fields the reports read

- **Target RPO** of a backup job (backup wizard, *Destination & schedule*): the longest gap between two recovery
  points the database may have. Reports count RPO met against it. Empty, it is 1.5 × the longest interval of the
  schedule.
- **Tier** and **SLO target** of a synthetic scenario (scenario editor, *Basics*): Availability counts
  customer-facing scenarios, and a scenario below its SLO target is *SLO missed*. New and existing scenarios are
  customer-facing at 99.9 % until you change them.
