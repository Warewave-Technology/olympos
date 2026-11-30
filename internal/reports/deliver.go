package reports

// Delivery (docs/design/scheduled-reports.md, milestone G; decisions 12 and
// 15). A run is delivered once it is archived, from its archive only: the
// email and the Slack post are made from the archived, verified snapshot and
// carry the archived, verified PDF, never a new rendering.
//
// When a run is archived, the scheduler's leader fixes its recipients
// (report_deliveries, one row per address and one for the Slack channel)
// and writes one notification outbox event per channel (report.delivery),
// in one transaction. The outbox dispatcher hands each event to Handle,
// with its retries:
//
//   - email: one SMTP transaction for the run's pending addresses, one RCPT
//     TO each. A 2xx on RCPT and DATA is "accepted by the mail server"; a
//     5xx fails the address at once; a 4xx (or a connection that fails) is
//     tried again after 1, 5 and 15 minutes, then fails. Only the addresses
//     still pending are sent to again. Each address is checked against the
//     allowed recipient domains again before it is sent to.
//   - Slack: the summary blocks and the PDF in one files.uploadV2 upload, to
//     the definition's notification channel, tried with the dispatcher's
//     backoff up to MaxSlackAttempts times.
//
// When no row of the run is pending any more, the run's status is sent
// (all accepted), partial or failed, and report.sent or report.failed is
// emitted once. Delivery is at least once: a crash between a send and its
// commit sends again.
//
// Late runs: only the latest run of a definition is delivered. A late run
// with a newer run of its definition (made in the same pass, after an
// outage) is archived but not delivered (delivery "skipped"): after a long
// outage the recipients get the latest report, not one per missed period.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/slack-go/slack"

	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

const (
	// MaxSlackAttempts is how often a Slack post is tried before it fails.
	MaxSlackAttempts = 8

	channelEmail = "email"
	channelSlack = "slack"
)

// EmailRetries are the delays before the retries of a deferred (4xx)
// address: three retries, then it fails.
var EmailRetries = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}

// SlackPoster posts a file with a message (notify.SlackSink.PostFile).
type SlackPoster interface {
	PostFile(ctx context.Context, slackChannelID, alt string, blocks []slack.Block, filename string, data []byte) error
}

// Deliverer delivers archived runs.
type Deliverer struct {
	DB      *store.DB
	Archive *Archiver
	// Email sends email; nil: email deliveries fail (not configured).
	Email *email.Service
	// Slack posts to Slack; nil: Slack deliveries fail.
	Slack SlackPoster
	// Link turns a path into an absolute URL (Deps.PublicLink).
	Link func(path string) string
	Log  *slog.Logger
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

func (d *Deliverer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Deliverer) link(path string) string {
	if d.Link != nil {
		return d.Link(path)
	}
	return path
}

// Handlers are the outbox handlers of report deliveries.
func (d *Deliverer) Handlers() map[string]notify.Handler {
	return map[string]notify.Handler{notify.ReportDelivery: d.Handle}
}

// Queue decides the delivery of the archived runs not decided yet, oldest
// first: it fixes their recipients and writes their outbox events. It runs
// on the leader of the reports scheduler, after the archive step.
func (d *Deliverer) Queue(ctx context.Context) error {
	rows, err := d.DB.Query(ctx, `SELECT r.id, r.late, d.email, d.recipients, d.slack_channel_id, COALESCE(nc.name, ''),
		EXISTS (SELECT 1 FROM report_runs n WHERE n.definition_id = r.definition_id AND n.period_start > r.period_start AND n.status <> 'failed')
		FROM report_runs r JOIN report_definitions d ON d.id = r.definition_id
		LEFT JOIN notification_channels nc ON nc.id = d.slack_channel_id
		WHERE r.delivery = '' AND r.archive_status = 'archived' ORDER BY r.generated_at, r.id LIMIT 50`)
	if err != nil {
		return err
	}
	type run struct {
		id          uuid.UUID
		late, mail  bool
		recipients  []string
		slack       *uuid.UUID
		slackName   string
		hasNewerRun bool
	}
	var list []run
	for rows.Next() {
		var x run
		if err := rows.Scan(&x.id, &x.late, &x.mail, &x.recipients, &x.slack, &x.slackName, &x.hasNewerRun); err != nil {
			rows.Close()
			return err
		}
		list = append(list, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, x := range list {
		state := "pending"
		switch {
		case x.late && x.hasNewerRun:
			state = "skipped"
		case !(x.mail && len(x.recipients) > 0) && x.slack == nil:
			state = "none"
		}
		err := store.Tx(ctx, d.DB, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE report_runs SET delivery = $2 WHERE id = $1 AND delivery = ''`, x.id, state)
			if err != nil || tag.RowsAffected() == 0 || state != "pending" {
				return err
			}
			if x.mail && len(x.recipients) > 0 {
				for _, a := range x.recipients {
					if _, err := tx.Exec(ctx, `INSERT INTO report_deliveries (run_id, channel, recipient) VALUES ($1, 'email', $2)
						ON CONFLICT DO NOTHING`, x.id, a); err != nil {
						return err
					}
				}
				if err := notify.Emit(ctx, tx, notify.Event{Type: notify.ReportDelivery, Key: notify.ReportDelivery + ":email:" + x.id.String(),
					Payload: map[string]any{"run_id": x.id.String(), "channel": channelEmail}}); err != nil {
					return err
				}
			}
			if x.slack != nil {
				if _, err := tx.Exec(ctx, `INSERT INTO report_deliveries (run_id, channel, recipient) VALUES ($1, 'slack', $2)
					ON CONFLICT DO NOTHING`, x.id, clip(x.slackName, 320)); err != nil {
					return err
				}
				return notify.Emit(ctx, tx, notify.Event{Type: notify.ReportDelivery, Key: notify.ReportDelivery + ":slack:" + x.id.String(), Seq: 1,
					Payload: map[string]any{"run_id": x.id.String(), "channel": channelSlack, "slack_channel": x.slack.String()}})
			}
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("queue the delivery of report run %s: %w", x.id, err))
			continue
		}
		if state == "skipped" {
			d.Log.Info("late report run not delivered: a newer run of its definition is", "run_id", x.id)
		}
	}
	return errors.Join(errs...)
}

// pendingRow is a recipient waiting.
type pendingRow struct {
	id        uuid.UUID
	recipient string
	attempts  int
}

// runInfo is what a handler knows of the run it delivers.
type runInfo struct {
	id        uuid.UUID
	def       uuid.UUID
	name      string
	attachPDF bool
}

// Handle delivers one run to one channel (a report.delivery event).
func (d *Deliverer) Handle(ctx context.Context, tx pgx.Tx, dl notify.Delivery) error {
	runID, err := uuid.Parse(fmt.Sprint(dl.Payload["run_id"]))
	if err != nil {
		return notify.Permanent(fmt.Errorf("report delivery without a run: %v", dl.Payload["run_id"]))
	}
	channel := fmt.Sprint(dl.Payload["channel"])
	var run runInfo
	// The run's row lock orders the two channels' handlers, so that the last
	// one to end sees the other's rows and finishes the run.
	err = tx.QueryRow(ctx, `SELECT r.id, r.definition_id, d.name, d.attach_pdf FROM report_runs r
		JOIN report_definitions d ON d.id = r.definition_id WHERE r.id = $1 FOR UPDATE OF r`, runID).
		Scan(&run.id, &run.def, &run.name, &run.attachPDF)
	if errors.Is(err, pgx.ErrNoRows) {
		return notify.Permanent(fmt.Errorf("report run %s does not exist", runID))
	}
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id, recipient, attempts FROM report_deliveries
		WHERE run_id = $1 AND channel = $2 AND status = 'pending' ORDER BY recipient`, runID, channel)
	if err != nil {
		return err
	}
	var pending []pendingRow
	for rows.Next() {
		var p pendingRow
		if err := rows.Scan(&p.id, &p.recipient, &p.attempts); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var herr error
	switch {
	case len(pending) == 0:
	case channel == channelEmail:
		herr = d.deliverEmail(ctx, tx, run, pending, dl.Attempts)
	case channel == channelSlack:
		herr = d.deliverSlack(ctx, tx, run, pending[0], dl)
	default:
		herr = notify.Permanent(fmt.Errorf("unknown report delivery channel %q", channel))
	}
	if err := d.finish(ctx, tx, run); err != nil {
		return errors.Join(herr, err)
	}
	return herr
}

// end records a recipient's final state.
func end(ctx context.Context, tx pgx.Tx, p pendingRow, ok bool, code int, detail string) error {
	status := "failed"
	if ok {
		status = "accepted"
	}
	_, err := tx.Exec(ctx, `UPDATE report_deliveries SET status = $2, code = $3, detail = $4, attempts = attempts + 1, at = now()
		WHERE id = $1 AND status = 'pending'`, p.id, status, code, clip(detail, 500))
	return err
}

// keepPending records an attempt of a recipient that stays pending.
func keepPending(ctx context.Context, tx pgx.Tx, p pendingRow, code int, detail string) error {
	_, err := tx.Exec(ctx, `UPDATE report_deliveries SET code = $2, detail = $3, attempts = attempts + 1 WHERE id = $1 AND status = 'pending'`,
		p.id, code, clip(detail, 500))
	return err
}

func (d *Deliverer) deliverEmail(ctx context.Context, tx pgx.Tx, run runInfo, pending []pendingRow, attempts int) error {
	last := attempts >= len(EmailRetries)
	// deferAll keeps every pending address for the next attempt, or fails
	// them all after the last one.
	deferAll := func(rows []pendingRow, code int, detail string) error {
		for _, p := range rows {
			var err error
			if last {
				err = end(ctx, tx, p, false, code, "still deferred after 3 retries: "+detail)
			} else {
				err = keepPending(ctx, tx, p, code, detail)
			}
			if err != nil {
				return err
			}
		}
		if last {
			return nil
		}
		return notify.RetryAfter(EmailRetries[attempts], errors.New(detail))
	}
	failAll := func(rows []pendingRow, code int, detail string) error {
		for _, p := range rows {
			if err := end(ctx, tx, p, false, code, detail); err != nil {
				return err
			}
		}
		return nil
	}
	if d.Email == nil {
		return failAll(pending, 0, email.ErrNotConfigured.Error())
	}
	st, err := d.Email.Load(ctx, tx)
	if errors.Is(err, email.ErrNotConfigured) {
		return failAll(pending, 0, err.Error())
	}
	if err != nil {
		return err
	}
	// The allowed domains again, as they are now.
	var send []pendingRow
	for _, p := range pending {
		if _, err := email.CheckRecipient(p.recipient, st.AllowedDomains); err != nil {
			if err := end(ctx, tx, p, false, 0, "refused at send time: "+err.Error()); err != nil {
				return err
			}
			continue
		}
		send = append(send, p)
	}
	if len(send) == 0 {
		return nil
	}
	arch, err := d.Archive.Open(ctx, run.id)
	if errors.Is(err, ErrArchiveRefused) || errors.Is(err, ErrNotArchived) {
		return failAll(send, 0, "the archived report does not verify: nothing was sent")
	}
	if err != nil {
		return deferAll(send, 0, "the archive could not be read: "+clip(err.Error(), 200))
	}
	to := make([]string, len(send))
	for i, p := range send {
		to[i] = p.recipient
	}
	msg, err := ReportEmail(arch.Snapshot, EmailOptions{
		To: to, Link: d.link("/reports?run=" + run.id.String()), PDF: arch.PDF, AttachPDF: run.attachPDF,
		MaxAttachmentBytes: st.MaxAttachmentBytes, ReplyTo: st.ReplyTo, Date: d.now(), DataSHA256: arch.Manifest.DataSHA256,
		MessageID: fmt.Sprintf("report.%s.%d", run.id, attempts),
	})
	if err != nil {
		return failAll(send, 0, "the email could not be made: "+clip(err.Error(), 200))
	}
	out, err := d.Email.Send(ctx, tx, st, msg)
	var se *email.Error
	switch {
	case errors.As(err, &se) && se.Temporary:
		return deferAll(send, se.Reply.Code, se.Error())
	case errors.As(err, &se):
		d.Log.Warn("report email refused", "run_id", run.id, "err", se.Error())
		return failAll(send, se.Reply.Code, se.Error())
	case err != nil:
		return deferAll(send, 0, clip(err.Error(), 200))
	}
	var deferred []pendingRow
	var reply email.Reply
	for i, o := range out {
		switch {
		case o.Reply.Accepted():
			err = end(ctx, tx, send[i], true, o.Reply.Code, o.Reply.Text)
		case o.Reply.Temporary():
			deferred, reply = append(deferred, send[i]), o.Reply
			// Recorded by deferAll below.
		default:
			err = end(ctx, tx, send[i], false, o.Reply.Code, o.Reply.String())
		}
		if err != nil {
			return err
		}
	}
	if len(deferred) > 0 {
		return deferAll(deferred, reply.Code, reply.String())
	}
	return nil
}

func (d *Deliverer) deliverSlack(ctx context.Context, tx pgx.Tx, run runInfo, p pendingRow, dl notify.Delivery) error {
	fail := func(detail string) error { return end(ctx, tx, p, false, 0, detail) }
	var slackID string
	err := tx.QueryRow(ctx, `SELECT slack_channel_id FROM notification_channels WHERE id::text = $1 AND kind = 'slack'`,
		fmt.Sprint(dl.Payload["slack_channel"])).Scan(&slackID)
	if errors.Is(err, pgx.ErrNoRows) {
		return fail("the Slack notification channel was removed")
	}
	if err != nil {
		return err
	}
	if d.Slack == nil {
		return fail("Slack is not configured (slack.botTokenRef)")
	}
	arch, err := d.Archive.Open(ctx, run.id)
	if errors.Is(err, ErrArchiveRefused) || errors.Is(err, ErrNotArchived) {
		return fail("the archived report does not verify: nothing was posted")
	}
	if err == nil && len(arch.PDF) == 0 {
		return fail("the archived report has no PDF")
	}
	if err == nil {
		blocks := SlackBlocks(arch.Snapshot, d.link("/reports?run="+run.id.String()))
		err = d.Slack.PostFile(ctx, slackID, "PDF of "+arch.Snapshot.Report.Name+", "+arch.Snapshot.Period.Label, blocks,
			PDFName(arch.Snapshot), arch.PDF)
		if err == nil {
			return end(ctx, tx, p, true, 0, "posted with the PDF")
		}
	}
	detail := clip(err.Error(), 300)
	if dl.Attempts+1 >= MaxSlackAttempts {
		if ferr := fail(fmt.Sprintf("not posted after %d attempts: %s", MaxSlackAttempts, detail)); ferr != nil {
			return ferr
		}
		return nil
	}
	if lerr := keepPending(ctx, tx, p, 0, detail); lerr != nil {
		return lerr
	}
	return err
}

// finish ends the run's delivery when none of its rows is pending: status
// sent, partial or failed, and report.sent or report.failed, once.
func (d *Deliverer) finish(ctx context.Context, tx pgx.Tx, run runInfo) error {
	var pending, accepted, failed int
	var failedList []string
	rows, err := tx.Query(ctx, `SELECT channel, recipient, status, code FROM report_deliveries WHERE run_id = $1 ORDER BY channel, recipient`, run.id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var ch, rcpt, status string
		var code int
		if err := rows.Scan(&ch, &rcpt, &status, &code); err != nil {
			rows.Close()
			return err
		}
		switch status {
		case "pending":
			pending++
		case "accepted":
			accepted++
		default:
			failed++
			if ch == channelSlack {
				rcpt = "Slack " + rcpt
			}
			if code != 0 {
				rcpt += fmt.Sprintf(" (%d)", code)
			}
			failedList = append(failedList, rcpt)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil || pending > 0 {
		return err
	}
	status := "sent"
	switch {
	case failed > 0 && accepted > 0:
		status = "partial"
	case failed > 0:
		status = "failed"
	}
	var start, last time.Time
	if err := tx.QueryRow(ctx, `UPDATE report_runs SET delivery = 'done', status = $2 WHERE id = $1 AND delivery = 'pending'
		RETURNING period_start, period_end`, run.id, status).Scan(&start, &last); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	period := start.Format(time.DateOnly) + " – " + last.Format(time.DateOnly)
	total := accepted + failed
	fields := map[string]string{"report": run.name, "period": period, "accepted": fmt.Sprintf("%d of %d", accepted, total)}
	if status == "sent" {
		d.Log.Info("report sent", "run_id", run.id, "recipients", total)
		return notify.Emit(ctx, tx, notify.Event{Type: notify.ReportSent, Key: notify.ReportSent + ":" + run.id.String(),
			Title: "A report was sent: " + run.name + ", " + period, Link: "/reports?run=" + run.id.String(), Fields: fields,
			Payload: map[string]any{"run_id": run.id.String(), "definition_id": run.def.String()}})
	}
	if len(failedList) > 3 {
		failedList = append(failedList[:3], fmt.Sprintf("and %d more", len(failedList)-3))
	}
	fields["failed"] = strings.Join(failedList, ", ")
	d.Log.Warn("report not sent to every recipient", "run_id", run.id, "accepted", accepted, "failed", failed)
	return notify.Emit(ctx, tx, notify.Event{Type: notify.ReportFailed, Key: notify.ReportFailed + ":" + run.id.String(),
		Title: fmt.Sprintf("A report was not sent to %d of %d recipients: %s, %s", failed, total, run.name, period),
		Link:  "/reports?run=" + run.id.String(), Fields: fields,
		Payload: map[string]any{"run_id": run.id.String(), "definition_id": run.def.String()}})
}
