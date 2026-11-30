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
	"slices"
	"strconv"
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

// pendingRow is a recipient waiting; attempts are its tries before this
// one.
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

// result is what a try made of one recipient: final ends it (accepted when
// ok), else it stays pending for the next try.
type result struct {
	p      pendingRow
	final  bool
	ok     bool
	code   int
	detail string
}

// claim is what the claim step hands to the send step.
type claim struct {
	run  runInfo
	send []pendingRow
	// st are the email settings; slackID the Slack channel.
	st      *email.Settings
	slackID string
}

// Handle delivers one run to one channel (a report.delivery event), in
// three steps (security review v0.6, finding 5):
//
//  1. claim, in a transaction: the recipients still pending, each checked
//     again (the allowed domains, the Slack channel), and each try counted
//     before anything is sent;
//  2. send, outside any transaction: one SMTP transaction or one Slack
//     upload;
//  3. record, in a transaction: each recipient's result, and the run's end
//     once nothing is pending.
//
// A recipient ends once (its row is written only while pending), and the
// run once (finish). A crash between the send and the record sends again,
// at most as often as a recipient's tries allow: a recipient with no result
// after its last try is failed without being sent to again. On the
// dispatcher's last attempt, what is still pending fails, so that the run
// ends with report.failed.
func (d *Deliverer) Handle(ctx context.Context, dl notify.Delivery) error {
	runID, err := uuid.Parse(fmt.Sprint(dl.Payload["run_id"]))
	if err != nil {
		return notify.Permanent(fmt.Errorf("report delivery without a run: %v", dl.Payload["run_id"]))
	}
	channel := fmt.Sprint(dl.Payload["channel"])
	herr := d.deliver(ctx, runID, channel, dl)
	var perm *notify.PermanentError
	if herr == nil || errors.As(herr, &perm) || !dl.Last {
		return herr
	}
	gctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := d.giveUp(gctx, runID, channel, herr); err != nil {
		return errors.Join(herr, err)
	}
	return notify.Permanent(herr)
}

func (d *Deliverer) deliver(ctx context.Context, runID uuid.UUID, channel string, dl notify.Delivery) error {
	if channel != channelEmail && channel != channelSlack {
		return notify.Permanent(fmt.Errorf("unknown report delivery channel %q", channel))
	}
	var c *claim
	err := store.Tx(ctx, d.DB, func(tx pgx.Tx) error {
		var err error
		c, err = d.claim(ctx, tx, runID, channel, dl)
		return err
	})
	if err != nil || len(c.send) == 0 {
		return err
	}
	var results []result
	var herr error
	if channel == channelEmail {
		results, herr = d.sendEmail(ctx, c)
	} else {
		results, herr = d.sendSlack(ctx, c)
	}
	// Recorded even when the handler's time ran out during the send.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := store.Tx(rctx, d.DB, func(tx pgx.Tx) error {
		if err := lockRun(rctx, tx, runID); err != nil {
			return err
		}
		for _, r := range results {
			if err := r.store(rctx, tx); err != nil {
				return err
			}
		}
		return d.finish(rctx, tx, c.run)
	}); err != nil {
		return errors.Join(herr, err)
	}
	return herr
}

// lockRun takes the run's row lock: it orders the two channels' handlers,
// so that the last one to end sees the other's rows and finishes the run.
func lockRun(ctx context.Context, tx pgx.Tx, runID uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT 1 FROM report_runs WHERE id = $1 FOR UPDATE`, runID)
	return err
}

// claim is step 1: it ends the recipients that cannot be sent to, counts a
// try of the others, and returns them.
func (d *Deliverer) claim(ctx context.Context, tx pgx.Tx, runID uuid.UUID, channel string, dl notify.Delivery) (*claim, error) {
	c := &claim{}
	err := tx.QueryRow(ctx, `SELECT r.id, r.definition_id, d.name, d.attach_pdf FROM report_runs r
		JOIN report_definitions d ON d.id = r.definition_id WHERE r.id = $1 FOR UPDATE OF r`, runID).
		Scan(&c.run.id, &c.run.def, &c.run.name, &c.run.attachPDF)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notify.Permanent(fmt.Errorf("report run %s does not exist", runID))
	}
	if err != nil {
		return nil, err
	}
	pending, err := pendingRows(ctx, tx, runID, channel)
	if err != nil || len(pending) == 0 {
		return c, err
	}
	fail := func(rows []pendingRow, detail string) error {
		for _, p := range rows {
			if err := (result{p: p, final: true, detail: detail}).store(ctx, tx); err != nil {
				return err
			}
		}
		return nil
	}
	maxTries := MaxSlackAttempts
	if channel == channelEmail {
		maxTries = len(EmailRetries) + 1
		if d.Email == nil {
			return c, errors.Join(fail(pending, email.ErrNotConfigured.Error()), d.finish(ctx, tx, c.run))
		}
		c.st, err = d.Email.Load(ctx, tx)
		if errors.Is(err, email.ErrNotConfigured) {
			return c, errors.Join(fail(pending, err.Error()), d.finish(ctx, tx, c.run))
		}
		if err != nil {
			return nil, err
		}
	} else {
		var allowed bool
		err := tx.QueryRow(ctx, `SELECT slack_channel_id, reports FROM notification_channels WHERE id::text = $1 AND kind = 'slack'`,
			fmt.Sprint(dl.Payload["slack_channel"])).Scan(&c.slackID, &allowed)
		var reason string
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			reason = "the Slack notification channel was removed"
		case err != nil:
			return nil, err
		case !allowed:
			reason = "the Slack notification channel may no longer carry reports (Settings › Notifications)"
		case d.Slack == nil:
			reason = "Slack is not configured (slack.botTokenRef)"
		}
		if reason != "" {
			return c, errors.Join(fail(pending, reason), d.finish(ctx, tx, c.run))
		}
	}
	for _, p := range pending {
		if p.attempts >= maxTries {
			// The last try sent but recorded nothing (the server stopped):
			// not sent again.
			err = fail([]pendingRow{p}, fmt.Sprintf("no result was recorded after %d tries: not sent again", p.attempts))
		} else if channel == channelEmail {
			// The allowed domains again, as they are now.
			if _, cerr := email.CheckRecipient(p.recipient, c.st.AllowedDomains); cerr != nil {
				err = fail([]pendingRow{p}, "refused at send time: "+cerr.Error())
			} else {
				c.send = append(c.send, p)
			}
		} else {
			c.send = append(c.send, p)
		}
		if err != nil {
			return nil, err
		}
	}
	ids := make([]uuid.UUID, len(c.send))
	for i, p := range c.send {
		ids[i] = p.id
	}
	if _, err := tx.Exec(ctx, `UPDATE report_deliveries SET attempts = attempts + 1 WHERE id = ANY($1) AND status = 'pending'`, ids); err != nil {
		return nil, err
	}
	return c, d.finish(ctx, tx, c.run)
}

func pendingRows(ctx context.Context, tx pgx.Tx, runID uuid.UUID, channel string) ([]pendingRow, error) {
	rows, err := tx.Query(ctx, `SELECT id, recipient, attempts FROM report_deliveries
		WHERE run_id = $1 AND channel = $2 AND status = 'pending' ORDER BY recipient`, runID, channel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pendingRow
	for rows.Next() {
		var p pendingRow
		if err := rows.Scan(&p.id, &p.recipient, &p.attempts); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// giveUp fails what is still pending of the run on channel, after the
// dispatcher's last attempt, and ends the run.
func (d *Deliverer) giveUp(ctx context.Context, runID uuid.UUID, channel string, cause error) error {
	return store.Tx(ctx, d.DB, func(tx pgx.Tx) error {
		var run runInfo
		err := tx.QueryRow(ctx, `SELECT r.id, r.definition_id, d.name, d.attach_pdf FROM report_runs r
			JOIN report_definitions d ON d.id = r.definition_id WHERE r.id = $1 FOR UPDATE OF r`, runID).
			Scan(&run.id, &run.def, &run.name, &run.attachPDF)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		pending, err := pendingRows(ctx, tx, runID, channel)
		if err != nil {
			return err
		}
		for _, p := range pending {
			if err := (result{p: p, final: true, detail: "not delivered: " + clip(cause.Error(), 200)}).store(ctx, tx); err != nil {
				return err
			}
		}
		d.Log.Warn("report delivery gave up", "run_id", runID, "channel", channel, "err", cause)
		return d.finish(ctx, tx, run)
	})
}

// store writes a result: a final one ends the row, which never changes
// again; another keeps it pending with the last answer. The code is 0 or an
// SMTP code (200 to 599), the detail clipped to valid UTF-8: what the table
// accepts, whatever the server answered.
func (r result) store(ctx context.Context, tx pgx.Tx) error {
	code := r.code
	if code < 200 || code > 599 {
		code = 0
	}
	if !r.final {
		_, err := tx.Exec(ctx, `UPDATE report_deliveries SET code = $2, detail = $3 WHERE id = $1 AND status = 'pending'`,
			r.p.id, code, clip(r.detail, 500))
		return err
	}
	status := "failed"
	if r.ok {
		status = "accepted"
	}
	_, err := tx.Exec(ctx, `UPDATE report_deliveries SET status = $2, code = $3, detail = $4, at = now()
		WHERE id = $1 AND status = 'pending'`, r.p.id, status, code, clip(r.detail, 500))
	return err
}

// sendEmail is step 2 for email: one SMTP transaction to the claimed
// addresses, one RCPT TO each. A 4xx (or a failure to connect) keeps an
// address for a retry after EmailRetries, then fails it.
func (d *Deliverer) sendEmail(ctx context.Context, c *claim) ([]result, error) {
	var results []result
	// deferAll keeps every row for the next try, or fails them after the
	// last one.
	deferAll := func(rows []pendingRow, code int, detail string) error {
		next := -1
		for _, p := range rows {
			if p.attempts >= len(EmailRetries) {
				results = append(results, result{p: p, final: true, code: code,
					detail: fmt.Sprintf("still deferred after %d retries: %s", len(EmailRetries), detail)})
				continue
			}
			results = append(results, result{p: p, code: code, detail: detail})
			if next < 0 || p.attempts < next {
				next = p.attempts
			}
		}
		if next < 0 {
			return nil
		}
		return notify.RetryAfter(EmailRetries[next], errors.New(detail))
	}
	failAll := func(rows []pendingRow, code int, detail string) {
		for _, p := range rows {
			results = append(results, result{p: p, final: true, code: code, detail: detail})
		}
	}
	arch, err := d.Archive.Open(ctx, c.run.id)
	if errors.Is(err, ErrArchiveRefused) || errors.Is(err, ErrNotArchived) {
		failAll(c.send, 0, "the archived report does not verify: nothing was sent")
		return results, nil
	}
	if err != nil {
		return results, deferAll(c.send, 0, "the archive could not be read: "+clip(err.Error(), 200))
	}
	to := make([]string, len(c.send))
	for i, p := range c.send {
		to[i] = p.recipient
	}
	msg, err := ReportEmail(arch.Snapshot, EmailOptions{
		To: to, Link: d.link("/reports?run=" + c.run.id.String()), PDF: arch.PDF, AttachPDF: c.run.attachPDF,
		MaxAttachmentBytes: c.st.MaxAttachmentBytes, ReplyTo: c.st.ReplyTo, Date: d.now(), DataSHA256: arch.Manifest.DataSHA256,
		MessageID: fmt.Sprintf("report.%s.%d", c.run.id, c.send[0].attempts),
	})
	if err != nil {
		failAll(c.send, 0, "the email could not be made: "+clip(err.Error(), 200))
		return results, nil
	}
	out, err := d.Email.Send(ctx, d.DB, c.st, msg)
	var se *email.Error
	switch {
	case errors.As(err, &se) && se.Temporary:
		return results, deferAll(c.send, se.Reply.Code, se.Error())
	case errors.As(err, &se):
		d.Log.Warn("report email refused", "run_id", c.run.id, "err", se.Error())
		failAll(c.send, se.Reply.Code, se.Error())
		return results, nil
	case err != nil:
		return results, deferAll(c.send, 0, clip(err.Error(), 200))
	}
	var deferred []pendingRow
	var reply email.Reply
	for i, o := range out {
		switch {
		case o.Reply.Accepted():
			results = append(results, result{p: c.send[i], final: true, ok: true, code: o.Reply.Code, detail: o.Reply.Text})
		case o.Reply.Temporary():
			deferred, reply = append(deferred, c.send[i]), o.Reply
		default:
			results = append(results, result{p: c.send[i], final: true, code: o.Reply.Code, detail: o.Reply.String()})
		}
	}
	if len(deferred) > 0 {
		return results, deferAll(deferred, reply.Code, reply.String())
	}
	return results, nil
}

// sendSlack is step 2 for Slack: the summary blocks and the PDF in one
// upload, tried up to MaxSlackAttempts times.
func (d *Deliverer) sendSlack(ctx context.Context, c *claim) ([]result, error) {
	p := c.send[0]
	fail := func(detail string) []result { return []result{{p: p, final: true, detail: detail}} }
	arch, err := d.Archive.Open(ctx, c.run.id)
	if errors.Is(err, ErrArchiveRefused) || errors.Is(err, ErrNotArchived) {
		return fail("the archived report does not verify: nothing was posted"), nil
	}
	if err == nil && len(arch.PDF) == 0 {
		return fail("the archived report has no PDF"), nil
	}
	if err == nil {
		blocks := SlackBlocks(arch.Snapshot, d.link("/reports?run="+c.run.id.String()))
		err = d.Slack.PostFile(ctx, c.slackID, "PDF of "+arch.Snapshot.Report.Name+", "+arch.Snapshot.Period.Label, blocks,
			PDFName(arch.Snapshot), arch.PDF)
		if err == nil {
			return []result{{p: p, final: true, ok: true, detail: "posted with the PDF"}}, nil
		}
	}
	detail := clip(err.Error(), 300)
	if p.attempts+1 >= MaxSlackAttempts {
		return fail(fmt.Sprintf("not posted after %d attempts: %s", MaxSlackAttempts, detail)), nil
	}
	return []result{{p: p, detail: detail}}, err
}

// finish ends the run's delivery when none of its rows is pending: status
// sent, partial or failed, and report.sent or report.failed, once.
func (d *Deliverer) finish(ctx context.Context, tx pgx.Tx, run runInfo) error {
	var pending, accepted, failed, failedEmail int
	var failedCodes, failedSlack []string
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
			switch {
			case ch == channelSlack:
				failedSlack = append(failedSlack, "Slack "+rcpt)
			default:
				failedEmail++
				if c := strconv.Itoa(code); code != 0 && !slices.Contains(failedCodes, c) {
					failedCodes = append(failedCodes, c)
				}
			}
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
	// No address goes to the alert channels, which may be wider than the
	// report's readers: the count and the reply codes do, and Reports shows
	// each recipient to whoever may see the report.
	var failedList []string
	if failedEmail > 0 {
		s := fmt.Sprintf("%d email address", failedEmail)
		if failedEmail > 1 {
			s += "es"
		}
		if len(failedCodes) > 0 {
			slices.Sort(failedCodes)
			s += " (" + strings.Join(failedCodes, ", ") + ")"
		}
		failedList = append(failedList, s)
	}
	fields["failed"] = strings.Join(append(failedList, failedSlack...), ", ")
	d.Log.Warn("report not sent to every recipient", "run_id", run.id, "accepted", accepted, "failed", failed)
	return notify.Emit(ctx, tx, notify.Event{Type: notify.ReportFailed, Key: notify.ReportFailed + ":" + run.id.String(),
		Title: fmt.Sprintf("A report was not sent to %d of %d recipients: %s, %s", failed, total, run.name, period),
		Link:  "/reports?run=" + run.id.String(), Fields: fields,
		Payload: map[string]any{"run_id": run.id.String(), "definition_id": run.def.String()}})
}
