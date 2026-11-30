package reports

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The editor's delivery endpoints (milestone G): what the Delivery card
// offers, and Send test to me.
//
// Who may receive a report [Claude Code's choice, milestone G]: the scope
// rule (scope.go) limits what a report holds, not who receives it.
// Recipients are email addresses in the allowed recipient domains, which a
// global admin sets in Settings › Email, and spec §8 has them see the report
// whatever their Olympos grants (most have no sign-in). A report-admin
// therefore chooses whom, inside the domains an admin allowed, and what,
// inside the report-admin's own scope. The Slack channel is a notification
// channel an admin made and marked as one that may carry reports (Settings ›
// Notifications; security review v0.6, finding 13), picked by name: a
// report-admin cannot point the bot at another channel.

// checkDelivery checks the delivery fields against the settings in effect:
// each address in an allowed domain, email configured when it is on, and
// the Slack channel a Slack notification channel that may carry reports.
func (a *API) checkDelivery(ctx context.Context, q store.Querier, c *checked, errs map[string]string) error {
	if len(c.Recipients) > 0 || c.Email {
		st, err := a.emailSettings(ctx, q)
		switch {
		case errors.Is(err, email.ErrNotConfigured):
			errs["recipients"] = "email is not configured: an admin sets it in Settings › Email first"
		case err != nil:
			return err
		default:
			for _, addr := range c.Recipients {
				if _, err := email.CheckRecipient(addr, st.AllowedDomains); err != nil {
					errs["recipients"] = err.Error()
					break
				}
			}
		}
	}
	if c.SlackChannelID != nil {
		var kind string
		var reports bool
		err := q.QueryRow(ctx, `SELECT kind, reports FROM notification_channels WHERE id = $1`, *c.SlackChannelID).Scan(&kind, &reports)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			errs["slack_channel_id"] = "no such notification channel"
		case err != nil:
			return err
		case kind != "slack":
			errs["slack_channel_id"] = "not a Slack channel"
		case !reports:
			errs["slack_channel_id"] = "this channel may not carry reports: an admin allows it in Settings › Notifications"
		}
	}
	return nil
}

func (a *API) emailSettings(ctx context.Context, q store.Querier) (*email.Settings, error) {
	if a.Email == nil {
		return nil, email.ErrNotConfigured
	}
	return a.Email.Load(ctx, q)
}

// DeliveryOptions is what the editor's Delivery card offers.
type DeliveryOptions struct {
	Email struct {
		Configured         bool     `json:"configured"`
		From               string   `json:"from"`
		AllowedDomains     []string `json:"allowed_domains"`
		MaxAttachmentBytes int64    `json:"max_attachment_bytes"`
	} `json:"email"`
	// LocalUsers are the local users with an email in an allowed domain,
	// for the recipient picker; they are stored as addresses. Listed in
	// local mode only, and only to a report-admin with scope all (who may
	// list users anyway): any other caller types an exact address.
	LocalUsers []LocalRecipient `json:"local_users"`
	// SlackChannels are the notification channels that may carry reports.
	SlackChannels []SlackOption `json:"slack_channels"`
	// Me is the caller's own address, where Send test to me goes ("": none).
	Me string `json:"me"`
}

// LocalRecipient is a local user offered as a recipient.
type LocalRecipient struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// SlackOption is a Slack notification channel.
type SlackOption struct {
	ID             uuid.UUID `json:"id"`
	Name           string    `json:"name"`
	SlackChannelID string    `json:"slack_channel_id"`
}

func (a *API) deliveryOptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var out DeliveryOptions
	out.Email.AllowedDomains = []string{}
	out.LocalUsers, out.SlackChannels = []LocalRecipient{}, []SlackOption{}
	st, err := a.emailSettings(ctx, a.DB)
	if err != nil && !errors.Is(err, email.ErrNotConfigured) {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if st != nil {
		out.Email.Configured, out.Email.From = true, st.From().String()
		out.Email.AllowedDomains, out.Email.MaxAttachmentBytes = st.AllowedDomains, st.MaxAttachmentBytes
		if a.Issuer == authz.IssuerLocal && httpx.Subject(r).CanGlobal(authz.PermReportEdit) {
			rows, err := a.DB.Query(ctx, `SELECT display_name, email FROM local_users
				WHERE email IS NOT NULL AND status IN ('active','invited') ORDER BY display_name, email`)
			if err != nil {
				httpx.Internal(w, r, a.Log, err)
				return
			}
			for rows.Next() {
				var u LocalRecipient
				if err := rows.Scan(&u.Name, &u.Email); err != nil {
					rows.Close()
					httpx.Internal(w, r, a.Log, err)
					return
				}
				if email.DomainAllowed(u.Email, st.AllowedDomains) {
					out.LocalUsers = append(out.LocalUsers, u)
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				httpx.Internal(w, r, a.Log, err)
				return
			}
		}
	}
	rows, err := a.DB.Query(ctx, `SELECT id, name, slack_channel_id FROM notification_channels WHERE kind = 'slack' AND reports
		ORDER BY name, id`)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	for rows.Next() {
		var c SlackOption
		if err := rows.Scan(&c.ID, &c.Name, &c.SlackChannelID); err != nil {
			rows.Close()
			httpx.Internal(w, r, a.Log, err)
			return
		}
		out.SlackChannels = append(out.SlackChannels, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if out.Me, err = a.ownAddress(ctx, r); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, out)
}

// ownAddress is the caller's email address: a local user's email, or an
// Entra user's UPN when it is an address. "" when there is none.
func (a *API) ownAddress(ctx context.Context, r *http.Request) (string, error) {
	id := httpx.ActorID(r)
	if id == nil {
		return "", nil
	}
	var local, upn *string
	err := a.DB.QueryRow(ctx, `SELECT u.email, p.upn_snapshot FROM principals p LEFT JOIN local_users u ON u.principal_id = p.id
		WHERE p.id = $1`, *id).Scan(&local, &upn)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, v := range []*string{local, upn} {
		if v == nil {
			continue
		}
		if addr, err := email.ParseAddress(*v); err == nil {
			return addr, nil
		}
	}
	return "", nil
}

// SendTestResult is Send test to me's answer.
type SendTestResult struct {
	To string `json:"to"`
	// OK: accepted by the mail server (not a delivery to the mailbox).
	OK    bool   `json:"ok"`
	Code  int    `json:"code"`
	Reply string `json:"reply"`
	Error string `json:"error,omitempty"`
}

// sendTest emails the definition as typed, from live data for its last
// full period (as Preview shows it), to the caller only: never to the
// definition's recipients or Slack. It is in the activity log. A global
// admin sees the mail server's reply text; anyone else its code and a
// generic text (testReply), since Settings › Email, not a report-admin,
// chooses the server.
func (a *API) sendTest(w http.ResponseWriter, r *http.Request) {
	var in DefinitionInput
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	c, errs := in.check(false)
	if len(errs) > 0 {
		httpx.FieldErrors(w, "invalid report definition", errs)
		return
	}
	sub := httpx.Subject(r)
	if msg := ScopeRefusal(sub, c.ScopeSelector); msg != "" {
		httpx.Forbidden(w, msg)
		return
	}
	ctx := r.Context()
	st, err := a.emailSettings(ctx, a.DB)
	if errors.Is(err, email.ErrNotConfigured) {
		httpx.Error(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	me, err := a.ownAddress(ctx, r)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	if me == "" {
		httpx.Error(w, http.StatusConflict, "your account has no email address to send the test to")
		return
	}
	if _, err := email.CheckRecipient(me, st.AllowedDomains); err != nil {
		httpx.Error(w, http.StatusConflict, "your address cannot receive reports: "+err.Error())
		return
	}
	snap, err := a.previewSnapshot(ctx, c)
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	var pdf []byte
	if *c.AttachPDF && a.PDF != nil {
		if pdf, err = a.PDF(ctx, snap); err != nil {
			a.Log.Warn("test report PDF", "err", err)
			pdf = nil
		}
	}
	now := a.now()
	msg, err := ReportEmail(snap, EmailOptions{To: []string{me}, PDF: pdf, AttachPDF: *c.AttachPDF, MaxAttachmentBytes: st.MaxAttachmentBytes,
		ReplyTo: st.ReplyTo, Date: now, MessageID: "report-test." + uuid.NewString(), Test: true})
	if err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	res := SendTestResult{To: me}
	out, err := a.Email.Send(ctx, a.DB, st, msg)
	var se *email.Error
	switch {
	case errors.As(err, &se):
		res.Code, res.Reply, res.Error = se.Reply.Code, se.Reply.Text, se.Err.Error()
	case err != nil:
		res.Error = clip(err.Error(), 300)
	case len(out) == 1:
		res.OK, res.Code, res.Reply = out[0].Reply.Accepted(), out[0].Reply.Code, out[0].Reply.Text
		if !res.OK {
			res.Error = "the mail server refused your address"
		}
	}
	if !sub.CanGlobal(authz.PermAdmin) {
		res.Reply, res.Error = testReply(res)
	}
	if err := httpx.Record(r, a.DB, "report.test_sent", "report_definition", "", nil, map[string]any{
		"name": c.Name, "type": c.Type, "scope": c.ScopeSelector, "to": me, "ok": res.OK, "code": res.Code,
		"pdf_attached": len(msg.Attachments) > 0, "at": now.UTC().Format(time.RFC3339)}); err != nil {
		httpx.Internal(w, r, a.Log, err)
		return
	}
	httpx.JSON(w, http.StatusOK, res)
}

// testReply is the generic text of a test's answer, by its code: the mail
// server's own text (a greeting, a host name, an internal address) stays
// with the admins, in Settings › Email's Send test.
func testReply(res SendTestResult) (reply, errText string) {
	switch {
	case res.OK:
		return "accepted by the mail server", ""
	case res.Code >= 400 && res.Code < 500:
		return "deferred by the mail server", "the mail server deferred the test: try again later, or ask an admin (Settings › Email, Send test)"
	case res.Code >= 500:
		return "refused by the mail server", "the mail server refused the test: an admin sees why in Settings › Email (Send test)"
	}
	return "", "the test could not be sent: an admin sees why in Settings › Email (Send test)"
}
