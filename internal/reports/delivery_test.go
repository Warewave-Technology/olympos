//go:build dev

package reports_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/email/smtptest"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// The SMTP password and the Slack token of the tests: neither may appear in
// an email, a Slack payload, a log line, the activity log or the outbox.
const (
	smtpPassword = "CANARY-smtp-password"
	slackToken   = "xoxb-CANARY-slack-token"
)

// fakeSlack answers files.uploadV2's three calls and keeps what was posted.
type fakeSlack struct {
	*httptest.Server
	mu      sync.Mutex
	file    []byte
	posts   []slackPost
	failure string // completeUploadExternal answers this error when set
}

type slackPost struct {
	Channel, Blocks, Token string
	File                   []byte
}

func newFakeSlack(t *testing.T) *fakeSlack {
	f := &fakeSlack{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/files.getUploadURLExternal":
			_ = r.ParseForm()
			_, _ = io.WriteString(w, `{"ok":true,"upload_url":"`+f.URL+`/upload/F1","file_id":"F1"}`)
		case "/upload/F1":
			file, _, err := r.FormFile("file")
			if err == nil {
				f.file, _ = io.ReadAll(file)
			}
			_, _ = io.WriteString(w, "OK")
		case "/api/files.completeUploadExternal":
			_ = r.ParseForm()
			if f.failure != "" {
				_, _ = io.WriteString(w, `{"ok":false,"error":"`+f.failure+`"}`)
				return
			}
			f.posts = append(f.posts, slackPost{Channel: r.Form.Get("channel_id"), Blocks: r.Form.Get("blocks"), Token: r.Form.Get("token"), File: f.file})
			_, _ = io.WriteString(w, `{"ok":true,"files":[{"id":"F1","title":"report"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeSlack) Posts() []slackPost {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]slackPost(nil), f.posts...)
}

type deliveryEnv struct {
	*reportsEnv
	smtp    *smtptest.Server
	slack   *fakeSlack
	mail    *email.Service
	disp    *notify.Dispatcher
	admin   *apitest.Client
	channel string // the Slack notification channel's ID
	dir     string // the archive's directory
}

func link(p string) string { return "https://olympos.contoso.test" + p }

// newDeliveryEnv is newReportsEnv with email (an in-test SMTP server, set
// through Settings › Email with its private CA), Slack (a fake API) and the
// outbox dispatcher with the delivery handler.
func newDeliveryEnv(t *testing.T, o smtptest.Options, configure ...func(*reports.API)) *deliveryEnv {
	t.Helper()
	arch := &reports.Archiver{}
	mail := &email.Service{}
	api := &reports.API{}
	clock := ts("2026-11-30T12:00:00Z")
	e := apitest.New(t, apitest.Options{Modules: func(e *apitest.Env) []server.Module {
		*mail = email.Service{DB: e.DB, Env: e.Envelope, KV: e.KV, Log: e.Log, HelloName: "olympos.test"}
		*api = reports.API{DB: e.DB, Archive: arch, Log: e.Log, Now: func() time.Time { return clock }, Email: mail,
			PDF: fakePDF, Link: link, Issuer: authz.EntraIssuer(apitest.TenantID)}
		for _, c := range configure {
			c(api)
		}
		return []server.Module{api, &email.API{Svc: mail}, &notify.API{DB: e.DB, Log: e.Log}}
	}})
	ctx := context.Background()
	r := raw{t, e.DB, ctx}
	r.exec(`INSERT INTO clusters (name, labels, api_version) VALUES ('pay-1', '{"team":"payments","env":"prod"}', 'v1.35.1'),
		('data-1', '{"team":"data","env":"prod"}', 'v1.35.1')`)
	now := ts("2026-12-01T03:00:00Z")
	if err := service(e.DB, &now).Rollup(ctx); err != nil {
		t.Fatal(err)
	}
	dest, dir, res := nfsArchive(t, r)
	*arch = *archiver(e.DB, e.KV, res, &now)
	arch.Log, arch.PDF = e.Log, fakePDF

	if o.Username == "" && o.Mode != smtptest.Implicit {
		o.Username, o.Password = "olympos", smtpPassword
	}
	srv := smtptest.Start(t, o)
	slackAPI := newFakeSlack(t)
	if err := e.KV.SetSecret(ctx, "test", "slack-bot", []byte(slackToken)); err != nil {
		t.Fatal(err)
	}
	sink := &notify.SlackSink{KV: e.KV, TokenRef: "kv://test/slack-bot", APIURL: slackAPI.URL + "/api/", Log: e.Log}
	deliver := &reports.Deliverer{DB: e.DB, Archive: arch, Email: mail, Slack: sink, Link: link, Log: e.Log, Now: func() time.Time { return now }}
	sch := &reports.Scheduler{DB: e.DB, Log: quiet(), Now: func() time.Time { return now }, Archive: arch, Deliver: deliver,
		Issuer: authz.EntraIssuer(apitest.TenantID)}
	x := &deliveryEnv{
		reportsEnv: &reportsEnv{Env: e, r: r, arch: arch, sch: sch, now: &now, dest: dest},
		smtp:       srv, slack: slackAPI, mail: mail, dir: dir,
		disp:  &notify.Dispatcher{DB: e.DB, Handlers: deliver.Handlers(), Sinks: map[string]notify.Sink{"slack": sink}, Log: e.Log},
		admin: e.Login(e.Principal("admin", "Member", "admin")),
	}
	settings := map[string]any{"host": srv.Host, "port": srv.Port, "encryption": "starttls", "auth": "password", "username": "olympos",
		"password": smtpPassword, "from_name": "Olympos", "from_address": "olympos@contoso.com", "reply_to": "platform@contoso.com",
		"allowed_domains": []string{"contoso.com", "contoso.com.tr"}, "ca_pem": srv.CAPEM}
	switch o.Mode {
	case smtptest.Implicit:
		settings["encryption"], settings["auth"] = "tls", "none"
		delete(settings, "username")
		delete(settings, "password")
	case smtptest.Plain:
		settings["auth"] = "none"
		delete(settings, "username")
		delete(settings, "password")
	}
	if code, body := x.admin.Raw("PUT", "/api/v1/settings/email", settings); code != 200 {
		t.Fatalf("Settings › Email: %d %s", code, body)
	}
	x.channel = r.id(`INSERT INTO notification_channels (kind, name, slack_channel_id, reports) VALUES ('slack', 'leadership', 'C0LEADERS1', true)
		RETURNING id::text`)
	return x
}

// define saves a monthly executive definition with recipients through the
// API, and lets its November run be made.
func (x *deliveryEnv) define(t *testing.T, recipients []string, slack bool) string {
	t.Helper()
	in := x.input("Monthly executive summary", "all")
	in["recipients"], in["email"] = recipients, len(recipients) > 0
	if slack {
		in["slack_channel_id"] = x.channel
	}
	var d reports.DefinitionView
	if code := x.admin.Do("POST", "/api/v1/reports/definitions", in, &d); code != 201 {
		t.Fatalf("create: %d", code)
	}
	x.r.exec(`UPDATE report_definitions SET schedule_from = $1 WHERE id = $2`, ts("2026-11-02T00:00:00Z"), d.ID)
	return d.ID.String()
}

// dispatch runs the outbox dispatcher once: the delivery handler's events,
// then the messages.
func (x *deliveryEnv) dispatch(t *testing.T) {
	t.Helper()
	if _, err := x.disp.HandleDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := x.disp.DispatchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// due makes the pending outbox events due now (their retry delay over).
func (x *deliveryEnv) due() {
	x.r.exec(`UPDATE outbox SET next_attempt_at = now() WHERE delivered_at IS NULL`)
}

type deliveryRow struct {
	channel, recipient, status, detail string
	code, attempts                     int
}

func (x *deliveryEnv) deliveries(t *testing.T, run string) map[string]deliveryRow {
	t.Helper()
	rows, err := x.DB.Query(context.Background(), `SELECT channel, recipient, status, detail, code, attempts FROM report_deliveries WHERE run_id = $1`, run)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]deliveryRow{}
	for rows.Next() {
		var d deliveryRow
		if err := rows.Scan(&d.channel, &d.recipient, &d.status, &d.detail, &d.code, &d.attempts); err != nil {
			t.Fatal(err)
		}
		out[d.recipient] = d
	}
	return out
}

func (x *deliveryEnv) runState(t *testing.T, run string) (status, delivery string) {
	t.Helper()
	if err := x.DB.QueryRow(context.Background(), `SELECT status, delivery FROM report_runs WHERE id = $1`, run).Scan(&status, &delivery); err != nil {
		t.Fatal(err)
	}
	return status, delivery
}

func (x *deliveryEnv) events(t *testing.T, typ string) int {
	t.Helper()
	return count(t, x.DB, `SELECT count(*) FROM outbox WHERE event_type = $1`, typ)
}

// parts decodes a received message: its headers, text, HTML and attachments.
type parsed struct {
	header      mail.Header
	subject     string
	text, html  string
	attachments map[string][]byte
}

func parse(t *testing.T, data []byte) parsed {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	p := parsed{header: m.Header, attachments: map[string][]byte{}}
	if p.subject, err = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); err != nil {
		t.Fatal(err)
	}
	var walk func(r io.Reader, ctype string)
	walk = func(r io.Reader, ctype string) {
		_, params, err := mime.ParseMediaType(ctype)
		if err != nil {
			t.Fatal(err)
		}
		mr := multipart.NewReader(r, params["boundary"])
		for {
			part, err := mr.NextPart()
			if err != nil {
				return
			}
			ct := part.Header.Get("Content-Type")
			switch {
			case strings.HasPrefix(ct, "multipart/"):
				walk(part, ct)
			case strings.HasPrefix(ct, "text/plain"):
				b, _ := io.ReadAll(part)
				p.text = string(b)
			case strings.HasPrefix(ct, "text/html"):
				b, _ := io.ReadAll(part)
				p.html = string(b)
			default:
				b, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, part))
				_, cd, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
				p.attachments[cd["filename"]] = b
			}
		}
	}
	walk(m.Body, m.Header.Get("Content-Type"))
	return p
}

// An archived run is emailed and posted to Slack: from the archive, with
// the archived PDF (never a new rendering), each recipient accepted by the
// mail server, the run sent and report.sent emitted once.
func TestDeliveryEmailAndSlack(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	def := x.define(t, []string{"CTO@contoso.com", "it-leadership@contoso.com.tr", "cto@contoso.com"}, true)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	if status, delivery := x.runState(t, run); status != "generated" || delivery != "pending" {
		t.Fatalf("after the tick: %s, %s", status, delivery)
	}
	// What is archived is what is sent: a renderer that now gives other bytes
	// changes nothing.
	archived, err := os.ReadFile(filepath.Join(x.dir, archivedRunOf(t, x.DB, def).path, "report.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	x.arch.PDF = func(context.Context, *reports.Snapshot) ([]byte, error) { return []byte("%PDF fresh"), nil }
	x.dispatch(t)

	got := x.deliveries(t, run)
	if len(got) != 3 || got["cto@contoso.com"].status != "accepted" || got["cto@contoso.com"].code != 250 ||
		got["it-leadership@contoso.com.tr"].status != "accepted" || got["leadership"].status != "accepted" || got["leadership"].channel != "slack" {
		t.Fatalf("deliveries %+v", got)
	}
	if status, delivery := x.runState(t, run); status != "sent" || delivery != "done" {
		t.Fatalf("after delivery: %s, %s", status, delivery)
	}
	if n := x.events(t, notify.ReportSent); n != 1 || x.events(t, notify.ReportFailed) != 0 {
		t.Fatalf("report.sent %d", n)
	}

	// One SMTP transaction, one RCPT TO per address, signed in over TLS.
	msgs := x.smtp.Received()
	if len(msgs) != 1 || !msgs[0].TLS || msgs[0].Auth != "olympos" || strings.Join(msgs[0].To, ",") != "cto@contoso.com,it-leadership@contoso.com.tr" {
		t.Fatalf("received %+v", msgs)
	}
	m := parse(t, msgs[0].Data)
	if !strings.HasPrefix(m.subject, "Olympos · November 2026 Monthly executive summary — ") {
		t.Errorf("subject %q", m.subject)
	}
	if m.header.Get("Reply-To") != "<platform@contoso.com>" || !strings.Contains(m.header.Get("From"), "olympos@contoso.com") {
		t.Errorf("headers %v", m.header)
	}
	for _, want := range []string{"November 2026", "all 2 clusters", "attached and archived", "Open in Olympos",
		"https://olympos.contoso.test/reports?run=" + run, "signed snapshot", "Replies go to platform@contoso.com"} {
		if !strings.Contains(m.html, want) || !strings.Contains(m.text, strings.ReplaceAll(want, "Open in Olympos", "Open in Olympos (sign-in required)")) {
			t.Errorf("the email lacks %q", want)
		}
	}
	for _, bad := range []string{"<script", "src=\"http", "url(http", "@import"} {
		if strings.Contains(m.html, bad) {
			t.Errorf("the HTML has %q: nothing remote, no script", bad)
		}
	}
	if pdf := m.attachments["olympos-executive-2026-11-01.pdf"]; string(pdf) != string(archived) {
		t.Fatalf("attachment %q, archived %q", pdf, archived)
	}

	// Slack: the summary blocks and the archived PDF, to the channel.
	posts := x.slack.Posts()
	if len(posts) != 1 || posts[0].Channel != "C0LEADERS1" || string(posts[0].File) != string(archived) ||
		!strings.Contains(posts[0].Blocks, "Olympos · November 2026 · Monthly executive summary") ||
		!strings.Contains(posts[0].Blocks, "Backups") || strings.Contains(posts[0].Blocks, `"type":"actions"`) {
		t.Fatalf("slack %+v", posts)
	}

	// The API shows each recipient and the counts.
	var v reports.RunView
	if code := x.admin.Do("GET", "/api/v1/reports/runs/"+run, nil, &v); code != 200 || v.Delivery != "done" || len(v.Deliveries) != 3 ||
		v.DeliveryCounts["email"]["accepted"] != 2 || v.DeliveryCounts["slack"]["accepted"] != 1 {
		t.Fatalf("run %d %+v", code, v)
	}
	// Delivered once: another pass sends nothing.
	x.due()
	x.dispatch(t)
	x.tick(t, "2026-12-01T08:05:00Z")
	x.dispatch(t)
	if len(x.smtp.Received()) != 1 || len(x.slack.Posts()) != 1 {
		t.Fatal("delivered twice")
	}

	// No secret anywhere: the email, the Slack payload, the logs, the
	// activity log, the outbox, the stored settings.
	stored := count(t, x.DB, `SELECT count(*) FROM credentials WHERE position($1::bytea IN ciphertext) > 0`, smtpPassword)
	for _, s := range []struct{ what, v string }{{"email", string(msgs[0].Data)}, {"slack", posts[0].Blocks}, {"logs", x.LogBuf.String()},
		{"activity", dump(t, x, `SELECT details::text FROM activity_log`)}, {"outbox", dump(t, x, `SELECT payload::text || last_error FROM outbox`)},
		{"deliveries", dump(t, x, `SELECT detail FROM report_deliveries`)}} {
		for _, c := range []string{smtpPassword, slackToken} {
			if strings.Contains(s.v, c) {
				t.Errorf("%s holds %s", s.what, c)
			}
		}
	}
	if stored != 0 {
		t.Error("the SMTP password is stored in plain text")
	}
	if posts[0].Token != slackToken {
		t.Errorf("the Slack token was not used: %q", posts[0].Token)
	}
}

func dump(t *testing.T, x *deliveryEnv, q string) string {
	t.Helper()
	rows, err := x.DB.Query(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		b.WriteString(s + "\n")
	}
	return b.String()
}

// A 4xx is tried again after 1, 5 and 15 minutes, for the deferred address
// only, then fails; a 5xx fails at once. The run is partial and
// report.failed is emitted once, when nothing is pending any more.
func TestDeliveryRetries(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{Rcpt: func(a string) (int, string) {
		switch {
		case strings.HasPrefix(a, "later"):
			return 451, "4.7.1 greylisted, try again later"
		case strings.HasPrefix(a, "nobody"):
			return 550, "5.1.1 no such user"
		}
		return 250, "2.1.5 ok"
	}})
	def := x.define(t, []string{"ok@contoso.com", "later@contoso.com", "nobody@contoso.com"}, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	for i, want := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute} {
		x.dispatch(t)
		got := x.deliveries(t, run)
		if got["ok@contoso.com"].status != "accepted" || got["nobody@contoso.com"].status != "failed" || got["nobody@contoso.com"].code != 550 ||
			got["later@contoso.com"].status != "pending" || got["later@contoso.com"].code != 451 || got["later@contoso.com"].attempts != i+1 {
			t.Fatalf("attempt %d: %+v", i+1, got)
		}
		var wait float64
		if err := x.DB.QueryRow(context.Background(), `SELECT extract(epoch FROM next_attempt_at - now()) FROM outbox
			WHERE event_type = 'report.delivery' AND delivered_at IS NULL`).Scan(&wait); err != nil {
			t.Fatal(err)
		}
		if d := time.Duration(wait * float64(time.Second)); d < want-10*time.Second || d > want+time.Second {
			t.Fatalf("attempt %d: retry in %v, want %v", i+1, d, want)
		}
		if status, _ := x.runState(t, run); status != "generated" || x.events(t, notify.ReportFailed) != 0 {
			t.Fatalf("attempt %d: run %s", i+1, status)
		}
		x.due()
	}
	x.dispatch(t)
	got := x.deliveries(t, run)
	if d := got["later@contoso.com"]; d.status != "failed" || d.code != 451 || !strings.Contains(d.detail, "after 3 retries") || d.attempts != 4 {
		t.Fatalf("after the last retry: %+v", d)
	}
	if status, delivery := x.runState(t, run); status != "partial" || delivery != "done" || x.events(t, notify.ReportFailed) != 1 {
		t.Fatalf("run %s %s, report.failed %d", status, delivery, x.events(t, notify.ReportFailed))
	}
	// report.failed carries the count and the codes, no address (security
	// review v0.6, finding 12): the alert channels may be wider than the
	// report's readers.
	var fields string
	if err := x.DB.QueryRow(context.Background(), `SELECT payload::text FROM outbox WHERE event_type = 'report.failed'`).Scan(&fields); err != nil ||
		!strings.Contains(fields, `"failed": "2 email addresses (451, 550)"`) || strings.Contains(fields, "@contoso.com") {
		t.Fatalf("report.failed %q %v", fields, err)
	}
	// ok@ got the report once: each retry sent to the deferred address only.
	if n := x.smtp.Sessions(); n != 4 {
		t.Fatalf("%d SMTP sessions", n)
	}
	if msgs := x.smtp.Received(); len(msgs) != 1 || strings.Join(msgs[0].To, ",") != "ok@contoso.com" {
		t.Fatalf("received %+v", msgs)
	}
}

// A 5xx fails at once: no retry, the run failed, report.failed.
func TestDelivery5xxFailsAtOnce(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{Data: func([]byte) (int, string) { return 554, "5.7.1 rejected by policy" }})
	def := x.define(t, []string{"a@contoso.com", "b@contoso.com"}, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	x.dispatch(t)
	for _, d := range x.deliveries(t, run) {
		if d.status != "failed" || d.code != 554 || d.attempts != 1 {
			t.Fatalf("%+v", d)
		}
	}
	if status, _ := x.runState(t, run); status != "failed" || x.events(t, notify.ReportFailed) != 1 ||
		count(t, x.DB, `SELECT count(*) FROM outbox WHERE event_type = 'report.delivery' AND delivered_at IS NULL`) != 0 {
		t.Fatalf("run %s", status)
	}
}

// A server that does not offer STARTTLS is refused for a report too:
// nothing is sent in plain text and it is not tried again.
func TestDeliveryRefusesPlainSMTP(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{Mode: smtptest.Plain})
	def := x.define(t, []string{"a@contoso.com"}, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	x.dispatch(t)
	d := x.deliveries(t, run)["a@contoso.com"]
	if d.status != "failed" || !strings.Contains(d.detail, "STARTTLS") || len(x.smtp.Received()) != 0 {
		t.Fatalf("%+v", d)
	}
}

// Above the attachment limit the email goes without the PDF and says it
// is in the archive (which needs a sign-in: no public link).
func TestDeliveryAttachmentLimit(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{Mode: smtptest.Implicit})
	x.r.exec(`UPDATE email_settings SET max_attachment_bytes = 16`)
	def := x.define(t, []string{"a@contoso.com"}, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	x.dispatch(t)
	msgs := x.smtp.Received()
	if len(msgs) != 1 {
		t.Fatalf("received %d", len(msgs))
	}
	m := parse(t, msgs[0].Data)
	if len(m.attachments) != 0 || !strings.Contains(m.text, "larger than this server's attachment limit (16 bytes)") ||
		!strings.Contains(m.text, "Olympos archive (sign-in required)") {
		t.Fatalf("attachments %d, text %q", len(m.attachments), m.text)
	}
	if status, _ := x.runState(t, runs(t, x.DB, def)[0].id); status != "sent" {
		t.Fatalf("run %s", status)
	}
}

// The allowed domains are checked again at send time: an address whose
// domain was removed after the definition was saved is not sent to.
func TestDeliveryDomainCheckedAtSend(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	def := x.define(t, []string{"a@contoso.com", "b@contoso.com.tr"}, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	x.r.exec(`UPDATE email_settings SET allowed_domains = '{contoso.com.tr}'`)
	x.dispatch(t)
	got := x.deliveries(t, runs(t, x.DB, def)[0].id)
	if got["a@contoso.com"].status != "failed" || !strings.Contains(got["a@contoso.com"].detail, "refused at send time") ||
		got["b@contoso.com.tr"].status != "accepted" {
		t.Fatalf("%+v", got)
	}
	if msgs := x.smtp.Received(); len(msgs) != 1 || strings.Join(msgs[0].To, ",") != "b@contoso.com.tr" {
		t.Fatalf("received %+v", msgs)
	}
}

// After an outage only the latest run of a definition is delivered; the
// late runs before it are archived and marked skipped.
func TestDeliveryLateRuns(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	def := x.define(t, []string{"a@contoso.com"}, true)
	x.r.exec(`UPDATE report_definitions SET schedule_from = $1 WHERE id = $2`, ts("2026-09-02T00:00:00Z"), def)
	x.tick(t, "2026-12-01T09:00:00Z")
	got := runs(t, x.DB, def)
	if len(got) != 3 {
		t.Fatalf("runs %v", got)
	}
	x.dispatch(t)
	states := map[string]string{}
	for _, r := range got {
		_, states[r.start] = x.runState(t, r.id)
	}
	if states["2026-09-01"] != "skipped" || states["2026-10-01"] != "skipped" || states["2026-11-01"] != "done" {
		t.Fatalf("delivery %v", states)
	}
	if len(x.smtp.Received()) != 1 || len(x.slack.Posts()) != 1 {
		t.Fatalf("%d emails, %d posts", len(x.smtp.Received()), len(x.slack.Posts()))
	}
	if m := parse(t, x.smtp.Received()[0].Data); !strings.Contains(m.text, "made late") {
		t.Error("the late report does not say so")
	}
}

// Slack failures are tried with the dispatcher's backoff, then fail; the
// email of the same run is not sent again meanwhile.
func TestDeliverySlackRetries(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	x.slack.failure = "not_in_channel"
	def := x.define(t, []string{"a@contoso.com"}, true)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	for i := 0; i < reports.MaxSlackAttempts; i++ {
		x.dispatch(t)
		x.due()
	}
	got := x.deliveries(t, run)
	if got["a@contoso.com"].status != "accepted" || got["leadership"].status != "failed" || !strings.Contains(got["leadership"].detail, "not_in_channel") {
		t.Fatalf("%+v", got)
	}
	if status, _ := x.runState(t, run); status != "partial" || len(x.smtp.Received()) != 1 || x.events(t, notify.ReportFailed) != 1 {
		t.Fatalf("run %s, %d emails", status, len(x.smtp.Received()))
	}
}

// The delivery fields of a definition: addresses parsed (no CR or LF) and
// in the allowed domains at save, email on only with recipients, a Slack
// notification channel; the editor's options and Send test to me.
func TestDefinitionDelivery(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	with := func(k string, v any) map[string]any {
		in := x.input("Report", "all")
		in["recipients"], in["email"] = []string{"a@contoso.com"}, true
		in[k] = v
		return in
	}
	for _, c := range []struct {
		in    map[string]any
		field string
	}{
		{with("recipients", []string{"a@contoso.com\r\nBcc: evil@example.com"}), "recipients"},
		{with("recipients", []string{"Ayşe <a@contoso.com>"}), "recipients"},
		{with("recipients", []string{"a@evil.example"}), "recipients"},
		{with("recipients", []string{"a@mail.contoso.com"}), "recipients"},
		{with("recipients", []string{}), "recipients"},
		{with("slack_channel_id", "8c3a7f0e-1c55-4f0a-9a3e-5b1f0c2d3e4f"), "slack_channel_id"},
		{with("name", "Monthly\nBcc: evil@example.com"), "name"},
	} {
		var body struct {
			Fields map[string]string `json:"fields"`
		}
		if code := x.admin.Do("POST", "/api/v1/reports/definitions", c.in, &body); code != 422 || body.Fields[c.field] == "" {
			t.Errorf("%v: %d %v, want a %s error", c.in[c.field], code, body.Fields, c.field)
		}
	}
	in := with("recipients", []string{" CTO@Contoso.com", "cto@contoso.com", "audit@contoso.com.tr"})
	in["slack_channel_id"], in["attach_pdf"] = x.channel, false
	var d reports.DefinitionView
	if code := x.admin.Do("POST", "/api/v1/reports/definitions", in, &d); code != 201 || strings.Join(d.Recipients, ",") != "cto@contoso.com,audit@contoso.com.tr" ||
		!d.Email || d.AttachPDF || d.SlackChannelName != "leadership" {
		t.Fatalf("create: %d %+v", code, d)
	}
	var changed string
	in["email"] = false
	if code := x.admin.Do("PUT", "/api/v1/reports/definitions/"+d.ID.String(), in, &d); code != 200 || d.Email {
		t.Fatalf("update: %d", code)
	}
	if err := x.DB.QueryRow(context.Background(), `SELECT details->>'changed' FROM activity_log WHERE action = 'report.edited'`).Scan(&changed); err != nil ||
		!strings.Contains(changed, "email") {
		t.Fatalf("changed %q %v", changed, err)
	}
	// A notification channel a definition names cannot be deleted.
	// (The notifications API answers 409 for it.)
	if _, err := x.DB.Exec(context.Background(), `DELETE FROM notification_channels WHERE id = $1`, x.channel); err == nil ||
		!strings.Contains(err.Error(), "23503") {
		t.Fatalf("delete a channel in use: %v", err)
	}

	var opts reports.DeliveryOptions
	if code := x.admin.Do("GET", "/api/v1/reports/delivery-options", nil, &opts); code != 200 || !opts.Email.Configured ||
		opts.Email.From != `"Olympos" <olympos@contoso.com>` || len(opts.Email.AllowedDomains) != 2 || len(opts.SlackChannels) != 1 ||
		opts.Me != "admin@contoso.com" {
		t.Fatalf("options %d %+v", code, opts)
	}

	// Send test to me: to the caller only, never the definition's recipients.
	var res reports.SendTestResult
	in["attach_pdf"] = true
	if code := x.admin.Do("POST", "/api/v1/reports/send-test", in, &res); code != 200 || !res.OK || res.Code != 250 || res.To != "admin@contoso.com" {
		t.Fatalf("send test: %d %+v", code, res)
	}
	msgs := x.smtp.Received()
	if len(msgs) != 1 || strings.Join(msgs[0].To, ",") != "admin@contoso.com" {
		t.Fatalf("received %+v", msgs)
	}
	m := parse(t, msgs[0].Data)
	if !strings.HasPrefix(m.subject, "[Test] Olympos · ") || !strings.Contains(m.text, "sent only to you") || len(m.attachments) != 1 {
		t.Fatalf("test email %q %q", m.subject, m.text)
	}
	if n := count(t, x.DB, `SELECT count(*) FROM activity_log WHERE action = 'report.test_sent' AND details->>'to' = 'admin@contoso.com'`); n != 1 {
		t.Fatalf("activity %d", n)
	}
	// A report-admin of team=payments: not over all clusters, and not
	// outside the allowed domains (their address is in them here).
	pay := x.Login(x.Principal("pay", "Member", "report-admin@team=payments"))
	if code, _ := pay.Raw("POST", "/api/v1/reports/send-test", in); code != 403 {
		t.Fatalf("send test outside the scope: %d", code)
	}
	x.r.exec(`UPDATE email_settings SET allowed_domains = '{contoso.com.tr}'`)
	in["recipients"], in["email"] = []string{}, false
	if code, body := x.admin.Raw("POST", "/api/v1/reports/send-test", in); code != 409 || !strings.Contains(body, "contoso.com is not an allowed") {
		t.Fatalf("send test to an address outside the domains: %d %s", code, body)
	}
	if len(x.smtp.Received()) != 1 {
		t.Fatal("sent outside the domains")
	}
}

// Settings › Email: global admins only; the password write-only and
// encrypted; a change emits smtp.config_changed; Send test shows the reply
// code; a server set in the config file is read-only.
func TestEmailSettingsAPI(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	pay := x.Login(x.Principal("pay", "Member", "report-admin@team=payments", "viewer"))
	if code, _ := pay.Raw("GET", "/api/v1/settings/email", nil); code != 403 {
		t.Fatalf("a report-admin reads Settings › Email: %d", code)
	}
	scoped := x.Login(x.Principal("scoped", "Member", "admin@team=payments"))
	if code, _ := scoped.Raw("PUT", "/api/v1/settings/email", map[string]any{"host": "evil.example"}); code != 403 {
		t.Fatalf("a scoped admin writes Settings › Email: %d", code)
	}
	var v map[string]any
	if code := x.admin.Do("GET", "/api/v1/settings/email", nil, &v); code != 200 || v["password_set"] != true || v["source"] != "ui" ||
		v["password"] != nil || len(v["ca"].([]any)) != 1 {
		t.Fatalf("get: %d %v", code, v)
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), smtpPassword) {
		t.Fatal("the password is shown")
	}
	if n := x.events(t, notify.SMTPConfigChanged); n != 1 {
		t.Fatalf("smtp.config_changed %d", n)
	}
	var changed string
	if err := x.DB.QueryRow(context.Background(), `SELECT details->>'changed' FROM activity_log WHERE action = 'smtp.config_changed'`).Scan(&changed); err != nil ||
		!strings.Contains(changed, "password") || strings.Contains(changed, smtpPassword) {
		t.Fatalf("changed %q %v", changed, err)
	}
	put := func(k string, val any) (int, map[string]string) {
		in := map[string]any{"host": x.smtp.Host, "port": x.smtp.Port, "encryption": "starttls", "auth": "password", "username": "olympos",
			"from_name": "Olympos", "from_address": "olympos@contoso.com", "allowed_domains": []string{"contoso.com"}, "ca_pem": x.smtp.CAPEM}
		in[k] = val
		var body struct {
			Fields map[string]string `json:"fields"`
		}
		return x.admin.Do("PUT", "/api/v1/settings/email", in, &body), body.Fields
	}
	for k, bad := range map[string]any{"encryption": "plain", "host": "", "from_address": "olympos@contoso.com\r\nBcc: x@y.z",
		"allowed_domains": []string{"*.contoso.com"}, "ca_pem": "not a certificate", "auth": "cram-md5"} {
		if code, fields := put(k, bad); code != 422 || fields[k] == "" {
			t.Errorf("%s=%v: %d %v", k, bad, code, fields)
		}
	}
	// No password given: the stored one stays (the test still signs in).
	if code, _ := put("allowed_domains", []string{"contoso.com", "contoso.com.tr"}); code != 200 {
		t.Fatalf("save: %d", code)
	}
	var res email.TestResult
	if code := x.admin.Do("POST", "/api/v1/settings/email/test", map[string]string{"to": "it@contoso.com.tr"}, &res); code != 200 || !res.OK || res.Code != 250 {
		t.Fatalf("test: %d %+v", code, res)
	}
	if code, _ := x.admin.Raw("POST", "/api/v1/settings/email/test", map[string]string{"to": "it@example.com"}); code != 422 {
		t.Fatalf("test outside the domains: %d", code)
	}
	if code := x.admin.Do("GET", "/api/v1/settings/email", nil, &v); code != 200 || v["last_test"].(map[string]any)["code"] != float64(250) {
		t.Fatalf("last test %v", v["last_test"])
	}
	if n := count(t, x.DB, `SELECT count(*) FROM activity_log WHERE action = 'smtp.test_sent'`); n != 1 {
		t.Fatalf("activity %d", n)
	}
	// A wrong password: the reply code, no secret.
	x.r.exec(`UPDATE email_settings SET username = 'someone'`)
	if code := x.admin.Do("POST", "/api/v1/settings/email/test", map[string]string{"to": "it@contoso.com"}, &res); code != 200 || res.OK || res.Code != 535 {
		t.Fatalf("test with a wrong user: %d %+v", code, res)
	}
	// Auth none drops the stored password.
	if code, _ := put("auth", "none"); code != 200 || count(t, x.DB, `SELECT count(*) FROM credentials`) != 0 {
		t.Fatalf("auth none: %d", code)
	}

	// Set in the config file: read-only here.
	x.mail.Config = &email.Settings{Host: "smtp.contoso.com", Port: 587, Encryption: "starttls", Auth: "none", FromAddress: "olympos@contoso.com",
		AllowedDomains: []string{"contoso.com"}, MaxAttachmentBytes: 10 << 20, Source: "config"}
	if code, _ := put("host", "other.contoso.com"); code != 409 {
		t.Fatalf("save over the config file: %d", code)
	}
	if code := x.admin.Do("GET", "/api/v1/settings/email", nil, &v); code != 200 || v["source"] != "config" || v["host"] != "smtp.contoso.com" {
		t.Fatalf("get with the config file: %v", v)
	}
}
