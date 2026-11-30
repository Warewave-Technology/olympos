//go:build dev

package reports_test

// The fixes of the v0.6 security review's delivery findings
// (docs/security-review-v0.6.md, findings 1, 4, 5, 6, 12 and 13).

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/email/smtptest"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/reports"
)

// Finding 1: the stored SMTP password is not sent to another server. The
// finding's case (a second server's host, port and CA, saved without the
// password, then Send test) is refused, and so is each field on its own.
// With the password typed again, the change is saved.
func TestEmailPasswordStaysWithServer(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	other := smtptest.Start(t, smtptest.Options{Username: "olympos", Password: smtpPassword})
	base := func() map[string]any {
		return map[string]any{"host": x.smtp.Host, "port": x.smtp.Port, "encryption": "starttls", "auth": "password", "username": "olympos",
			"from_name": "Olympos", "from_address": "olympos@contoso.com", "allowed_domains": []string{"contoso.com"}, "ca_pem": x.smtp.CAPEM}
	}
	put := func(in map[string]any) (int, map[string]string) {
		var body struct {
			Fields map[string]string `json:"fields"`
		}
		return x.admin.Do("PUT", "/api/v1/settings/email", in, &body), body.Fields
	}
	moved := base()
	moved["host"], moved["port"], moved["ca_pem"] = other.Host, other.Port, other.CAPEM
	if code, f := put(moved); code != 422 || !strings.Contains(f["password"], "enter the password again") {
		t.Fatalf("another server without the password: %d %v", code, f)
	}
	var res email.TestResult
	if code := x.admin.Do("POST", "/api/v1/settings/email/test", map[string]string{"to": "it@contoso.com"}, &res); code != 200 || !res.OK {
		t.Fatalf("send test: %d %+v", code, res)
	}
	if other.Sessions() != 0 || len(x.smtp.Received()) != 1 {
		t.Fatalf("the test went to the other server: %d sessions there", other.Sessions())
	}
	for k, v := range map[string]any{"host": "localhost", "port": other.Port, "encryption": "tls", "username": "someone", "ca_pem": other.CAPEM} {
		in := base()
		in[k] = v
		if code, f := put(in); code != 422 || f["password"] == "" {
			t.Errorf("%s changed without the password: %d %v", k, code, f)
		}
	}
	// Unchanged server: the stored password stays.
	if code, f := put(base()); code != 200 {
		t.Fatalf("same server: %d %v", code, f)
	}
	moved["password"] = smtpPassword
	if code, f := put(moved); code != 200 {
		t.Fatalf("another server with the password: %d %v", code, f)
	}
	if code := x.admin.Do("POST", "/api/v1/settings/email/test", map[string]string{"to": "it@contoso.com"}, &res); code != 200 || !res.OK {
		t.Fatalf("send test to the other server: %d %+v", code, res)
	}
	if got := other.Received(); len(got) != 1 || got[0].Auth != "olympos" {
		t.Fatalf("the other server received %+v", got)
	}
	if n := count(t, x.DB, `SELECT count(*) FROM credentials`); n != 1 {
		t.Fatalf("%d credentials: the replaced password is not deleted", n)
	}
}

// Finding 4: the finding's two replies, an RCPT 699 after an accepted
// address and a 550 whose text is 393 × a + üüüü, are stored, so the
// accepted address gets the report once and the run ends with
// report.failed.
func TestDeliveryOddReplies(t *testing.T) {
	long := strings.Repeat("a", 393) + "üüüü"
	x := newDeliveryEnv(t, smtptest.Options{Rcpt: func(a string) (int, string) {
		switch {
		case strings.HasPrefix(a, "b-odd"):
			return 699, "odd"
		case strings.HasPrefix(a, "c-long"):
			return 550, long
		}
		return 250, "2.1.5 ok"
	}})
	def := x.define(t, []string{"a-ok@contoso.com", "b-odd@contoso.com", "c-long@contoso.com"}, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	for i := 0; i < 3; i++ {
		x.dispatch(t)
		x.due()
	}
	got := x.deliveries(t, run)
	if d := got["a-ok@contoso.com"]; d.status != "accepted" || d.code != 250 {
		t.Errorf("ok: %+v", d)
	}
	if d := got["b-odd@contoso.com"]; d.status != "failed" || d.code != 0 || d.detail != "699 odd" {
		t.Errorf("699: %+v", d)
	}
	if d := got["c-long@contoso.com"]; d.status != "failed" || d.code != 550 || !utf8.ValidString(d.detail) || !strings.Contains(d.detail, "üüüü") {
		t.Errorf("550: %+v", d)
	}
	if n := len(x.smtp.Received()); n != 1 {
		t.Fatalf("the accepted address got %d copies", n)
	}
	if status, delivery := x.runState(t, run); status != "partial" || delivery != "done" || x.events(t, notify.ReportFailed) != 1 {
		t.Fatalf("run %s %s, report.failed %d", status, delivery, x.events(t, notify.ReportFailed))
	}
}

// refuseAccepted makes the database refuse to record an accepted address,
// as it refused the finding's replies: whatever the cause, a result that
// cannot be stored must not send the report again and again.
func refuseAccepted(x *deliveryEnv) {
	x.r.exec(`CREATE FUNCTION test_refuse_accepted() RETURNS trigger AS $$
		BEGIN IF NEW.status = 'accepted' THEN RAISE EXCEPTION 'refused by the test'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`)
	x.r.exec(`CREATE TRIGGER test_refuse_accepted BEFORE UPDATE ON report_deliveries FOR EACH ROW EXECUTE FUNCTION test_refuse_accepted()`)
}

// Finding 4: a recipient whose result is never stored is sent to at most
// four times (each try counted before it is sent), then fails without
// being sent to again, and the run ends with report.failed.
func TestDeliveryResultNotStored(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	def := x.define(t, []string{"a@contoso.com"}, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	refuseAccepted(x)
	for i := 0; i < 6; i++ {
		x.dispatch(t)
		x.due()
	}
	if n := len(x.smtp.Received()); n != 4 {
		t.Fatalf("%d copies, want 4", n)
	}
	if d := x.deliveries(t, run)["a@contoso.com"]; d.status != "failed" || d.attempts != 4 || !strings.Contains(d.detail, "no result was recorded after 4 tries") {
		t.Fatalf("%+v", d)
	}
	if status, _ := x.runState(t, run); status != "failed" || x.events(t, notify.ReportFailed) != 1 {
		t.Fatalf("run %s, report.failed %d", status, x.events(t, notify.ReportFailed))
	}
	if n := count(t, x.DB, `SELECT count(*) FROM outbox WHERE event_type = 'report.delivery' AND delivered_at IS NULL`); n != 0 {
		t.Fatalf("%d delivery events still open", n)
	}
}

// Finding 4: the outbox handler's attempts are limited too. On the last
// one, what is still pending fails and the run ends with report.failed.
func TestDeliveryHandlerAttemptLimit(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{})
	x.disp.MaxHandlerAttempts = 2
	def := x.define(t, []string{"a@contoso.com"}, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	refuseAccepted(x)
	for i := 0; i < 3; i++ {
		x.dispatch(t)
		x.due()
	}
	if n := len(x.smtp.Received()); n != 2 {
		t.Fatalf("%d copies, want 2", n)
	}
	if d := x.deliveries(t, run)["a@contoso.com"]; d.status != "failed" || !strings.HasPrefix(d.detail, "not delivered: ") {
		t.Fatalf("%+v", d)
	}
	var outcome, lastErr string
	if err := x.DB.QueryRow(context.Background(), `SELECT outcome, last_error FROM outbox WHERE event_type = 'report.delivery'`).Scan(&outcome, &lastErr); err != nil ||
		outcome != "failed" {
		t.Fatalf("outbox %q %q %v", outcome, lastErr, err)
	}
	if status, _ := x.runState(t, run); status != "failed" || x.events(t, notify.ReportFailed) != 1 {
		t.Fatalf("run %s, report.failed %d", status, x.events(t, notify.ReportFailed))
	}
}

// alertSink records the alerts a dispatcher sends.
type alertSink struct {
	mu   sync.Mutex
	keys []string
}

func (s *alertSink) Send(_ context.Context, _ notify.Channel, m notify.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, m.Key)
	return nil
}

func (s *alertSink) has(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k == key {
			return true
		}
	}
	return false
}

// Finding 5: while a report's SMTP transaction is slow, no transaction
// holds the run or its outbox event, an alert is delivered at once, and
// another replica does not take the delivery. The report is then sent
// once, and nothing sends it again.
func TestDeliveryOutsideTransaction(t *testing.T) {
	entered, block := make(chan struct{}, 1), make(chan struct{})
	var unblock sync.Once
	release := func() { unblock.Do(func() { close(block) }) }
	x := newDeliveryEnv(t, smtptest.Options{Rcpt: func(string) (int, string) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-block
		return 250, "2.1.5 ok"
	}})
	t.Cleanup(release)
	def := x.define(t, []string{"a@contoso.com"}, false)
	x.tick(t, "2026-12-01T08:00:00Z")
	run := runs(t, x.DB, def)[0].id
	ctx := context.Background()
	x.r.exec(`INSERT INTO notification_routes (event_type, channel_id) VALUES ('backup.failed', $1)`, x.channel)
	if err := notify.Emit(ctx, x.DB, notify.Event{Type: notify.BackupFailed, Key: "k-alert", Title: "orders-pg backup failed"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := x.disp.HandleDue(ctx)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("no RCPT TO within 10s")
	}
	tx, err := x.DB.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`SELECT 1 FROM report_runs WHERE id = $1 FOR UPDATE NOWAIT`,
		`SELECT 1 FROM outbox WHERE event_type = 'report.delivery' AND payload->>'run_id' = $1::text FOR UPDATE NOWAIT`,
		`SELECT 1 FROM report_deliveries WHERE run_id = $1 FOR UPDATE NOWAIT`} {
		if _, err := tx.Exec(ctx, q, run); err != nil {
			t.Errorf("locked during the SMTP transaction: %s: %v", q, err)
			break
		}
	}
	_ = tx.Rollback(ctx)
	sink := &alertSink{}
	other := &notify.Dispatcher{DB: x.DB, Handlers: x.disp.Handlers, Sinks: map[string]notify.Sink{"slack": sink}, Log: x.Log}
	if _, err := other.DispatchOnce(ctx); err != nil || !sink.has("k-alert") {
		t.Errorf("the alert waited for the report: %v", err)
	}
	if n, err := other.HandleDue(ctx); err != nil || n != 0 {
		t.Errorf("another replica took the delivery: %d %v", n, err)
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the delivery did not end within 30s")
	}
	if status, delivery := x.runState(t, run); status != "sent" || delivery != "done" {
		t.Fatalf("run %s %s", status, delivery)
	}
	x.due()
	x.dispatch(t)
	if n := len(x.smtp.Received()); n != 1 || x.events(t, notify.ReportSent) != 1 {
		t.Fatalf("%d copies, report.sent %d", n, x.events(t, notify.ReportSent))
	}
}

// Findings 6, 12 and 13 through the API: the local-user picker, the
// recipients' relaying forms, format characters in names, Send test to
// me's reply, and the Slack channels an admin allows to carry reports.
func TestDeliveryReviewAPI(t *testing.T) {
	x := newDeliveryEnv(t, smtptest.Options{}, func(a *reports.API) { a.Issuer = authz.IssuerLocal })
	pay := x.Login(x.Principal("pay", "Member", "report-admin@team=payments"))
	shared := x.r.id(`INSERT INTO notification_channels (kind, name, slack_channel_id) VALUES ('slack', 'partner-shared', 'C0PARTNER1') RETURNING id::text`)

	// 12: no relaying form in a recipient, no format character in a name.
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
		{with("recipients", []string{"user%evil.com@contoso.com"}), "recipients"},
		{with("recipients", []string{"a!evil.com!b@contoso.com"}), "recipients"},
		{with("name", "Monthly ‮yrammus"), "name"},
		{with("name", "Monthly summary"), "name"},
		{with("name", "Monthly​summary"), "name"},
		{with("process_owner", "Platform team"), "process_owner"},
		// 13: a channel no admin allowed to carry reports.
		{with("slack_channel_id", shared), "slack_channel_id"},
	} {
		var body struct {
			Fields map[string]string `json:"fields"`
		}
		if code := x.admin.Do("POST", "/api/v1/reports/definitions", c.in, &body); code != 422 || body.Fields[c.field] == "" {
			t.Errorf("%q: %d %v, want a %s error", c.in[c.field], code, body.Fields, c.field)
		}
	}

	// 13: the editor offers only the allowed channels; only an admin
	// allows one, or moves one that carries reports.
	var opts reports.DeliveryOptions
	if code := pay.Do("GET", "/api/v1/reports/delivery-options", nil, &opts); code != 200 || len(opts.SlackChannels) != 1 || opts.SlackChannels[0].Name != "leadership" {
		t.Fatalf("options %d %+v", code, opts.SlackChannels)
	}
	op := x.Login(x.Principal("op", "Member", "operator"))
	for _, body := range []map[string]any{{"reports": true}, {"slack_channel_id": "C0ELSEWHERE"}} {
		id := shared
		if body["slack_channel_id"] != nil {
			id = x.channel
		}
		if code, _ := op.Raw("PATCH", "/api/v1/notifications/channels/"+id, body); code != 403 {
			t.Errorf("an operator: %v: %d", body, code)
		}
	}
	if code, _ := op.Raw("POST", "/api/v1/notifications/channels", map[string]any{"name": "#new", "slack_channel_id": "C0NEWCHAN1", "reports": true}); code != 403 {
		t.Errorf("an operator creates a channel that carries reports: %d", code)
	}
	if code, _ := op.Raw("PATCH", "/api/v1/notifications/channels/"+shared, map[string]any{"name": "#partner"}); code != 200 {
		t.Errorf("an operator renames a channel: %d", code)
	}
	var ch notify.ChannelView
	if code := x.admin.Do("PATCH", "/api/v1/notifications/channels/"+shared, map[string]any{"reports": true}, &ch); code != 200 || !ch.Reports {
		t.Fatalf("an admin allows a channel: %d %+v", code, ch)
	}
	if n := count(t, x.DB, `SELECT count(*) FROM activity_log WHERE action = 'notification.channel.updated' AND details->'reports'->>'to' = 'true'`); n != 1 {
		t.Fatalf("activity %d", n)
	}
	if code := pay.Do("GET", "/api/v1/reports/delivery-options", nil, &opts); code != 200 || len(opts.SlackChannels) != 2 {
		t.Fatalf("options after allowing %d %+v", code, opts.SlackChannels)
	}

	// 13: checked again before the post. An admin takes the mark back after
	// the definition was saved: nothing is posted.
	def := x.define(t, []string{"a@contoso.com"}, true)
	if code := x.admin.Do("PATCH", "/api/v1/notifications/channels/"+x.channel, map[string]any{"reports": false}, &ch); code != 200 || ch.Reports {
		t.Fatalf("an admin takes the mark back: %d", code)
	}
	x.tick(t, "2026-12-01T08:00:00Z")
	x.dispatch(t)
	run := runs(t, x.DB, def)[0].id
	if d := x.deliveries(t, run)["leadership"]; d.status != "failed" || !strings.Contains(d.detail, "may no longer carry reports") || len(x.slack.Posts()) != 0 {
		t.Fatalf("slack %+v, %d posts", d, len(x.slack.Posts()))
	}

	// 6: local users are listed to a report-admin over all only (local
	// mode).
	lp := x.LocalPrincipal("ayse")
	x.r.exec(`INSERT INTO local_users (principal_id, username, display_name, email, status) VALUES ($1, 'ayse', 'Ayşe Yılmaz', 'ayse@contoso.com', 'active')`, lp.ID)
	if code := x.admin.Do("GET", "/api/v1/reports/delivery-options", nil, &opts); code != 200 || len(opts.LocalUsers) != 1 || opts.LocalUsers[0].Email != "ayse@contoso.com" {
		t.Fatalf("admin options %d %+v", code, opts.LocalUsers)
	}
	if code := pay.Do("GET", "/api/v1/reports/delivery-options", nil, &opts); code != 200 || len(opts.LocalUsers) != 0 {
		t.Fatalf("a scoped report-admin lists local users: %d %+v", code, opts.LocalUsers)
	}
	// The picker takes an exact address instead.
	in := x.input("Payments monthly", "team=payments")
	in["recipients"], in["email"] = []string{"ayse@contoso.com"}, true
	if code, body := pay.Raw("POST", "/api/v1/reports/definitions", in); code != 201 {
		t.Fatalf("an exact address: %d %s", code, body)
	}

	// 12: Send test to me gives a report-admin the code and a generic text;
	// an admin the mail server's own text.
	var res reports.SendTestResult
	if code := pay.Do("POST", "/api/v1/reports/send-test", in, &res); code != 200 || !res.OK || res.Code != 250 || res.Reply != "accepted by the mail server" {
		t.Fatalf("report-admin: %d %+v", code, res)
	}
	in["scope_selector"] = "all"
	if code := x.admin.Do("POST", "/api/v1/reports/send-test", in, &res); code != 200 || !res.OK || res.Reply == "" || res.Reply == "accepted by the mail server" {
		t.Fatalf("admin: %d %+v", code, res)
	}
}
