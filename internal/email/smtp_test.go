//go:build dev

package email_test

import (
	"context"
	"errors"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/email/smtptest"
	"github.com/Warewave-Technology/olympos/internal/secrets"
)

// settings for a test server: the file's form, so that the password is a
// Key Vault reference (the stored form needs a database: see api_test.go).
func settings(t *testing.T, srv *smtptest.Server, enc string, user string) (*email.Service, *email.Settings) {
	t.Helper()
	kv := &secrets.LocalKeyVault{Dir: t.TempDir()}
	var c config.Email
	c.SMTP.Host, c.SMTP.Port, c.SMTP.Encryption, c.SMTP.From = srv.Host, srv.Port, enc, "Olympos <olympos@contoso.com>"
	c.AllowedDomains = []string{"contoso.com"}
	if user != "" {
		c.SMTP.Username, c.SMTP.PasswordRef = user, "kv://test/smtp-password"
		if err := kv.SetSecret(context.Background(), "test", "smtp-password", []byte("s3cret-canary\n")); err != nil {
			t.Fatal(err)
		}
	}
	st, err := email.FromConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	return &email.Service{KV: kv, Config: st, RootCAs: srv.CAPool, HelloName: "olympos.test"}, st
}

func message(to ...string) *email.Message {
	return &email.Message{To: to, Subject: "Olympos · November 2026 Exec — all on track", Text: "Hello\nworld",
		HTML: "<p>Hello</p>", MessageID: "run-1", Attachments: []email.Attachment{{Name: "r.pdf", ContentType: "application/pdf", Data: []byte("%PDF-1.7 test")}}}
}

func TestSTARTTLSSendsWithSignIn(t *testing.T) {
	for _, mech := range []string{"PLAIN LOGIN", "LOGIN"} {
		srv := smtptest.Start(t, smtptest.Options{Username: "olympos", Password: "s3cret-canary", Mechanisms: mech})
		svc, st := settings(t, srv, "starttls", "olympos")
		out, err := svc.Send(context.Background(), nil, st, message("a@contoso.com", "b@contoso.com"))
		if err != nil {
			t.Fatal(mech, err)
		}
		for _, o := range out {
			if !o.Reply.Accepted() || o.Reply.Code != 250 || !strings.Contains(o.Reply.Text, "queued") {
				t.Fatalf("%s: %+v", mech, out)
			}
		}
		got := srv.Received()
		if len(got) != 1 || !got[0].TLS || got[0].Auth != "olympos" || len(got[0].To) != 2 || got[0].From != "olympos@contoso.com" {
			t.Fatalf("%s: received %+v", mech, got)
		}
		checkMIME(t, got[0].Data)
	}
}

// The message: From, To, the encoded subject, a text and an HTML part and
// the PDF.
func checkMIME(t *testing.T, data []byte) {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	subj, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil || subj != "Olympos · November 2026 Exec — all on track" {
		t.Fatalf("subject %q %v", subj, err)
	}
	if m.Header.Get("From") != `"Olympos" <olympos@contoso.com>` || m.Header.Get("Auto-Submitted") != "auto-generated" ||
		!strings.HasSuffix(m.Header.Get("Message-ID"), "@contoso.com>") {
		t.Fatalf("headers %v", m.Header)
	}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	r := multipart.NewReader(m.Body, params["boundary"])
	var types []string
	for {
		p, err := r.NextPart()
		if err != nil {
			break
		}
		types = append(types, p.Header.Get("Content-Type"))
	}
	if len(types) != 2 || !strings.HasPrefix(types[0], "multipart/alternative") || !strings.HasPrefix(types[1], "application/pdf") {
		t.Fatalf("parts %v", types)
	}
}

func TestImplicitTLSAndPrivateCA(t *testing.T) {
	srv := smtptest.Start(t, smtptest.Options{Mode: smtptest.Implicit})
	svc, st := settings(t, srv, "tls", "")
	// The private CA of the settings, not the client's roots.
	svc.RootCAs = nil
	st.CAPEM = srv.CAPEM
	out, err := svc.Send(context.Background(), nil, st, message("a@contoso.com"))
	if err != nil || len(out) != 1 || !out[0].Reply.Accepted() {
		t.Fatalf("%+v %v", out, err)
	}
}

// A server without STARTTLS is refused before anything is sent: plain
// SMTP is never used, and it is not tried again.
func TestSTARTTLSRequired(t *testing.T) {
	srv := smtptest.Start(t, smtptest.Options{Mode: smtptest.Plain})
	svc, st := settings(t, srv, "starttls", "")
	_, err := svc.Send(context.Background(), nil, st, message("a@contoso.com"))
	var e *email.Error
	if !errors.As(err, &e) || e.Temporary || !errors.Is(err, email.ErrNoSTARTTLS) {
		t.Fatalf("%v", err)
	}
	if len(srv.Received()) != 0 {
		t.Fatal("sent in plain text")
	}
}

// A certificate that does not verify is refused (there is no skip), and
// not tried again; neither is a password sent.
func TestBadCertificateRefused(t *testing.T) {
	for _, enc := range []string{"starttls", "tls"} {
		mode := smtptest.STARTTLS
		if enc == "tls" {
			mode = smtptest.Implicit
		}
		srv := smtptest.Start(t, smtptest.Options{Mode: mode, UntrustedCert: true, Username: "olympos", Password: "s3cret-canary"})
		svc, st := settings(t, srv, enc, "olympos")
		_, err := svc.Send(context.Background(), nil, st, message("a@contoso.com"))
		var e *email.Error
		if !errors.As(err, &e) || e.Temporary || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("%s: %v", enc, err)
		}
		// The wrong name: the right CA, a host the certificate is not for.
		srv2 := smtptest.Start(t, smtptest.Options{Mode: mode})
		svc2, st2 := settings(t, srv2, enc, "")
		st2.Host = "localhost.invalid"
		svc2.RootCAs = srv2.CAPool
		if _, err := svc2.Send(context.Background(), nil, st2, message("a@contoso.com")); err == nil {
			t.Fatalf("%s: a host name the certificate does not name was accepted", enc)
		}
	}
}

// Per recipient: a 4xx is temporary, a 5xx permanent; the others still get
// the message, in the same transaction.
func TestRecipientReplies(t *testing.T) {
	srv := smtptest.Start(t, smtptest.Options{Rcpt: func(a string) (int, string) {
		switch {
		case strings.HasPrefix(a, "later"):
			return 451, "4.7.1 try again later"
		case strings.HasPrefix(a, "nobody"):
			return 550, "5.1.1 no such user"
		}
		return 250, "2.1.5 ok"
	}})
	svc, st := settings(t, srv, "starttls", "")
	out, err := svc.Send(context.Background(), nil, st, message("ok@contoso.com", "later@contoso.com", "nobody@contoso.com"))
	if err != nil {
		t.Fatal(err)
	}
	if !out[0].Reply.Accepted() || !out[1].Reply.Temporary() || out[1].Reply.Code != 451 || out[2].Reply.Code != 550 || out[2].Reply.Temporary() {
		t.Fatalf("%+v", out)
	}
	if got := srv.Received(); len(got) != 1 || len(got[0].To) != 1 || got[0].To[0] != "ok@contoso.com" {
		t.Fatalf("received %+v", got)
	}
	// DATA refused: every recipient its RCPT accepted gets that reply.
	srv2 := smtptest.Start(t, smtptest.Options{Data: func([]byte) (int, string) { return 552, "5.3.4 message too big" }})
	svc2, st2 := settings(t, srv2, "starttls", "")
	out, err = svc2.Send(context.Background(), nil, st2, message("a@contoso.com", "b@contoso.com"))
	if err != nil || out[0].Reply.Code != 552 || out[1].Reply.Code != 552 {
		t.Fatalf("%+v %v", out, err)
	}
}

// Replies a database would refuse are kept in a form it accepts (security
// review v0.6, finding 4): a code outside 200 to 599 is 0, with its digits
// kept in the text, and the text is valid UTF-8, without control
// characters, cut at a character boundary.
func TestOddReplies(t *testing.T) {
	long := strings.Repeat("a", 393) + "üüüü"
	srv := smtptest.Start(t, smtptest.Options{Rcpt: func(a string) (int, string) {
		switch {
		case strings.HasPrefix(a, "odd"):
			return 699, "odd"
		case strings.HasPrefix(a, "long"):
			return 550, long
		case strings.HasPrefix(a, "bytes"):
			return 550, "5.1.1 bad \xff\xfe text \x00 here"
		}
		return 250, "2.1.5 ok"
	}})
	svc, st := settings(t, srv, "starttls", "")
	out, err := svc.Send(context.Background(), nil, st, message("ok@contoso.com", "odd@contoso.com", "long@contoso.com", "bytes@contoso.com"))
	if err != nil {
		t.Fatal(err)
	}
	if !out[0].Reply.Accepted() {
		t.Fatalf("ok: %+v", out[0])
	}
	if r := out[1].Reply; r.Code != 0 || r.Text != "699 odd" || r.Accepted() || r.Temporary() || r.String() != "699 odd" {
		t.Fatalf("699: %+v", r)
	}
	for _, o := range out[2:] {
		if !utf8.ValidString(o.Reply.Text) || utf8.RuneCountInString(o.Reply.Text) > 400 || strings.ContainsAny(o.Reply.Text, "\x00\r\n") ||
			o.Reply.Code != 550 {
			t.Errorf("%s: %+v", o.Address, o.Reply)
		}
	}
	// 397 characters, 401 bytes: kept whole, where a cut at 400 bytes made
	// invalid UTF-8.
	if r := out[2].Reply.Text; r != long {
		t.Errorf("long %q", r)
	}
	if r := out[3].Reply.Text; r != "5.1.1 bad  text   here" {
		t.Errorf("bytes %q", r)
	}
}

func TestSignInRefused(t *testing.T) {
	srv := smtptest.Start(t, smtptest.Options{Username: "olympos", Password: "another"})
	svc, st := settings(t, srv, "starttls", "olympos")
	_, err := svc.Send(context.Background(), nil, st, message("a@contoso.com"))
	var e *email.Error
	if !errors.As(err, &e) || e.Temporary || e.Reply.Code != 535 {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "s3cret-canary") {
		t.Fatal("the password is in the error")
	}
}

// CR or LF in a recipient or the subject is refused before a connection
// is made (header injection).
func TestHeaderInjectionRefused(t *testing.T) {
	srv := smtptest.Start(t, smtptest.Options{})
	svc, st := settings(t, srv, "starttls", "")
	for _, m := range []*email.Message{
		{To: []string{"a@contoso.com"}, Subject: "Hi\r\nBcc: evil@example.com", Text: "x"},
		{To: []string{"a@contoso.com\r\nBcc: evil@example.com"}, Subject: "Hi", Text: "x"},
		{To: []string{"a@contoso.com\n"}, Subject: "Hi", Text: "x"},
	} {
		if _, err := svc.Send(context.Background(), nil, st, m); err == nil {
			t.Fatalf("sent %+v", m)
		}
	}
	if srv.Sessions() != 0 {
		t.Fatalf("%d connections", srv.Sessions())
	}
	for _, bad := range []string{"a@contoso.com\r\nBcc: x@y.z", "A <a@contoso.com>", "a@contoso.com, b@contoso.com", "ä@contoso.com",
		"a@contoso", "@contoso.com", "a b@contoso.com", "a@contoso.com\n"} {
		if _, err := email.ParseAddress(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if a, err := email.ParseAddress(" Ayse.Yilmaz@Contoso.COM "); err != nil || a != "ayse.yilmaz@contoso.com" {
		t.Fatalf("%q %v", a, err)
	}
}

// Exact domain match: a subdomain must be listed itself.
func TestDomainAllowlist(t *testing.T) {
	domains := []string{"contoso.com", "contoso.com.tr"}
	for addr, ok := range map[string]bool{"a@contoso.com": true, "a@CONTOSO.com.tr": true, "a@mail.contoso.com": false,
		"a@contoso.co": false, "a@evilcontoso.com": false, "a@contoso.com.evil.io": false} {
		if _, err := email.CheckRecipient(addr, domains); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// The old relaying forms: only the domain after the last @ receives.
	for _, addr := range []string{"user%evil.com@contoso.com", "a!evil.com!b@contoso.com", "@relay.evil.com:a@contoso.com",
		`"a@evil.com"@contoso.com`, `"a:b"@contoso.com`} {
		if _, err := email.CheckRecipient(addr, domains); err == nil {
			t.Errorf("%s accepted", addr)
		}
	}
	if _, err := email.CheckRecipient("a@contoso.com", nil); err == nil {
		t.Error("no domains allowed anything")
	}
	if _, err := email.NormalizeDomains([]string{"*.contoso.com"}); err == nil {
		t.Error("a wildcard was accepted")
	}
}

func TestFromConfig(t *testing.T) {
	var c config.Email
	if st, err := email.FromConfig(c); st != nil || err != nil {
		t.Fatalf("%v %v", st, err)
	}
	c.AllowedDomains = []string{"contoso.com"}
	if _, err := email.FromConfig(c); err == nil {
		t.Fatal("domains without a host")
	}
	c.SMTP.Host, c.SMTP.From, c.SMTP.Encryption = "smtp.contoso.com", "olympos@contoso.com", "plain"
	if _, err := email.FromConfig(c); err == nil || !strings.Contains(err.Error(), "email.smtp.encryption") {
		t.Fatalf("%v", err)
	}
	c.SMTP.Encryption = ""
	st, err := email.FromConfig(c)
	if err != nil || st.Port != 587 || st.Encryption != "starttls" || st.Auth != "none" || st.MaxAttachmentBytes != 10<<20 || st.Source != "config" {
		t.Fatalf("%+v %v", st, err)
	}
	c.SMTP.Username = "olympos"
	if _, err := email.FromConfig(c); err == nil || !strings.Contains(err.Error(), "passwordRef") {
		t.Fatalf("%v", err)
	}
}
