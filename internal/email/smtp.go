package email

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Reply is an SMTP server's answer: its code and text.
type Reply struct {
	Code int    `json:"code"`
	Text string `json:"text"`
}

func (r Reply) String() string {
	if r.Code == 0 {
		return r.Text
	}
	return strings.TrimSpace(strconv.Itoa(r.Code) + " " + r.Text)
}

// Accepted: a 2xx.
func (r Reply) Accepted() bool { return r.Code >= 200 && r.Code < 300 }

// Temporary: a 4xx, tried again later.
func (r Reply) Temporary() bool { return r.Code >= 400 && r.Code < 500 }

// Outcome is one recipient's result: Reply is the answer to its RCPT TO,
// or to the DATA when the RCPT was accepted. A recipient is accepted by the
// mail server when Reply is 2xx; that is not a delivery to the mailbox.
type Outcome struct {
	Address string
	Reply   Reply
}

// Error is a failure of the whole transaction, before any recipient was
// answered or with all of them (the connection, TLS, sign-in, MAIL FROM).
// Temporary failures are tried again; the others are not.
type Error struct {
	Reply     Reply // the server's answer, Code 0 when there was none
	Temporary bool
	Err       error
}

func (e *Error) Error() string {
	if e.Reply.Code != 0 {
		return fmt.Sprintf("%v: %s", e.Err, e.Reply)
	}
	return e.Err.Error()
}
func (e *Error) Unwrap() error { return e.Err }

// ErrNoSTARTTLS: the server does not offer STARTTLS. Olympos never sends in
// plain text, so it refuses the server.
var ErrNoSTARTTLS = errors.New("the mail server does not offer STARTTLS; plain SMTP is not used")

// TLSConfig is the client TLS configuration: the system CAs (RootCAs in
// tests) plus the private CA, the host as the name, TLS 1.2 at least. There
// is no way to skip the verification.
func (s *Service) TLSConfig(st *Settings) (*tls.Config, error) {
	var pool *x509.CertPool
	if s.RootCAs != nil {
		pool = s.RootCAs.Clone()
	} else {
		var err error
		if pool, err = x509.SystemCertPool(); err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
	}
	if st.CAPEM != "" {
		certs, err := ParseCA(st.CAPEM)
		if err != nil {
			return nil, fmt.Errorf("private CA: %w", err)
		}
		for _, c := range certs {
			pool.AddCert(c)
		}
	}
	return &tls.Config{ServerName: st.Host, RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}

func (s *Service) helloName() string {
	if s.HelloName != "" {
		return s.HelloName
	}
	if h, err := os.Hostname(); err == nil && h != "" && !strings.ContainsAny(h, " \r\n") {
		return h
	}
	return "localhost"
}

// Send sends m in one SMTP transaction, one RCPT TO per recipient, and
// returns each recipient's outcome. An *Error is a failure of the whole
// transaction (no outcome then). q reads the stored password.
func (s *Service) Send(ctx context.Context, q store.Querier, st *Settings, m *Message) ([]Outcome, error) {
	data, err := Build(st, m)
	if err != nil {
		return nil, &Error{Err: err}
	}
	var password []byte
	if st.Auth == AuthPassword {
		if password, err = s.password(ctx, q, st); err != nil {
			return nil, &Error{Temporary: true, Err: err}
		}
		defer secrets.Zero(password)
	}
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tc, err := s.TLSConfig(st)
	if err != nil {
		return nil, &Error{Err: err}
	}
	c, err := s.connect(ctx, st, tc)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if st.Auth == AuthPassword {
		if err := s.signIn(c, st, password); err != nil {
			return nil, err
		}
	}
	if err := c.Mail(st.FromAddress); err != nil {
		return nil, replyError("MAIL FROM", err)
	}
	out := make([]Outcome, len(m.To))
	var accepted []int
	for i, to := range m.To {
		out[i] = Outcome{Address: to}
		r, err := cmd(c.Text, 25, "RCPT TO:<%s>", to)
		if err != nil && !answered(err) {
			return nil, &Error{Temporary: true, Err: fmt.Errorf("RCPT TO: %w", err)}
		}
		out[i].Reply = r
		if r.Accepted() {
			accepted = append(accepted, i)
		}
	}
	if len(accepted) == 0 {
		_ = c.Quit()
		return out, nil
	}
	r, err := cmd(c.Text, 354, "DATA")
	if err == nil {
		w := c.Text.DotWriter()
		if _, err = w.Write(data); err == nil {
			err = w.Close()
		}
		if err != nil {
			return nil, &Error{Temporary: true, Err: fmt.Errorf("DATA: %w", err)}
		}
		r, err = readReply(c.Text, 250)
	}
	if err != nil && !answered(err) {
		return nil, &Error{Temporary: true, Err: fmt.Errorf("DATA: %w", err)}
	}
	for _, i := range accepted {
		out[i].Reply = r
	}
	_ = c.Quit()
	return out, nil
}

// connect opens the connection and secures it: implicit TLS, or STARTTLS
// when the server offers it (else ErrNoSTARTTLS). A certificate that does
// not verify is not tried again.
func (s *Service) connect(ctx context.Context, st *Settings, tc *tls.Config) (*smtp.Client, error) {
	addr := net.JoinHostPort(st.Host, strconv.Itoa(st.Port))
	d := &net.Dialer{Timeout: 30 * time.Second}
	var conn net.Conn
	var err error
	if st.Encryption == EncryptionTLS {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tc}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, connError(err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, st.Host)
	if err != nil {
		conn.Close()
		return nil, replyError("greeting", err)
	}
	if err := c.Hello(s.helloName()); err != nil {
		c.Close()
		return nil, replyError("EHLO", err)
	}
	if st.Encryption == EncryptionSTARTTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			c.Close()
			return nil, &Error{Err: ErrNoSTARTTLS}
		}
		if err := c.StartTLS(tc); err != nil {
			c.Close()
			var te *textproto.Error
			if errors.As(err, &te) {
				return nil, replyError("STARTTLS", err)
			}
			return nil, connError(err)
		}
	}
	return c, nil
}

// signIn authenticates with PLAIN, or LOGIN when the server offers only
// that, over the secured connection.
func (s *Service) signIn(c *smtp.Client, st *Settings, password []byte) error {
	ok, mechs := c.Extension("AUTH")
	if !ok {
		return &Error{Err: errors.New("the mail server offers no sign-in (AUTH); use authentication none for a relay")}
	}
	var a smtp.Auth
	switch fields := strings.Fields(strings.ToUpper(mechs)); {
	case contains(fields, "PLAIN"):
		a = smtp.PlainAuth("", st.Username, string(password), st.Host)
	case contains(fields, "LOGIN"):
		a = &loginAuth{user: st.Username, pass: string(password)}
	default:
		return &Error{Err: fmt.Errorf("the mail server offers neither PLAIN nor LOGIN sign-in (it offers %s)", clip(mechs, 80))}
	}
	if err := c.Auth(a); err != nil {
		return replyError("sign-in", err)
	}
	return nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// loginAuth is the LOGIN mechanism, used only over TLS (connect secures
// the connection first).
type loginAuth struct{ user, pass string }

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errors.New("LOGIN sign-in only over TLS")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(fromServer))) {
	case "username:":
		return []byte(a.user), nil
	case "password:":
		return []byte(a.pass), nil
	}
	return nil, errors.New("unexpected LOGIN prompt")
}

// cmd sends a command and reads the reply.
func cmd(t *textproto.Conn, expect int, format string, args ...any) (Reply, error) {
	id, err := t.Cmd(format, args...)
	if err != nil {
		return Reply{}, err
	}
	t.StartResponse(id)
	defer t.EndResponse(id)
	return readReply(t, expect)
}

func readReply(t *textproto.Conn, expect int) (Reply, error) {
	code, msg, err := t.ReadResponse(expect)
	var te *textproto.Error
	if errors.As(err, &te) {
		return newReply(te.Code, te.Msg), err
	}
	if err != nil {
		return Reply{}, err
	}
	return newReply(code, msg), nil
}

// answered: err is the server's answer (a reply code other than the one
// expected), not a broken connection.
func answered(err error) bool {
	var te *textproto.Error
	return errors.As(err, &te)
}

// newReply is a server's answer as Olympos keeps it: the text clipped, and
// a code outside 200 to 599 (which no SMTP server should send) as 0, its
// digits kept at the start of the text. Such a reply is neither accepted
// nor temporary: it fails the recipient.
func newReply(code int, msg string) Reply {
	if code < 200 || code > 599 {
		return Reply{Text: clip(strconv.Itoa(code)+" "+msg, 400)}
	}
	return Reply{Code: code, Text: clip(msg, 400)}
}

// replyError is an *Error for a step the server answered: temporary on a
// 4xx; a step with no answer (the connection broke) is temporary too.
func replyError(step string, err error) *Error {
	var te *textproto.Error
	if errors.As(err, &te) {
		r := newReply(te.Code, te.Msg)
		return &Error{Reply: r, Temporary: r.Temporary(), Err: fmt.Errorf("%s refused", step)}
	}
	return connError(fmt.Errorf("%s: %w", step, err))
}

// connError: a connection that fails is tried again; a certificate that
// does not verify, or a TLS handshake the server refuses, is not.
func connError(err error) *Error {
	var (
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
		verify   *tls.CertificateVerificationError
		alert    tls.AlertError
		header   tls.RecordHeaderError
	)
	switch {
	case errors.As(err, &verify), errors.As(err, &unknown), errors.As(err, &hostname), errors.As(err, &invalid):
		return &Error{Err: fmt.Errorf("the mail server's certificate does not verify: %w", err)}
	case errors.As(err, &alert), errors.As(err, &header):
		return &Error{Err: fmt.Errorf("TLS with the mail server failed: %w", err)}
	}
	return &Error{Temporary: true, Err: err}
}

// clip makes a server's text safe to keep and show: invalid UTF-8 is
// dropped, line breaks and other control characters (NUL included, which
// PostgreSQL refuses in text) become spaces, and it is cut to at most n
// characters at a character boundary, the last one "…" when it is cut.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}
