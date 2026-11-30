package email

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
)

// Message is one email: a plain-text body and its HTML alternative, and
// attachments.
type Message struct {
	// To are the recipients (bare addresses); each gets one RCPT TO.
	To      []string
	Subject string
	Text    string
	HTML    string
	// Attachments follow the body.
	Attachments []Attachment
	// MessageID is the Message-ID's left part; the From domain is added.
	MessageID string
	Date      time.Time
}

// Attachment is a file attached to a message.
type Attachment struct {
	Name        string
	ContentType string
	Data        []byte
}

// Size is the attachments' size.
func (m *Message) Size() int64 {
	var n int64
	for _, a := range m.Attachments {
		n += int64(len(a.Data))
	}
	return n
}

// Build encodes a message from st's sender: the headers checked for CR and
// LF, the bodies in quoted-printable, the attachments in base64. The
// boundaries are derived from the message ID, so the same message builds to
// the same bytes.
func Build(st *Settings, m *Message) ([]byte, error) {
	for _, v := range append([]string{m.Subject, m.MessageID, st.FromName, st.FromAddress, st.ReplyTo}, m.To...) {
		if HasLineBreak(v) {
			return nil, errors.New("a header value holds a line break: refused")
		}
	}
	if len(m.To) == 0 {
		return nil, errors.New("no recipient")
	}
	for _, to := range m.To {
		if _, err := ParseAddress(to); err != nil {
			return nil, fmt.Errorf("recipient %q: %w", to, err)
		}
	}
	for _, a := range m.Attachments {
		if HasLineBreak(a.Name) || HasLineBreak(a.ContentType) || strings.ContainsAny(a.Name, `"\/`) {
			return nil, fmt.Errorf("attachment name %q: refused", a.Name)
		}
	}
	date := m.Date
	if date.IsZero() {
		date = time.Now()
	}
	seed := sha256.Sum256([]byte(m.MessageID + "\x00" + m.Subject))
	boundary := func(n byte) string { return "olympos-" + string('a'+n) + "-" + hex.EncodeToString(seed[:12]) }

	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", st.From().String())
	to := make([]string, len(m.To))
	for i, a := range m.To {
		to[i] = (&mail.Address{Address: a}).String()
	}
	h("To", strings.Join(to, ", "))
	if st.ReplyTo != "" {
		h("Reply-To", (&mail.Address{Address: st.ReplyTo}).String())
	}
	h("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	h("Date", date.Format(time.RFC1123Z))
	if m.MessageID != "" {
		h("Message-ID", "<"+m.MessageID+"@"+Domain(st.FromAddress)+">")
	}
	h("MIME-Version", "1.0")
	h("Auto-Submitted", "auto-generated")
	h("X-Auto-Response-Suppress", "All")

	mixed := multipart.NewWriter(&b)
	if err := mixed.SetBoundary(boundary(0)); err != nil {
		return nil, err
	}
	h("Content-Type", `multipart/mixed; boundary="`+mixed.Boundary()+`"`)
	b.WriteString("\r\n")

	pw, err := mixed.CreatePart(textproto.MIMEHeader{"Content-Type": {`multipart/alternative; boundary="` + boundary(1) + `"`}})
	if err != nil {
		return nil, err
	}
	alt := multipart.NewWriter(pw)
	if err := alt.SetBoundary(boundary(1)); err != nil {
		return nil, err
	}
	for _, part := range []struct{ ctype, body string }{{"text/plain", m.Text}, {"text/html", m.HTML}} {
		w, err := alt.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.ctype + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, err
		}
		q := quotedprintable.NewWriter(w)
		if _, err := q.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(part.body, "\r\n", "\n"), "\n", "\r\n"))); err != nil {
			return nil, err
		}
		if err := q.Close(); err != nil {
			return nil, err
		}
	}
	if err := alt.Close(); err != nil {
		return nil, err
	}
	for _, a := range m.Attachments {
		w, err := mixed.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {a.ContentType + `; name="` + a.Name + `"`},
			"Content-Disposition":       {`attachment; filename="` + a.Name + `"`},
			"Content-Transfer-Encoding": {"base64"},
		})
		if err != nil {
			return nil, err
		}
		enc := base64.StdEncoding.EncodeToString(a.Data)
		for len(enc) > 76 {
			if _, err := w.Write([]byte(enc[:76] + "\r\n")); err != nil {
				return nil, err
			}
			enc = enc[76:]
		}
		if _, err := w.Write([]byte(enc + "\r\n")); err != nil {
			return nil, err
		}
	}
	if err := mixed.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
