package email

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/httpx"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// API serves Settings › Email: /settings/email, for global admins only.
type API struct {
	Svc *Service
}

// Routes mounts the module under /api/v1.
func (a *API) Routes(r chi.Router) {
	r.Route("/settings/email", func(r chi.Router) {
		r.Use(httpx.RequireAny(authz.PermAdmin))
		r.Get("/", a.get)
		r.Put("/", a.put)
		r.Post("/test", a.test)
	})
}

// lastTestKey is the settings key of the last test's result.
const lastTestKey = "smtp_last_test"

// TestResult is the answer of a test send.
type TestResult struct {
	At time.Time `json:"at"`
	To string    `json:"to"`
	OK bool      `json:"ok"`
	// Code and Reply are the mail server's answer (Code 0: none, such as a
	// connection that failed).
	Code  int    `json:"code"`
	Reply string `json:"reply"`
	Error string `json:"error,omitempty"`
}

// CertInfo describes a private CA certificate.
type CertInfo struct {
	Subject  string    `json:"subject"`
	NotAfter time.Time `json:"not_after"`
}

// View is Settings › Email as the API shows it: never the password.
type View struct {
	Configured bool `json:"configured"`
	// Source: "config" (the file sets it, read-only here), "ui" or "".
	Source string `json:"source"`
	*Settings
	PasswordSet   bool        `json:"password_set"`
	PasswordSetAt *time.Time  `json:"password_set_at"`
	CA            []CertInfo  `json:"ca"`
	UpdatedAt     *time.Time  `json:"updated_at"`
	LastTest      *TestResult `json:"last_test"`
}

func admin(w http.ResponseWriter, r *http.Request) bool {
	if !httpx.Subject(r).CanGlobal(authz.PermAdmin) {
		httpx.Forbidden(w, "Settings › Email needs admin with scope all")
		return false
	}
	return true
}

func (a *API) view(ctx context.Context, q store.Querier) (*View, error) {
	st, err := a.Svc.Load(ctx, q)
	v := &View{}
	switch {
	case errors.Is(err, ErrNotConfigured):
		v.Settings = &Settings{Port: 587, Encryption: EncryptionSTARTTLS, Auth: AuthPassword, AllowedDomains: []string{},
			MaxAttachmentBytes: DefaultMaxAttachmentBytes}
	case err != nil:
		return nil, err
	default:
		v.Configured, v.Source, v.Settings = true, st.Source, st
		v.PasswordSet = st.passwordCredential != nil || st.passwordRef != ""
		v.PasswordSetAt, v.UpdatedAt = st.passwordSetAt, st.updatedAt
		if certs, err := ParseCA(st.CAPEM); err == nil {
			for _, c := range certs {
				v.CA = append(v.CA, CertInfo{Subject: c.Subject.String(), NotAfter: c.NotAfter})
			}
		}
	}
	if v.CA == nil {
		v.CA = []CertInfo{}
	}
	var raw []byte
	err = q.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, lastTestKey).Scan(&raw)
	if err == nil {
		var t TestResult
		if json.Unmarshal(raw, &t) == nil {
			v.LastTest = &t
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	return v, nil
}

func (a *API) get(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	v, err := a.view(r.Context(), a.Svc.DB)
	if err != nil {
		httpx.Internal(w, r, a.Svc.log(), err)
		return
	}
	httpx.JSON(w, http.StatusOK, v)
}

// put saves Settings › Email; it is refused while the config file sets the
// server. A change emits smtp.config_changed, with the names of the fields
// that changed.
func (a *API) put(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	if a.Svc.Config != nil {
		httpx.Error(w, http.StatusConflict, "the config file sets email (email.smtp): change it there")
		return
	}
	var in Input
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	err := store.Tx(ctx, a.Svc.DB, func(tx pgx.Tx) error {
		old, err := a.Svc.Load(ctx, tx)
		if err != nil && !errors.Is(err, ErrNotConfigured) {
			return err
		}
		st, errs := in.Check(old != nil && old.passwordCredential != nil)
		if len(errs) > 0 {
			httpx.FieldErrors(w, "invalid email settings", errs)
			return errAnswered
		}
		pw := in.Password
		if st.Auth != AuthPassword {
			pw = ""
		}
		changed, err := a.Svc.Save(ctx, tx, st, pw, httpx.ActorID(r))
		if err != nil || len(changed) == 0 {
			return err
		}
		details := map[string]any{"changed": changed, "host": st.Host, "port": st.Port, "encryption": st.Encryption, "auth": st.Auth,
			"from": st.From().String(), "allowed_domains": st.AllowedDomains, "private_ca": st.CAPEM != "",
			"max_attachment_bytes": st.MaxAttachmentBytes}
		if err := httpx.Record(r, tx, notify.SMTPConfigChanged, "email_settings", "smtp", nil, details); err != nil {
			return err
		}
		return notify.Emit(ctx, tx, notify.Event{
			Type:  notify.SMTPConfigChanged,
			Title: "Outgoing email settings changed: " + strings.Join(changed, ", "),
			Link:  "/settings/email",
			Fields: map[string]string{
				"server":          st.Host,
				"from":            st.FromAddress,
				"allowed domains": strings.Join(st.AllowedDomains, ", "),
				"changed":         strings.Join(changed, ", "),
			},
		})
	})
	if errors.Is(err, errAnswered) {
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Svc.log(), err)
		return
	}
	a.get(w, r)
}

var errAnswered = errors.New("answered")

// test sends a short test email to an address in an allowed domain and
// shows the mail server's reply code. It is in the activity log.
func (a *API) test(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var in struct {
		To string `json:"to"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	st, err := a.Svc.Load(ctx, a.Svc.DB)
	if errors.Is(err, ErrNotConfigured) {
		httpx.Error(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		httpx.Internal(w, r, a.Svc.log(), err)
		return
	}
	to, err := CheckRecipient(in.To, st.AllowedDomains)
	if err != nil {
		httpx.FieldErrors(w, "invalid test", map[string]string{"to": err.Error()})
		return
	}
	res := a.Svc.Test(ctx, a.Svc.DB, st, to, "Settings › Email")
	err = store.Tx(ctx, a.Svc.DB, func(tx pgx.Tx) error {
		b, err := json.Marshal(res)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, $2)
			ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = now()`, lastTestKey, b); err != nil {
			return err
		}
		return httpx.Record(r, tx, "smtp.test_sent", "email_settings", "smtp", nil, map[string]any{
			"to": to, "ok": res.OK, "code": res.Code, "reply": res.Reply, "error": res.Error, "host": st.Host})
	})
	if err != nil {
		httpx.Internal(w, r, a.Svc.log(), err)
		return
	}
	httpx.JSON(w, http.StatusOK, res)
}

// Test sends a short test email to one address and reports the answer.
func (s *Service) Test(ctx context.Context, q store.Querier, st *Settings, to, from string) TestResult {
	now := s.now()
	res := TestResult{At: now.UTC(), To: to}
	m := &Message{To: []string{to}, Date: now, MessageID: "test." + now.UTC().Format("20060102T150405.000000000"),
		Subject: "Olympos test email",
		Text: "This is a test email from Olympos (" + from + ").\n\nOlympos can send through " + st.Host +
			". Your mail server signs (DKIM) and delivers it.\n",
		HTML: `<!doctype html><html><body style="font-family:Arial,Helvetica,sans-serif;color:#3c3836;background:#fbf1c7;padding:24px">` +
			`<p>This is a test email from Olympos (` + htmlEscape(from) + `).</p><p>Olympos can send through ` + htmlEscape(st.Host) +
			`. Your mail server signs (DKIM) and delivers it.</p></body></html>`}
	out, err := s.Send(ctx, q, st, m)
	var e *Error
	switch {
	case errors.As(err, &e):
		res.Code, res.Reply, res.Error = e.Reply.Code, e.Reply.Text, e.Err.Error()
	case err != nil:
		res.Error = err.Error()
	case len(out) == 1:
		res.OK, res.Code, res.Reply = out[0].Reply.Accepted(), out[0].Reply.Code, out[0].Reply.Text
		if !res.OK {
			res.Error = "the mail server refused the recipient"
		}
	}
	res.Error = clip(res.Error, 300)
	return res
}

var htmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;")

func htmlEscape(s string) string { return htmlEscaper.Replace(s) }
