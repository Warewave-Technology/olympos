package email

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

const (
	// DefaultMaxAttachmentBytes is the attachment limit (10 MB): a larger
	// PDF is left in the archive and the email says so.
	DefaultMaxAttachmentBytes = 10 << 20
	// MaxAttachmentLimit is the highest limit that can be set.
	MaxAttachmentLimit = 100 << 20
	// maxCABytes caps the private CA PEM.
	maxCABytes = 64 << 10

	EncryptionSTARTTLS = "starttls"
	EncryptionTLS      = "tls"
	AuthPassword       = "password"
	AuthNone           = "none"

	// Sources of the settings.
	SourceConfig = "config"
	SourceUI     = "ui"
)

// ErrNotConfigured: no SMTP server is set, in the file or in Settings ›
// Email.
var ErrNotConfigured = errors.New("email is not configured (Settings › Email)")

// Settings are the SMTP settings in effect.
type Settings struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Encryption string `json:"encryption"`
	Auth       string `json:"auth"`
	Username   string `json:"username"`
	// From is the sender: FromName <FromAddress>.
	FromName    string `json:"from_name"`
	FromAddress string `json:"from_address"`
	ReplyTo     string `json:"reply_to"`
	// AllowedDomains are the recipient domains, matched exactly.
	AllowedDomains     []string `json:"allowed_domains"`
	CAPEM              string   `json:"ca_pem"`
	MaxAttachmentBytes int64    `json:"max_attachment_bytes"`
	// Source: SourceConfig (the file's email block) or SourceUI.
	Source string `json:"source"`

	passwordCredential *uuid.UUID
	passwordRef        string
	passwordSetAt      *time.Time
	updatedAt          *time.Time
}

// From is the From header's address.
func (s *Settings) From() *mail.Address {
	return &mail.Address{Name: s.FromName, Address: s.FromAddress}
}

// Input is what Settings › Email saves. Password is write-only: empty
// keeps the stored one.
type Input struct {
	Host               string   `json:"host"`
	Port               int      `json:"port"`
	Encryption         string   `json:"encryption"`
	Auth               string   `json:"auth"`
	Username           string   `json:"username"`
	Password           string   `json:"password,omitempty"`
	FromName           string   `json:"from_name"`
	FromAddress        string   `json:"from_address"`
	ReplyTo            string   `json:"reply_to"`
	AllowedDomains     []string `json:"allowed_domains"`
	CAPEM              string   `json:"ca_pem"`
	MaxAttachmentBytes int64    `json:"max_attachment_bytes"`
}

// Check validates and normalizes an input into settings; it returns field
// errors (empty when valid). hasPassword says whether a password is stored
// already (so that an empty one keeps it).
func (in Input) Check(hasPassword bool) (*Settings, map[string]string) {
	errs := map[string]string{}
	s := &Settings{Source: SourceUI}
	s.Host = strings.ToLower(strings.TrimSpace(in.Host))
	switch {
	case s.Host == "":
		errs["host"] = "required"
	case HasLineBreak(s.Host) || len(s.Host) > 253 || strings.ContainsAny(s.Host, " /:@[]"):
		errs["host"] = "a host name or IP address, without a port"
	}
	s.Encryption = in.Encryption
	if s.Encryption == "" {
		s.Encryption = EncryptionSTARTTLS
	}
	switch s.Encryption {
	case EncryptionSTARTTLS, EncryptionTLS:
	default:
		errs["encryption"] = "starttls or tls: plain SMTP is not offered"
	}
	s.Port = in.Port
	if s.Port == 0 {
		s.Port = DefaultPort(s.Encryption)
	}
	if s.Port < 1 || s.Port > 65535 {
		errs["port"] = "1 to 65535"
	}
	s.Auth = in.Auth
	if s.Auth == "" {
		s.Auth = AuthPassword
	}
	s.Username = strings.TrimSpace(in.Username)
	switch s.Auth {
	case AuthPassword:
		if s.Username == "" {
			errs["username"] = "required for password sign-in"
		} else if HasLineBreak(s.Username) || len(s.Username) > 254 {
			errs["username"] = "at most 254 characters, no line breaks"
		}
		if in.Password == "" && !hasPassword {
			errs["password"] = "required for password sign-in"
		}
		if len(in.Password) > 1024 || HasLineBreak(in.Password) {
			errs["password"] = "at most 1024 characters, no line breaks"
		}
	case AuthNone:
		s.Username = ""
		if in.Password != "" {
			errs["password"] = "no password without password sign-in"
		}
	default:
		errs["auth"] = "password or none"
	}
	s.FromName = strings.TrimSpace(in.FromName)
	if HasLineBreak(s.FromName) || len(s.FromName) > 120 {
		errs["from_name"] = "at most 120 characters, no line breaks"
	}
	var err error
	if s.FromAddress, err = ParseAddress(in.FromAddress); err != nil {
		errs["from_address"] = err.Error()
	}
	if strings.TrimSpace(in.ReplyTo) != "" {
		if s.ReplyTo, err = ParseAddress(in.ReplyTo); err != nil {
			errs["reply_to"] = err.Error()
		}
	}
	if s.AllowedDomains, err = NormalizeDomains(in.AllowedDomains); err != nil {
		errs["allowed_domains"] = err.Error()
	}
	s.CAPEM = strings.TrimSpace(in.CAPEM)
	if s.CAPEM != "" {
		if _, err := ParseCA(s.CAPEM); err != nil {
			errs["ca_pem"] = err.Error()
		}
	}
	s.MaxAttachmentBytes = in.MaxAttachmentBytes
	if s.MaxAttachmentBytes == 0 {
		s.MaxAttachmentBytes = DefaultMaxAttachmentBytes
	}
	if s.MaxAttachmentBytes < 0 || s.MaxAttachmentBytes > MaxAttachmentLimit {
		errs["max_attachment_bytes"] = fmt.Sprintf("0 to %d MB", MaxAttachmentLimit>>20)
	}
	return s, errs
}

// CheckChange is Check for a change of Settings › Email, whose stored
// settings are old (nil: none yet). An empty password keeps the stored one
// only while the server and the account stay the same: a new host, port,
// encryption, username or private CA needs the password again, so that the
// stored password is never sent to a server it was not entered for.
func (in Input) CheckChange(old *Settings) (*Settings, map[string]string) {
	st, errs := in.Check(true)
	if st.Auth == AuthPassword && in.Password == "" && errs["password"] == "" {
		switch {
		case old == nil || old.passwordCredential == nil:
			errs["password"] = "required for password sign-in"
		case !old.sameServer(st):
			errs["password"] = "enter the password again: the server, port, encryption, username or private CA changed"
		}
	}
	return st, errs
}

// sameServer reports whether st signs in to the same server, over the same
// encryption, as s: the fields a stored password is bound to.
func (s *Settings) sameServer(st *Settings) bool {
	return s.Host == st.Host && s.Port == st.Port && s.Encryption == st.Encryption && s.Username == st.Username && s.CAPEM == st.CAPEM
}

// DefaultPort is the port of an encryption: 587 for STARTTLS (submission),
// 465 for implicit TLS.
func DefaultPort(encryption string) int {
	if encryption == EncryptionTLS {
		return 465
	}
	return 587
}

// ParseCA parses PEM certificates: at least one, nothing else.
func ParseCA(pemText string) ([]*x509.Certificate, error) {
	if len(pemText) > maxCABytes {
		return nil, fmt.Errorf("at most %d KB of PEM", maxCABytes>>10)
	}
	var out []*x509.Certificate
	rest := []byte(pemText)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("only CERTIFICATE blocks, not %s", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("a certificate does not parse: %v", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("PEM certificates (-----BEGIN CERTIFICATE-----)")
	}
	return out, nil
}

// FromConfig is the file's email block as settings; nil when the file
// does not set an SMTP server. A block that is set but wrong is an error
// (the server does not start; check-config says why).
func FromConfig(c config.Email) (*Settings, error) {
	if !c.Managed() {
		if c.SMTP.From != "" || len(c.AllowedDomains) > 0 || c.SMTP.PasswordRef != "" {
			return nil, errors.New("email: set email.smtp.host too, or leave the email block out and use Settings › Email")
		}
		return nil, nil
	}
	in := Input{Host: c.SMTP.Host, Port: c.SMTP.Port, Encryption: c.SMTP.Encryption, Auth: c.SMTP.Auth, Username: c.SMTP.Username,
		ReplyTo: c.SMTP.ReplyTo, AllowedDomains: c.AllowedDomains, MaxAttachmentBytes: int64(c.MaxAttachmentMB) << 20}
	if in.Auth == "" && in.Username == "" {
		in.Auth = AuthNone
	}
	if from, err := mail.ParseAddress(c.SMTP.From); err == nil {
		in.FromName, in.FromAddress = from.Name, from.Address
	} else {
		in.FromAddress = c.SMTP.From
	}
	if c.SMTP.CAFile != "" {
		b, err := os.ReadFile(c.SMTP.CAFile)
		if err != nil {
			return nil, fmt.Errorf("email.smtp.caFile: %w", err)
		}
		in.CAPEM = string(b)
	}
	if c.MaxAttachmentMB < 0 {
		in.MaxAttachmentBytes = -1
	}
	hasRef := c.SMTP.PasswordRef != ""
	s, errs := in.Check(hasRef)
	if hasRef {
		if _, err := secrets.ParseRef(c.SMTP.PasswordRef); err != nil {
			errs["password"] = err.Error()
		}
		if s.Auth == AuthNone {
			errs["password"] = "passwordRef needs auth: password"
		}
	}
	if len(errs) > 0 {
		names := map[string]string{"host": "smtp.host", "port": "smtp.port", "encryption": "smtp.encryption", "auth": "smtp.auth",
			"username": "smtp.username", "password": "smtp.passwordRef", "from_name": "smtp.from", "from_address": "smtp.from",
			"reply_to": "smtp.replyTo", "allowed_domains": "allowedDomains", "ca_pem": "smtp.caFile", "max_attachment_bytes": "maxAttachmentMB"}
		var out []string
		for k, v := range errs {
			out = append(out, "email."+names[k]+": "+v)
		}
		sort.Strings(out)
		return nil, errors.New(strings.Join(out, "; "))
	}
	s.Source = SourceConfig
	s.passwordRef = c.SMTP.PasswordRef
	return s, nil
}

// Service holds the SMTP settings and sends email.
type Service struct {
	DB  *store.DB
	Env *secrets.Envelope
	KV  secrets.KeyVault
	// Config is the file's email settings (FromConfig); nil: Settings ›
	// Email.
	Config *Settings
	Log    *slog.Logger
	// Timeout limits one SMTP transaction (default 2 minutes).
	Timeout time.Duration
	// RootCAs replaces the system CAs (tests only).
	RootCAs *x509.CertPool
	// HelloName is the EHLO name (default: the host name, else localhost).
	HelloName string
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

func (s *Service) log() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// PasswordAAD binds a stored SMTP password to its credentials row.
func PasswordAAD(id uuid.UUID) []byte { return []byte("smtp_password:" + id.String()) }

// Load returns the settings in effect: the file's, or Settings › Email.
// ErrNotConfigured when neither sets a server.
func (s *Service) Load(ctx context.Context, q store.Querier) (*Settings, error) {
	if s.Config != nil {
		c := *s.Config
		return &c, nil
	}
	var st Settings
	err := q.QueryRow(ctx, `SELECT e.host, e.port, e.encryption, e.auth, e.username, e.password_credential_id, c.updated_at,
		e.from_name, e.from_address, e.reply_to, e.allowed_domains, e.ca_pem, e.max_attachment_bytes, e.updated_at
		FROM email_settings e LEFT JOIN credentials c ON c.id = e.password_credential_id`).
		Scan(&st.Host, &st.Port, &st.Encryption, &st.Auth, &st.Username, &st.passwordCredential, &st.passwordSetAt,
			&st.FromName, &st.FromAddress, &st.ReplyTo, &st.AllowedDomains, &st.CAPEM, &st.MaxAttachmentBytes, &st.updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotConfigured
	}
	if err != nil {
		return nil, err
	}
	st.Source = SourceUI
	return &st, nil
}

// password resolves the SMTP password at use; the caller zeroes it.
func (s *Service) password(ctx context.Context, q store.Querier, st *Settings) ([]byte, error) {
	if st.passwordRef != "" {
		b, err := secrets.Resolve(ctx, s.KV, st.passwordRef)
		if err != nil {
			return nil, fmt.Errorf("resolve email.smtp.passwordRef: %w", err)
		}
		return []byte(strings.TrimSpace(string(b))), nil
	}
	if st.passwordCredential == nil {
		return nil, errors.New("no SMTP password is stored")
	}
	var ct, wdek []byte
	var ver string
	if err := q.QueryRow(ctx, `SELECT ciphertext, wrapped_dek, kek_version FROM credentials WHERE id = $1 AND kind = 'stored'`,
		*st.passwordCredential).Scan(&ct, &wdek, &ver); err != nil {
		return nil, fmt.Errorf("SMTP password: %w", store.NotFound(err))
	}
	return s.Env.Open(ctx, secrets.Sealed{Ciphertext: ct, WrappedDEK: wdek, KEKVersion: ver}, PasswordAAD(*st.passwordCredential))
}

// Save stores Settings › Email; password, when not empty, replaces the
// stored one (sealed with a fresh DEK). An empty password keeps the stored
// one for the same server only (CheckChange): for another, Save refuses.
// It returns the names of the fields that changed (the password as
// "password", never its value).
func (s *Service) Save(ctx context.Context, tx pgx.Tx, st *Settings, password string, actor *uuid.UUID) ([]string, error) {
	old, err := s.Load(ctx, tx)
	if err != nil && !errors.Is(err, ErrNotConfigured) {
		return nil, err
	}
	var cred *uuid.UUID
	if old != nil {
		cred = old.passwordCredential
	}
	var drop *uuid.UUID
	switch {
	case st.Auth == AuthPassword && password == "" && cred != nil && !old.sameServer(st):
		return nil, errors.New("the stored SMTP password is not kept for another server: enter it again")
	case st.Auth == AuthNone:
		drop, cred = cred, nil
	case password != "":
		id := uuid.New()
		pw := []byte(password)
		sealed, err := s.Env.Seal(ctx, pw, PasswordAAD(id))
		secrets.Zero(pw)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO credentials (id, kind, ciphertext, wrapped_dek, kek_version) VALUES ($1, 'stored', $2, $3, $4)`,
			id, sealed.Ciphertext, sealed.WrappedDEK, sealed.KEKVersion); err != nil {
			return nil, err
		}
		drop, cred = cred, &id
	}
	if _, err := tx.Exec(ctx, `INSERT INTO email_settings (id, host, port, encryption, auth, username, password_credential_id,
		from_name, from_address, reply_to, allowed_domains, ca_pem, max_attachment_bytes, updated_by)
		VALUES (true, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (id) DO UPDATE SET host = $1, port = $2, encryption = $3, auth = $4, username = $5, password_credential_id = $6,
		from_name = $7, from_address = $8, reply_to = $9, allowed_domains = $10, ca_pem = $11, max_attachment_bytes = $12, updated_by = $13`,
		st.Host, st.Port, st.Encryption, st.Auth, st.Username, cred, st.FromName, st.FromAddress, st.ReplyTo, st.AllowedDomains,
		st.CAPEM, st.MaxAttachmentBytes, actor); err != nil {
		return nil, err
	}
	if drop != nil {
		if _, err := tx.Exec(ctx, `DELETE FROM credentials WHERE id = $1`, *drop); err != nil {
			return nil, err
		}
	}
	return changedFields(old, st, password != ""), nil
}

func changedFields(old, st *Settings, password bool) []string {
	if old == nil {
		old = &Settings{}
	}
	var out []string
	add := func(name string, differs bool) {
		if differs {
			out = append(out, name)
		}
	}
	add("host", old.Host != st.Host)
	add("port", old.Port != st.Port)
	add("encryption", old.Encryption != st.Encryption)
	add("auth", old.Auth != st.Auth)
	add("username", old.Username != st.Username)
	add("password", password)
	add("from", old.FromName != st.FromName || old.FromAddress != st.FromAddress)
	add("reply_to", old.ReplyTo != st.ReplyTo)
	add("allowed_domains", strings.Join(old.AllowedDomains, ",") != strings.Join(st.AllowedDomains, ","))
	add("ca_pem", old.CAPEM != st.CAPEM)
	add("max_attachment_bytes", old.MaxAttachmentBytes != st.MaxAttachmentBytes)
	return out
}
