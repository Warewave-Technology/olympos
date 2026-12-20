// Package clouds is the Clouds panel (SPEC §22): the Azure connection, the
// subscriptions its identity reads, the connection check with the role
// matrix and the self-check, the inventory collector, and the API. Every
// Azure call goes through internal/clouds/azure/arm.
package clouds

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/clouds/azure"
	"github.com/Warewave-Technology/olympos/internal/clouds/azure/arm"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// ProviderAzure is the only provider of v0.10.
const ProviderAzure = "azure"

// Service holds what the checker, the collector and the API share.
type Service struct {
	DB       *store.DB
	Log      *slog.Logger
	Envelope *secrets.Envelope
	Settings *Settings
	// ServerClientIDs are the client IDs of the server's own identities,
	// which Clouds never uses (SPEC §22.2).
	ServerClientIDs []string
	// Credential builds the identity's token credential; nil is
	// Identity.Credential with the package's token transport. Tests
	// replace it.
	Credential func(azure.Identity) (azcore.TokenCredential, error)
	// Transport is the inner transport of the ARM client, under its
	// allowlist; nil is the arm package's own. Tests set a recorder.
	Transport http.RoundTripper
	// RetryDelay of the ARM client (tests: short).
	RetryDelay time.Duration

	mu       sync.Mutex
	cached   *arm.Client
	cachedAt time.Time // the connection's updated_at the client was built for
	checking bool
}

// Connection is the stored connection.
type Connection struct {
	ID                   uuid.UUID
	TenantID             string
	TenantDomain         string
	TenantName           string
	Kind                 string
	ClientID             string
	ObjectID             string
	CertificateSealed    *secrets.Sealed
	CertificateThumb     string
	CertificateExpiresAt *time.Time
	TokenFile            string
	WriteRoles           []azure.WriteRole
	LastCheckAt          *time.Time
	LastCheckError       string
	UpdatedAt            time.Time
}

// ErrNotConnected: no Azure connection exists.
var ErrNotConnected = errors.New("azure is not connected")

// certAAD binds a sealed certificate to its connection.
func certAAD(id uuid.UUID) []byte { return []byte("cloud_connections:" + id.String() + ":certificate") }

// LoadConnection reads the Azure connection.
func LoadConnection(ctx context.Context, q store.Querier) (Connection, error) {
	var c Connection
	var ct, dek []byte
	var kek *string
	err := q.QueryRow(ctx, `SELECT id, tenant_id, tenant_domain, tenant_name, identity_kind, client_id, object_id, certificate_ciphertext,
		certificate_wrapped_dek, certificate_kek_version, certificate_thumbprint, certificate_expires_at, token_file, write_roles,
		last_check_at, last_check_error, updated_at FROM cloud_connections WHERE provider = $1`, ProviderAzure).Scan(
		&c.ID, &c.TenantID, &c.TenantDomain, &c.TenantName, &c.Kind, &c.ClientID, &c.ObjectID, &ct, &dek, &kek, &c.CertificateThumb,
		&c.CertificateExpiresAt, &c.TokenFile, &c.WriteRoles, &c.LastCheckAt, &c.LastCheckError, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Connection{}, ErrNotConnected
	}
	if err != nil {
		return Connection{}, err
	}
	if ct != nil {
		s := secrets.Sealed{Ciphertext: ct, WrappedDEK: dek}
		if kek != nil {
			s.KEKVersion = *kek
		}
		c.CertificateSealed = &s
	}
	return c, nil
}

// identity opens the connection's identity (the certificate only for the
// moment it is used; the caller zeroes CertificatePEM).
func (s *Service) identity(ctx context.Context, c Connection) (azure.Identity, error) {
	id := azure.Identity{Kind: c.Kind, TenantID: c.TenantID, ClientID: c.ClientID, TokenFile: c.TokenFile}
	if c.Kind == azure.Certificate {
		if c.CertificateSealed == nil || s.Envelope == nil {
			return id, errors.New("the certificate is not stored")
		}
		pem, err := s.Envelope.Open(ctx, *c.CertificateSealed, certAAD(c.ID))
		if err != nil {
			return id, fmt.Errorf("the stored certificate does not open: %w", err)
		}
		id.CertificatePEM = pem
	}
	return id, nil
}

// client returns the ARM client of the connection, built once per
// version of the connection, so its token is cached between runs.
func (s *Service) client(ctx context.Context, c Connection) (*arm.Client, error) {
	s.mu.Lock()
	if s.cached != nil && s.cachedAt.Equal(c.UpdatedAt) {
		cl := s.cached
		s.mu.Unlock()
		if c.ObjectID != "" {
			cl.SetObjectID(c.ObjectID)
		}
		return cl, nil
	}
	s.mu.Unlock()
	id, err := s.identity(ctx, c)
	if err != nil {
		return nil, err
	}
	defer secrets.Zero(id.CertificatePEM)
	build := s.Credential
	if build == nil {
		build = func(i azure.Identity) (azcore.TokenCredential, error) { return i.Credential(nil) }
	}
	cred, err := build(id)
	if err != nil {
		return nil, fmt.Errorf("credential: %w", err)
	}
	cl := arm.New(arm.Options{Credential: cred, Transport: s.Transport, RetryDelay: s.RetryDelay})
	if c.ObjectID != "" {
		cl.SetObjectID(c.ObjectID)
	}
	s.mu.Lock()
	s.cached, s.cachedAt = cl, c.UpdatedAt
	s.mu.Unlock()
	return cl, nil
}

// forget drops the cached client (the connection changed or went).
func (s *Service) forget() {
	s.mu.Lock()
	s.cached = nil
	s.mu.Unlock()
}
