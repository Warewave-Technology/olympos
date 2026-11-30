package authz

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// principalCols are the columns principal scans read, in scanPrincipal's
// order.
const principalCols = `id, issuer, subject, COALESCE(tenant_id, ''), COALESCE(object_id, ''), upn_snapshot,
	display_name_snapshot, user_type, account_enabled`

func principalDest(p *Principal) []any {
	return []any{&p.ID, &p.Issuer, &p.Subject, &p.TenantID, &p.ObjectID, &p.UPN, &p.DisplayName, &p.UserType, &p.AccountEnabled}
}

// UpsertPrincipal creates or refreshes the snapshot fields of a principal.
// An Entra principal is given by TenantID and ObjectID (its issuer and
// subject follow from them); any other by Issuer and Subject.
func UpsertPrincipal(ctx context.Context, q store.Querier, p Principal) (Principal, error) {
	var tenant, object *string
	if p.Issuer == "" && p.TenantID != "" {
		p.Issuer, p.Subject = EntraIssuer(p.TenantID), strings.ToLower(p.ObjectID)
	}
	if strings.HasPrefix(p.Issuer, "entra:") {
		t, o := strings.TrimPrefix(p.Issuer, "entra:"), strings.ToLower(p.Subject)
		tenant, object = &t, &o
	}
	if p.Issuer == "" || p.Subject == "" {
		return p, errors.New("principal needs an issuer and a subject")
	}
	err := q.QueryRow(ctx, `
		INSERT INTO principals (issuer, subject, tenant_id, object_id, upn_snapshot, display_name_snapshot, user_type, account_enabled, synced_at)
		VALUES ($1, lower($2), $3, $4, $5, $6, COALESCE(NULLIF($7,''),'Member'), $8, now())
		ON CONFLICT (issuer, subject) DO UPDATE SET
		  upn_snapshot = CASE WHEN EXCLUDED.upn_snapshot <> '' THEN EXCLUDED.upn_snapshot ELSE principals.upn_snapshot END,
		  display_name_snapshot = CASE WHEN EXCLUDED.display_name_snapshot <> '' THEN EXCLUDED.display_name_snapshot ELSE principals.display_name_snapshot END,
		  user_type = CASE WHEN $7 <> '' THEN EXCLUDED.user_type ELSE principals.user_type END,
		  account_enabled = EXCLUDED.account_enabled,
		  synced_at = now()
		RETURNING `+principalCols,
		p.Issuer, p.Subject, tenant, object, p.UPN, p.DisplayName, p.UserType, p.AccountEnabled,
	).Scan(principalDest(&p)...)
	return p, err
}

// GetPrincipal loads a principal by ID.
func GetPrincipal(ctx context.Context, q store.Querier, id uuid.UUID) (Principal, error) {
	var p Principal
	err := q.QueryRow(ctx, `SELECT `+principalCols+` FROM principals WHERE id = $1`, id).Scan(principalDest(&p)...)
	return p, store.NotFound(err)
}

// LoadSubject loads a principal with its active (non-revoked) grants.
// activeIssuer is the install's sign-in mode's issuer: grants of a principal
// of another issuer are loaded (for display) but never authorize.
func LoadSubject(ctx context.Context, q store.Querier, principalID uuid.UUID, activeIssuer string) (*Subject, error) {
	p, err := GetPrincipal(ctx, q, principalID)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, `SELECT id, role, scope_selector, stale FROM grants
		WHERE principal_id = $1 AND revoked_at IS NULL`, principalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	s := &Subject{Principal: p, ActiveIssuer: activeIssuer}
	for rows.Next() {
		var g Grant
		var role, scope string
		if err := rows.Scan(&g.ID, &role, &scope, &g.Stale); err != nil {
			return nil, err
		}
		g.PrincipalID = principalID
		g.Role = Role(role)
		if g.Scope, err = ParseScope(scope); err != nil {
			continue // a malformed scope never authorizes
		}
		s.Grants = append(s.Grants, g)
	}
	return s, rows.Err()
}

// GrantRow is a grant joined with its principal, for listing.
type GrantRow struct {
	ID            uuid.UUID  `json:"id"`
	Principal     Principal  `json:"principal"`
	Role          Role       `json:"role"`
	Scope         string     `json:"scope"`
	GrantedBy     *uuid.UUID `json:"granted_by"`
	GrantedByName string     `json:"granted_by_name"`
	GrantedAt     time.Time  `json:"granted_at"`
	Stale         bool       `json:"stale"`
	// Inactive: the principal belongs to the other sign-in mode, so the
	// grant does not authorize ("inactive · other sign-in mode").
	Inactive bool `json:"inactive"`
}

// ListGrants returns active (non-revoked) grants, marking those of another
// issuer than activeIssuer inactive.
func ListGrants(ctx context.Context, q store.Querier, activeIssuer string) ([]GrantRow, error) {
	rows, err := q.Query(ctx, `
		SELECT g.id, p.id, p.issuer, p.subject, COALESCE(p.tenant_id, ''), COALESCE(p.object_id, ''), p.upn_snapshot,
		       p.display_name_snapshot, p.user_type, p.account_enabled, g.role, g.scope_selector, g.granted_by, COALESCE(gb.display_name_snapshot, ''), g.granted_at, g.stale
		FROM grants g JOIN principals p ON p.id = g.principal_id
		LEFT JOIN principals gb ON gb.id = g.granted_by
		WHERE g.revoked_at IS NULL ORDER BY p.display_name_snapshot, g.role`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GrantRow
	for rows.Next() {
		var r GrantRow
		var role string
		if err := rows.Scan(&r.ID, &r.Principal.ID, &r.Principal.Issuer, &r.Principal.Subject, &r.Principal.TenantID, &r.Principal.ObjectID, &r.Principal.UPN,
			&r.Principal.DisplayName, &r.Principal.UserType, &r.Principal.AccountEnabled,
			&role, &r.Scope, &r.GrantedBy, &r.GrantedByName, &r.GrantedAt, &r.Stale); err != nil {
			return nil, err
		}
		r.Role = Role(role)
		r.Inactive = activeIssuer == "" || r.Principal.Issuer != activeIssuer
		out = append(out, r)
	}
	return out, rows.Err()
}

// ErrGuestApprover is returned when vault-approver is granted to a guest.
var ErrGuestApprover = errors.New("vault-approver cannot be granted to guest accounts")

// ErrGuestSyntheticEditor is returned when synthetic-editor is granted to a
// guest (ruling P18): the role attaches admin-made credentials to requests
// and sees the headers of credentialed steps.
var ErrGuestSyntheticEditor = errors.New("synthetic-editor cannot be granted to guest accounts")

// ErrGuestSecurityAdmin is returned when security-admin is granted to a
// guest: its exceptions silence runtime detection.
var ErrGuestSecurityAdmin = errors.New("security-admin cannot be granted to guest accounts")

// ErrGuestReportAdmin is returned when report-admin is granted to a guest:
// its reports reach people without an Olympos login.
var ErrGuestReportAdmin = errors.New("report-admin cannot be granted to guest accounts")

// CreateGrant inserts a grant after validating the role/guest rules.
func CreateGrant(ctx context.Context, q store.Querier, principal Principal, role Role, scope Scope, grantedBy *uuid.UUID) (uuid.UUID, error) {
	if (role == RoleVaultApprover || role == RoleAdmin || role == RoleSyntheticEditor || role == RoleSecurityAdmin || role == RoleReportAdmin) && principal.IsGuest() {
		switch role {
		case RoleVaultApprover:
			return uuid.Nil, ErrGuestApprover
		case RoleSyntheticEditor:
			return uuid.Nil, ErrGuestSyntheticEditor
		case RoleSecurityAdmin:
			return uuid.Nil, ErrGuestSecurityAdmin
		case RoleReportAdmin:
			return uuid.Nil, ErrGuestReportAdmin
		}
		// Admin is refused for guests at check time as well (permAllowed),
		// for grants whose principal was not known to be a guest here.
		return uuid.Nil, errors.New("admin cannot be granted to guest accounts")
	}
	var id uuid.UUID
	err := q.QueryRow(ctx, `INSERT INTO grants (principal_id, role, scope_selector, granted_by)
		VALUES ($1, $2, $3, $4) RETURNING id`, principal.ID, string(role), scope.String(), grantedBy).Scan(&id)
	return id, err
}

// RevokeGrant marks a grant revoked. Returns the revoked row's principal and role.
func RevokeGrant(ctx context.Context, q store.Querier, id uuid.UUID, by *uuid.UUID) (uuid.UUID, Role, error) {
	var pid uuid.UUID
	var role string
	err := q.QueryRow(ctx, `UPDATE grants SET revoked_at = now(), revoked_by = $2
		WHERE id = $1 AND revoked_at IS NULL RETURNING principal_id, role`, id, by).Scan(&pid, &role)
	return pid, Role(role), store.NotFound(err)
}

// BootstrapAdmins grants admin (scope all) to the configured object IDs, but
// only while no principal of the tenant's issuer has ever held a grant
// (SPEC §3.2). Grants of local users do not count, so that an install that
// switches to entra mode can bootstrap its first Entra admin.
func BootstrapAdmins(ctx context.Context, db *store.DB, tenantID string, objectIDs []string) (int, error) {
	if len(objectIDs) == 0 {
		return 0, nil
	}
	n := 0
	err := store.Tx(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE grants IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM grants g JOIN principals p ON p.id = g.principal_id
			WHERE p.issuer = $1`, EntraIssuer(tenantID)).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return nil
		}
		all, _ := ParseScope("all")
		for _, oid := range objectIDs {
			p, err := UpsertPrincipal(ctx, tx, Principal{TenantID: tenantID, ObjectID: oid, AccountEnabled: true})
			if err != nil {
				return fmt.Errorf("bootstrap principal %s: %w", oid, err)
			}
			if _, err := CreateGrant(ctx, tx, p, RoleAdmin, all, nil); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}
