// Package authz implements principals, grants and scope checks (SPEC §3.2).
// A principal is (issuer, subject): an Entra user or a local user
// (docs/design/local-auth.md §2). Grants are stored in Olympos per
// principal; group claims are ignored. Only principals of the active issuer
// (the install's sign-in mode) are authorized.
package authz

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
	"k8s.io/apimachinery/pkg/labels"
)

// Role is one of the Olympos roles.
type Role string

const (
	RoleViewer        Role = "viewer"
	RoleOperator      Role = "operator"
	RoleVaultMaker    Role = "vault-maker"
	RoleVaultApprover Role = "vault-approver"
	RoleAdmin         Role = "admin"
	// RoleSyntheticEditor creates and edits synthetic monitoring scenarios
	// in its scope and uses the existing synthetic credentials
	// (docs/design/synthetic-monitoring.md §6.2). The allowlist and the
	// credentials themselves stay admin only.
	RoleSyntheticEditor Role = "synthetic-editor"
	// RoleSecurityAdmin manages runtime detection exceptions in its scope
	// and triages runtime incidents (docs/design/runtime-security.md ›
	// Roles). An exception for all clusters needs it with scope all.
	RoleSecurityAdmin Role = "security-admin"
	// RoleReportAdmin creates and edits scheduled report definitions and
	// views their archived reports (docs/design/scheduled-reports.md §8). A
	// report's scope must lie inside the scope of the grant; an all-cluster
	// report needs it with scope all.
	RoleReportAdmin Role = "report-admin"
)

// Roles lists every valid role.
var Roles = []Role{RoleViewer, RoleOperator, RoleVaultMaker, RoleVaultApprover, RoleAdmin, RoleSyntheticEditor, RoleSecurityAdmin, RoleReportAdmin}

// ParseRole validates a role string.
func ParseRole(s string) (Role, error) {
	for _, r := range Roles {
		if string(r) == s {
			return r, nil
		}
	}
	return "", fmt.Errorf("unknown role %q", s)
}

// Permission is a capability derived from roles.
type Permission int

const (
	// PermRead: read everything except secret values.
	PermRead Permission = iota
	// PermOperate: run/configure backups, audits, scans, notification routing.
	PermOperate
	// PermVaultMake: open change requests.
	PermVaultMake
	// PermVaultApprove: approve/reject change requests opened by someone else.
	PermVaultApprove
	// PermAdmin: grants, clusters, destinations, vault configure.
	PermAdmin
	// PermSyntheticEdit: create, edit, run and delete synthetic scenarios.
	// A scenario that runs on all clusters needs it with scope all; one
	// that runs on a selector needs it on every cluster the selector
	// matches.
	PermSyntheticEdit
	// PermRuntimeTriage: acknowledge and resolve runtime incidents and add
	// notes to them.
	PermRuntimeTriage
	// PermRuntimeExceptions: create, edit and delete runtime exceptions. An
	// exception for all clusters needs it with scope all; one with a
	// selector needs it on every cluster the selector matches.
	PermRuntimeExceptions
	// PermReportEdit: create, edit, enable and disable report definitions,
	// preview them, view their archived reports and retry a failed archive.
	// A report for all clusters needs it with scope all; one with a selector
	// needs it through a grant whose scope contains the selector.
	PermReportEdit
	// PermCloudFindingAccept: accept a cloud finding (a reason and an end
	// date) on a subscription (SPEC §22.8, owner decision 2 of Clouds).
	PermCloudFindingAccept
)

var rolePerms = map[Role][]Permission{
	RoleViewer:          {PermRead},
	RoleOperator:        {PermRead, PermOperate, PermRuntimeTriage},
	RoleVaultMaker:      {PermRead, PermVaultMake},
	RoleVaultApprover:   {PermRead, PermVaultApprove},
	RoleAdmin:           {PermRead, PermOperate, PermVaultMake, PermVaultApprove, PermAdmin, PermSyntheticEdit, PermRuntimeTriage, PermRuntimeExceptions, PermReportEdit, PermCloudFindingAccept},
	RoleSyntheticEditor: {PermRead, PermSyntheticEdit},
	RoleSecurityAdmin:   {PermRead, PermRuntimeTriage, PermRuntimeExceptions, PermCloudFindingAccept},
	RoleReportAdmin:     {PermRead, PermReportEdit},
}

// IssuerLocal is the issuer of local users; their subject is the local
// user's ID, never the username.
const IssuerLocal = "local"

// EntraIssuer is the issuer of the users of an Entra tenant; their subject
// is the object ID.
func EntraIssuer(tenantID string) string { return "entra:" + strings.ToLower(tenantID) }

// Principal is a person identified by (issuer, subject). TenantID and
// ObjectID are the Entra identifiers, empty for local users; the database
// keeps them until v0.6.
type Principal struct {
	ID             uuid.UUID `json:"id"`
	Issuer         string    `json:"issuer"`
	Subject        string    `json:"subject"`
	TenantID       string    `json:"tenant_id"`
	ObjectID       string    `json:"object_id"`
	UPN            string    `json:"upn"`
	DisplayName    string    `json:"display_name"`
	UserType       string    `json:"user_type"`
	AccountEnabled bool      `json:"account_enabled"`
}

// IsGuest reports whether the principal is an Entra B2B guest.
func (p Principal) IsGuest() bool {
	return strings.EqualFold(p.UserType, "Guest") || strings.Contains(strings.ToUpper(p.UPN), "#EXT#")
}

// SameAs compares principals by principal ID (maker/checker rule). One
// (issuer, subject) has exactly one principal, and only one issuer is
// active at a time.
func (p Principal) SameAs(o Principal) bool {
	return p.ID != uuid.Nil && p.ID == o.ID
}

// Scope is a parsed scope selector: "all" or a Kubernetes label selector over
// cluster labels set in Olympos.
type Scope struct {
	raw string
	all bool
	sel labels.Selector
}

// ParseScope parses "all" or a label selector such as "env=prod,team in (a,b)".
func ParseScope(s string) (Scope, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "all" {
		return Scope{raw: "all", all: true}, nil
	}
	sel, err := labels.Parse(s)
	if err != nil {
		return Scope{}, fmt.Errorf("invalid scope selector: %w", err)
	}
	if sel.Empty() {
		return Scope{}, fmt.Errorf("empty scope selector; use \"all\"")
	}
	return Scope{raw: sel.String(), sel: sel}, nil
}

func (s Scope) String() string { return s.raw }

// All reports whether the scope covers every cluster.
func (s Scope) All() bool { return s.all }

// Matches reports whether a cluster with the given labels is in scope.
func (s Scope) Matches(clusterLabels map[string]string) bool {
	if s.all {
		return true
	}
	return s.sel.Matches(labels.Set(clusterLabels))
}

// Grant is an active role assignment.
type Grant struct {
	ID          uuid.UUID `json:"id"`
	PrincipalID uuid.UUID `json:"principal_id"`
	Role        Role      `json:"role"`
	Scope       Scope     `json:"-"`
	Stale       bool      `json:"stale"`
}

// Subject is an authenticated principal with its active grants.
// ActiveIssuer is the issuer of the install's sign-in mode: a principal of
// another issuer has no usable grants (local-auth decision 10).
type Subject struct {
	Principal    Principal
	Grants       []Grant
	ActiveIssuer string
}

// OtherIssuer reports whether the principal belongs to the other sign-in
// mode, so that none of its grants authorize.
func (s *Subject) OtherIssuer() bool {
	return s.ActiveIssuer == "" || s.Principal.Issuer != s.ActiveIssuer
}

func (s *Subject) usable(g Grant) bool {
	if g.Stale || !s.Principal.AccountEnabled || s.OtherIssuer() {
		return false
	}
	return true
}

func hasPerm(r Role, p Permission) bool {
	for _, x := range rolePerms[r] {
		if x == p {
			return true
		}
	}
	return false
}

// permAllowed applies principal-level restrictions on top of roles.
func (s *Subject) permAllowed(p Permission) bool {
	// vault-approver MUST NOT apply to guests, even via admin.
	if p == PermVaultApprove && s.Principal.IsGuest() {
		return false
	}
	// Nor may a guest edit synthetic scenarios (ruling P18). Granting the role
	// to a guest is refused (store.go); this covers a member who was
	// reclassified as a guest later, and an admin guest.
	if p == PermSyntheticEdit && s.Principal.IsGuest() {
		return false
	}
	// An exception silences detection: not for guests either.
	if p == PermRuntimeExceptions && s.Principal.IsGuest() {
		return false
	}
	// Accepting a cloud finding silences it, as an exception does.
	if p == PermCloudFindingAccept && s.Principal.IsGuest() {
		return false
	}
	// A report reaches people without an Olympos login: a guest does not
	// choose what it covers.
	if p == PermReportEdit && s.Principal.IsGuest() {
		return false
	}
	// Nor admin: granting it to a guest is refused, but a grant by typed
	// object ID (directory unavailable) carries no user type, and a member
	// can become a guest later (review v0.5 #8).
	if p == PermAdmin && s.Principal.IsGuest() {
		return false
	}
	return true
}

// Can reports whether the subject has p on a cluster with the given labels.
func (s *Subject) Can(p Permission, clusterLabels map[string]string) bool {
	if s == nil || !s.permAllowed(p) {
		return false
	}
	for _, g := range s.Grants {
		if s.usable(g) && hasPerm(g.Role, p) && g.Scope.Matches(clusterLabels) {
			return true
		}
	}
	return false
}

// CanGlobal reports whether the subject has p with scope "all". Used for
// objects that are not tied to a cluster (destinations, grants, channels).
func (s *Subject) CanGlobal(p Permission) bool {
	if s == nil || !s.permAllowed(p) {
		return false
	}
	for _, g := range s.Grants {
		if s.usable(g) && hasPerm(g.Role, p) && g.Scope.All() {
			return true
		}
	}
	return false
}

// CanAny reports whether the subject has p on at least one scope. Used to
// decide whether to show a page or control at all.
func (s *Subject) CanAny(p Permission) bool {
	if s == nil || !s.permAllowed(p) {
		return false
	}
	for _, g := range s.Grants {
		if s.usable(g) && hasPerm(g.Role, p) {
			return true
		}
	}
	return false
}

// Roles returns distinct usable roles (for /me).
func (s *Subject) Roles() []Role {
	seen := map[Role]bool{}
	var out []Role
	for _, g := range s.Grants {
		if s.usable(g) && !seen[g.Role] {
			seen[g.Role] = true
			out = append(out, g.Role)
		}
	}
	return out
}
