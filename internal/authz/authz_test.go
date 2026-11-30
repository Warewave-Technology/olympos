package authz

import (
	"testing"

	"github.com/google/uuid"
)

func mustScope(t *testing.T, s string) Scope {
	t.Helper()
	sc, err := ParseScope(s)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestScopeAndPermissions(t *testing.T) {
	prod := map[string]string{"env": "prod"}
	dev := map[string]string{"env": "dev"}
	s := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{
		{Role: RoleOperator, Scope: mustScope(t, "env=prod")},
		{Role: RoleViewer, Scope: mustScope(t, "all")},
	}}
	if !s.Can(PermOperate, prod) || s.Can(PermOperate, dev) {
		t.Fatal("operator scope not applied")
	}
	if !s.Can(PermRead, dev) || s.CanGlobal(PermOperate) || !s.CanGlobal(PermRead) {
		t.Fatal("global checks wrong")
	}
	if s.CanAny(PermAdmin) {
		t.Fatal("no admin expected")
	}
}

func TestStaleAndDisabledGrantsDoNotAuthorize(t *testing.T) {
	s := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{{Role: RoleAdmin, Scope: mustScope(t, "all"), Stale: true}}}
	if s.CanAny(PermRead) {
		t.Fatal("stale grant authorized")
	}
	s = &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: false}, Grants: []Grant{{Role: RoleAdmin, Scope: mustScope(t, "all")}}}
	if s.CanAny(PermRead) {
		t.Fatal("disabled account authorized")
	}
}

func TestGuestNeverApproves(t *testing.T) {
	g := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true, UPN: "bob_contoso.com#EXT#@tenant.onmicrosoft.com"},
		Grants: []Grant{{Role: RoleAdmin, Scope: mustScope(t, "all")}}}
	if g.CanAny(PermVaultApprove) {
		t.Fatal("guest can approve")
	}
	if !g.CanAny(PermOperate) {
		t.Fatal("other admin permissions should remain")
	}
}

// Admin cannot be granted to guests; a grant made without the directory
// (typed object ID, no user type) or before a member became a guest gives
// them no admin either (review v0.5 #8).
func TestGuestNeverAdmin(t *testing.T) {
	for _, p := range []Principal{{UserType: "Guest"}, {UPN: "bob_contoso.com#EXT#@tenant.onmicrosoft.com"}} {
		p.Issuer, p.AccountEnabled = IssuerLocal, true
		g := &Subject{ActiveIssuer: IssuerLocal, Principal: p, Grants: []Grant{{Role: RoleAdmin, Scope: mustScope(t, "all")}}}
		if g.CanGlobal(PermAdmin) || g.CanAny(PermAdmin) {
			t.Fatalf("guest %+v has admin", p)
		}
		if !g.CanGlobal(PermOperate) || !g.CanGlobal(PermVaultMake) {
			t.Fatalf("guest %+v lost the admin grant's other permissions", p)
		}
	}
}

func TestGuestNeverEditsSynthetic(t *testing.T) {
	const guestUPN = "bob_contoso.com#EXT#@tenant.onmicrosoft.com"
	for _, role := range []Role{RoleSyntheticEditor, RoleAdmin} {
		g := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true, UPN: guestUPN}, Grants: []Grant{{Role: role, Scope: mustScope(t, "all")}}}
		if g.CanAny(PermSyntheticEdit) {
			t.Fatalf("guest with %s can edit synthetic scenarios", role)
		}
		if !g.CanAny(PermRead) {
			t.Fatalf("guest with %s lost read", role)
		}
		m := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true, UPN: "alice@tenant.onmicrosoft.com"}, Grants: []Grant{{Role: role, Scope: mustScope(t, "all")}}}
		if !m.CanAny(PermSyntheticEdit) {
			t.Fatalf("member with %s cannot edit synthetic scenarios", role)
		}
	}
}

func TestParseScope(t *testing.T) {
	if _, err := ParseScope("env in (prod,staging),team=payments"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseScope("env==="); err == nil {
		t.Fatal("bad selector accepted")
	}
	if !mustScope(t, "").All() {
		t.Fatal("empty means all")
	}
}

func TestSyntheticEditor(t *testing.T) {
	if r, err := ParseRole("synthetic-editor"); err != nil || r != RoleSyntheticEditor {
		t.Fatalf("ParseRole: %v %v", r, err)
	}
	prod := map[string]string{"env": "prod"}
	dev := map[string]string{"env": "dev"}
	ed := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{{Role: RoleSyntheticEditor, Scope: mustScope(t, "env=dev")}}}
	if !ed.Can(PermSyntheticEdit, dev) || ed.Can(PermSyntheticEdit, prod) || ed.CanGlobal(PermSyntheticEdit) {
		t.Fatal("synthetic-editor scope not applied")
	}
	if !ed.Can(PermRead, dev) || ed.CanAny(PermOperate) || ed.CanAny(PermAdmin) {
		t.Fatal("synthetic-editor has read only besides editing scenarios")
	}
	admin := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{{Role: RoleAdmin, Scope: mustScope(t, "all")}}}
	if !admin.CanGlobal(PermSyntheticEdit) {
		t.Fatal("admin edits scenarios")
	}
	for _, r := range []Role{RoleViewer, RoleOperator, RoleVaultMaker, RoleVaultApprover} {
		s := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{{Role: r, Scope: mustScope(t, "all")}}}
		if s.CanAny(PermSyntheticEdit) {
			t.Fatalf("%s edits scenarios", r)
		}
	}
}

// Only principals of the active issuer are authorized (local-auth decision
// 10), and the same person is the same principal ID (decision 9).
func TestActiveIssuer(t *testing.T) {
	all := mustScope(t, "all")
	entra := Principal{ID: uuid.New(), Issuer: EntraIssuer("TENANT"), Subject: "oid", AccountEnabled: true}
	s := &Subject{Principal: entra, ActiveIssuer: IssuerLocal, Grants: []Grant{{Role: RoleAdmin, Scope: all}}}
	if s.CanAny(PermRead) || s.CanGlobal(PermAdmin) || len(s.Roles()) != 0 || !s.OtherIssuer() {
		t.Fatal("an Entra admin must have no permission in local mode")
	}
	s.ActiveIssuer = "entra:tenant"
	if !s.CanGlobal(PermAdmin) || s.OtherIssuer() {
		t.Fatal("the Entra admin is authorized in entra mode (issuers are lowercase)")
	}
	s.ActiveIssuer = ""
	if s.CanAny(PermRead) {
		t.Fatal("a subject without an active issuer is never authorized")
	}
	local := Principal{ID: uuid.New(), Issuer: IssuerLocal, Subject: "oid"}
	if entra.SameAs(local) || !entra.SameAs(entra) || (Principal{}).SameAs(Principal{}) {
		t.Fatal("SameAs compares principal IDs only")
	}
}

// Runtime detection (docs/design/runtime-security.md › Roles): security-admin
// manages exceptions and triages incidents in its scope; operator triages;
// a guest never makes exceptions, whatever its role.
func TestSecurityAdmin(t *testing.T) {
	prod := map[string]string{"env": "prod"}
	dev := map[string]string{"env": "dev"}
	sec := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{{Role: RoleSecurityAdmin, Scope: mustScope(t, "env=prod")}}}
	if !sec.Can(PermRuntimeExceptions, prod) || !sec.Can(PermRuntimeTriage, prod) || sec.Can(PermRuntimeExceptions, dev) ||
		sec.CanGlobal(PermRuntimeExceptions) || sec.CanAny(PermOperate) || !sec.Can(PermRead, prod) {
		t.Fatal("security-admin permissions")
	}
	op := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{{Role: RoleOperator, Scope: mustScope(t, "all")}}}
	if !op.CanGlobal(PermRuntimeTriage) || op.CanAny(PermRuntimeExceptions) {
		t.Fatal("operator triages, makes no exceptions")
	}
	guest := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true, UserType: "Guest"}, Grants: []Grant{{Role: RoleAdmin, Scope: mustScope(t, "all")}}}
	if guest.CanAny(PermRuntimeExceptions) || !guest.CanAny(PermRuntimeTriage) {
		t.Fatal("a guest admin makes no exceptions")
	}
	if _, err := CreateGrant(t.Context(), nil, Principal{UserType: "Guest"}, RoleSecurityAdmin, mustScope(t, "all"), nil); err != ErrGuestSecurityAdmin {
		t.Fatalf("security-admin granted to a guest: %v", err)
	}
	if _, err := ParseRole("security-admin"); err != nil {
		t.Fatal(err)
	}
}

func TestReportAdmin(t *testing.T) {
	if r, err := ParseRole("report-admin"); err != nil || r != RoleReportAdmin {
		t.Fatalf("ParseRole: %v %v", r, err)
	}
	pay := map[string]string{"team": "payments"}
	data := map[string]string{"team": "data"}
	ra := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{{Role: RoleReportAdmin, Scope: mustScope(t, "team=payments")}}}
	if !ra.Can(PermReportEdit, pay) || ra.Can(PermReportEdit, data) || ra.CanGlobal(PermReportEdit) {
		t.Fatal("report-admin scope not applied")
	}
	if !ra.CanWithin(PermReportEdit, mustScope(t, "team=payments,env=prod")) || ra.CanWithin(PermReportEdit, mustScope(t, "env=prod")) {
		t.Fatal("report-admin Within")
	}
	if !ra.Can(PermRead, pay) || ra.CanAny(PermOperate) || ra.CanAny(PermAdmin) || ra.CanAny(PermSyntheticEdit) || ra.CanAny(PermRuntimeExceptions) {
		t.Fatal("report-admin has read only besides reports")
	}
	admin := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{{Role: RoleAdmin, Scope: mustScope(t, "all")}}}
	if !admin.CanGlobal(PermReportEdit) {
		t.Fatal("admin edits reports")
	}
	for _, r := range []Role{RoleViewer, RoleOperator, RoleVaultMaker, RoleVaultApprover, RoleSyntheticEditor, RoleSecurityAdmin} {
		s := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true}, Grants: []Grant{{Role: r, Scope: mustScope(t, "all")}}}
		if s.CanAny(PermReportEdit) {
			t.Fatalf("%s edits reports", r)
		}
	}
	for _, role := range []Role{RoleReportAdmin, RoleAdmin} {
		g := &Subject{ActiveIssuer: IssuerLocal, Principal: Principal{Issuer: IssuerLocal, AccountEnabled: true, UPN: "bob_contoso.com#EXT#@tenant.onmicrosoft.com"},
			Grants: []Grant{{Role: role, Scope: mustScope(t, "all")}}}
		if g.CanAny(PermReportEdit) {
			t.Fatalf("guest with %s edits reports", role)
		}
	}
}
