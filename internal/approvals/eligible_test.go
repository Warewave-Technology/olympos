//go:build dev

package approvals_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/approvals"
	"github.com/Warewave-Technology/olympos/internal/authz"
)

func eligibleNames(l []approvals.Approver) []string {
	out := []string{}
	for _, a := range l {
		out = append(out, a.Name)
	}
	return out
}

// TestEligibleApproversMatchesApprove proves the list has one source: for
// every principal, approving a fresh request through the API succeeds iff
// the principal is in the list.
func TestEligibleApproversMatchesApprove(t *testing.T) {
	e := newEnv(t)
	e.dropStandby()
	ctx := context.Background()
	maker := e.Principal("ada", "Member", "vault-maker", "vault-approver")
	approverProd := e.Principal("amy", "Member", "vault-approver@env=prod")
	admin := e.Principal("zed", "Member", "admin")
	approverDev := e.Principal("dan", "Member", "vault-approver@env=dev")
	guest := e.Principal("eve", "Guest", "vault-approver") // inserted directly, bypassing the grant guard
	stale := e.Principal("sam", "Member", "vault-approver")
	if _, err := e.DB.Exec(ctx, `UPDATE grants SET stale = true WHERE principal_id = $1`, stale.ID); err != nil {
		t.Fatal(err)
	}
	disabled := e.Principal("dis", "Member", "vault-approver")
	revoked := e.Principal("rev", "Member", "vault-approver")
	if _, err := e.DB.Exec(ctx, `UPDATE grants SET revoked_at = now() WHERE principal_id = $1`, revoked.ID); err != nil {
		t.Fatal(err)
	}
	// Sign everyone in first: the dev login re-enables the account it signs in.
	everyone := []authz.Principal{maker, approverProd, admin, approverDev, guest, stale, disabled, revoked}
	clients := map[uuid.UUID]*apitest.Client{}
	for _, p := range everyone {
		clients[p.ID] = e.Login(p)
	}
	if _, err := e.DB.Exec(ctx, `UPDATE principals SET account_enabled = false WHERE id = $1`, disabled.ID); err != nil {
		t.Fatal(err)
	}

	issuer := authz.EntraIssuer(apitest.TenantID)
	labels := map[string]string{"env": "prod"}
	got, err := approvals.EligibleApprovers(ctx, e.DB, maker, labels, issuer, e.now.Add(time.Hour), e.now)
	if err != nil {
		t.Fatal(err)
	}
	if names := eligibleNames(got); fmt.Sprint(names) != "[amy zed]" {
		t.Fatalf("eligible: %v", names)
	}
	inList := map[uuid.UUID]bool{}
	for _, a := range got {
		inList[a.ID] = true
	}

	makerClient := clients[maker.ID]
	for i, p := range everyone {
		var cr approvals.ChangeRequest
		if code := e.post(makerClient, e.prod, dataItem(fmt.Sprintf("proof/p%d", i)), &cr); code != http.StatusCreated {
			t.Fatalf("open for %s: %d", p.DisplayName, code)
		}
		code := e.do(clients[p.ID], "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil)
		if (code == http.StatusOK) != inList[p.ID] {
			t.Fatalf("%s: approve returned %d, in list = %v", p.DisplayName, code, inList[p.ID])
		}
	}
}

func TestNoEligibleApprovers(t *testing.T) {
	e := newEnv(t)
	e.dropStandby()
	maker := e.Principal("ada", "Member", "vault-maker", "vault-approver")
	e.Principal("dan", "Member", "vault-approver@env=dev")
	got, err := approvals.EligibleApprovers(context.Background(), e.DB, maker, map[string]string{"env": "prod"},
		authz.EntraIssuer(apitest.TenantID), e.now.Add(time.Hour), e.now)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("want an empty, non-nil slice, got %#v", got)
	}
}

// A principal with neither a display name nor a UPN (a local account
// without one, or an Entra account not yet synced) is named by its subject,
// in the approvers list and in "changed by".
func TestNamesFallBackToSubject(t *testing.T) {
	e := newEnv(t)
	e.dropStandby()
	ctx := context.Background()
	maker := e.Login(e.Principal("ada", "Member", "vault-maker"))
	checker := e.Login(e.Principal("bob", "Member", "vault-approver"))
	e.inspector.set("secret/", "app/db", 3)
	e.applier.next = 4 // the fake applier reports v5
	cr := e.open(maker, e.prod)
	if code := e.do(checker, "POST", "/api/v1/change-requests/"+cr.ID.String()+"/approve", map[string]any{}, nil); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	if _, err := e.DB.Exec(ctx, `UPDATE principals SET display_name_snapshot = '', upn_snapshot = '' WHERE id = ANY($1)`,
		[]uuid.UUID{maker.P.ID, checker.P.ID}); err != nil {
		t.Fatal(err)
	}
	var makerSub, checkerSub string
	if err := e.DB.QueryRow(ctx, `SELECT (SELECT subject FROM principals WHERE id = $1), (SELECT subject FROM principals WHERE id = $2)`,
		maker.P.ID, checker.P.ID).Scan(&makerSub, &checkerSub); err != nil || makerSub == "" || checkerSub == "" {
		t.Fatalf("subjects: %q %q %v", makerSub, checkerSub, err)
	}
	got, err := approvals.EligibleApprovers(ctx, e.DB, maker.P, map[string]string{"env": "prod"}, authz.EntraIssuer(apitest.TenantID), e.now.Add(time.Hour), e.now)
	if err != nil {
		t.Fatal(err)
	}
	if names := eligibleNames(got); fmt.Sprint(names) != "["+checkerSub+"]" {
		t.Fatalf("eligible: %v, want [%s]", names, checkerSub)
	}
	e.inspector.set("secret/", "app/db", 5)
	_, pf := e.preflight(maker, draft(e.prod, twoKeys(), nil))
	if c := checkByID(t, pf, "base_version"); c.ChangedBy != makerSub+" → "+checkerSub {
		t.Fatalf("changed by: %q, want %q", c.ChangedBy, makerSub+" → "+checkerSub)
	}
}
