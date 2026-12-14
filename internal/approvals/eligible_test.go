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
