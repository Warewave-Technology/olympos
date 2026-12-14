package vaults

import (
	"errors"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/Warewave-Technology/olympos/internal/approvals"
)

// A check-and-set refusal from Vault is a conflict (failure_code
// "conflict"); other refusals are not.
func TestWriteErrorCasIsConflict(t *testing.T) {
	w := approvals.Write{Mount: "secret/", Path: "app/db", Kind: approvals.WritePatch, BaseVersion: 3}
	cas := &vaultapi.ResponseError{StatusCode: 400, Errors: []string{"check-and-set parameter did not match the current version"}}
	var se *approvals.SafeError
	if err := writeError(w.Ref(), w, cas); !errors.As(err, &se) || !se.Conflict || se.Unknown {
		t.Fatalf("cas: %#v", err)
	}
	denied := &vaultapi.ResponseError{StatusCode: 403, Errors: []string{"permission denied"}}
	if err := writeError(w.Ref(), w, denied); !errors.As(err, &se) || se.Conflict {
		t.Fatalf("403: %#v", err)
	}
}
