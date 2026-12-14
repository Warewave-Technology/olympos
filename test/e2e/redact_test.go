//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

// TestRedactArgs needs no lab: a failing command's arguments and output never
// carry a token.
func TestRedactArgs(t *testing.T) {
	const tok = "hvs.e2e-redact-test-token"
	noteSecret(tok)
	got := strings.Join(redactArgs([]string{"exec", "--", "env", "VAULT_TOKEN=s.other", "BAO_TOKEN=" + tok, "vault", "login", tok, "x" + tok + "y"}), " ")
	want := "exec -- env VAULT_TOKEN=[redacted] BAO_TOKEN=[redacted] vault login [redacted] x[redacted]y"
	if got != want {
		t.Fatalf("redactArgs:\n got %s\nwant %s", got, want)
	}
	if out := redact("Error: token " + tok + " denied"); strings.Contains(out, tok) {
		t.Fatalf("redact kept the token: %s", out)
	}
	if got := redactArgs([]string{"kv", "put", "secret/a", "user=orders"}); strings.Join(got, " ") != "kv put secret/a user=orders" {
		t.Fatalf("redactArgs changed plain args: %v", got)
	}
}
