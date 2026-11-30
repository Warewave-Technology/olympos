//go:build dev

package app

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// auth set-mode (spec §8): refused without a usable admin of the target
// mode; lists what stops authorizing; writes auth.mode only with --yes,
// keeping the file's comments; a read-only config (Helm) is not applied.
func TestAuthSetMode(t *testing.T) {
	db, dsn := testutil.DBWithDSN(t)
	ctx := context.Background()
	dir := t.TempDir()
	kv := &secrets.LocalKeyVault{Dir: filepath.Join(dir, "kv")}
	if err := kv.SetSecret(ctx, "lab", "olympos-hmac", bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte(`# Olympos server configuration
olympos:
  devMode: true
  publicURL: https://olympos.lab
  agentGatewayURL: gw.lab:8443
  auth:
    mode: entra   # CHANGE: local or entra
  entra: {tenantID: 11111111-1111-1111-1111-111111111111, clientID: app}
  keyVault: {provider: local, name: lab, localDir: `+kv.Dir+`}
  database: {dsn: "`+dsn+`"}
`), 0o640); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := AuthCommand(append([]string{"set-mode"}, append(args, "-config", cfgFile)...), &out, &out)
		return out.String(), err
	}
	// An Entra admin who would stop authorizing.
	ada, err := authz.UpsertPrincipal(ctx, db, authz.Principal{TenantID: "11111111-1111-1111-1111-111111111111", ObjectID: "aaaa", DisplayName: "Ada", AccountEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	all, _ := authz.ParseScope("all")
	if _, err := authz.CreateGrant(ctx, db, ada, authz.RoleAdmin, all, nil); err != nil {
		t.Fatal(err)
	}
	if out, err := run("local", "--yes"); err == nil || !strings.Contains(err.Error(), "no local admin") {
		t.Fatalf("without a local admin: %v %s", err, out)
	}
	// A local admin, created while still in entra mode.
	var cli bytes.Buffer
	if err := UserCommand([]string{"create", "--username", "yigit", "--admin", "-config", cfgFile}, &cli, &cli); err != nil {
		t.Fatalf("user create in entra mode: %v %s", err, cli.String())
	}
	out, err := run("local")
	if err != nil || !strings.Contains(out, "yigit (invited") || !strings.Contains(out, "Ada: admin") || !strings.Contains(out, "Nothing changed") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	if c, _ := config.Load(cfgFile); c.Auth.Mode != config.AuthEntra {
		t.Fatal("a dry run changed the file")
	}
	if out, err = run("local", "--yes"); err != nil || !strings.Contains(out, "Restart the server") {
		t.Fatalf("apply: %v %s", err, out)
	}
	raw, _ := os.ReadFile(cfgFile)
	if c, err := config.Load(cfgFile); err != nil || c.Auth.Mode != config.AuthLocal || !strings.Contains(string(raw), "# Olympos server configuration") ||
		!strings.Contains(string(raw), "CHANGE: local or entra") {
		t.Fatalf("written config (%v):\n%s", err, raw)
	}
	if st, _ := os.Stat(cfgFile); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	// Back to entra: Ada's grant is still there; and a read-only file
	// (a Helm ConfigMap) is not applied. A guest's admin grant (made by
	// typed object ID without Graph) gives no admin, so it does not count.
	eve, err := authz.UpsertPrincipal(ctx, db, authz.Principal{TenantID: "11111111-1111-1111-1111-111111111111", ObjectID: "eeee", DisplayName: "Eve",
		UserType: "Guest", AccountEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO grants (principal_id, role, scope_selector) VALUES ($1, 'admin', 'all')`, eve.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)
	if out, err = run("entra", "--yes"); err == nil || !strings.Contains(err.Error(), "helm upgrade") || !strings.Contains(out, "1 Entra admin grant") {
		t.Fatalf("read-only config: %v %s", err, out)
	}

	// The server records the switch at its next start.
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	for _, m := range []string{"entra", "entra", "local"} {
		if err := RecordAuthMode(ctx, db, m, log); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE event_type = 'auth.mode_changed'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("auth.mode_changed events: %d %v", n, err)
	}
}
