//go:build dev

package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Warewave-Technology/olympos/internal/secrets"
	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// The CLI of local accounts (spec §8): create the first admin with a
// one-time link, list, reset and unlock, each an activity row of actor
// cli@<host>; refused outside local mode.
func TestUserCommand(t *testing.T) {
	db, dsn := testutil.DBWithDSN(t)
	dir := t.TempDir()
	kv := &secrets.LocalKeyVault{Dir: filepath.Join(dir, "kv")}
	if err := kv.SetSecret(context.Background(), "lab", "olympos-hmac", bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "config.yaml")
	write := func(mode string) {
		if err := os.WriteFile(cfgFile, []byte(`olympos:
  devMode: true
  publicURL: https://olympos.lab
  agentGatewayURL: gw.lab:8443
  auth: {mode: `+mode+`}
  keyVault: {provider: local, name: lab, localDir: `+kv.Dir+`}
  database: {dsn: "`+dsn+`"}
`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("local")
	run := func(args ...string) (string, error) {
		var out, errb bytes.Buffer
		err := UserCommand(append(args, "-config", cfgFile), &out, &errb)
		return out.String() + errb.String(), err
	}
	out, err := run("list")
	if err != nil || !strings.Contains(out, "No users yet") {
		t.Fatalf("list on an empty install: %v %q", err, out)
	}
	out, err = run("create", "--username", "yigit", "--display-name", "Yiğit Başalma", "--email", "yigit@contoso.com", "--admin")
	if err != nil {
		t.Fatalf("create: %v %s", err, out)
	}
	link := regexp.MustCompile(`https://olympos\.lab/setup#k=[A-Za-z0-9_-]{43}`).FindString(out)
	if link == "" || !strings.Contains(out, "with admin (scope all)") || !strings.Contains(out, "never emails") {
		t.Fatalf("create output:\n%s", out)
	}
	var role, scope string
	if err := db.QueryRow(context.Background(), `SELECT g.role, g.scope_selector FROM grants g JOIN local_users u ON u.principal_id = g.principal_id
		WHERE u.username = 'yigit' AND g.revoked_at IS NULL`).Scan(&role, &scope); err != nil || role != "admin" || scope != "all" {
		t.Fatalf("admin grant: %s %s %v", role, scope, err)
	}
	if out, err = run("create", "--username", "yigit"); err == nil || !strings.Contains(err.Error(), "never reused") {
		t.Fatalf("a second yigit: %v %s", err, out)
	}
	if out, err = run("create", "--username", "Bad Name"); err == nil || !strings.Contains(err.Error(), "--username") {
		t.Fatalf("invalid username: %v", err)
	}
	// An invited user's reset is a new invite link; the first one stops working.
	out, err = run("reset", "--username", "yigit")
	link2 := regexp.MustCompile(`https://olympos\.lab/setup#k=[A-Za-z0-9_-]{43}`).FindString(out)
	if err != nil || link2 == "" || link2 == link {
		t.Fatalf("reset of an invited user: %v %s", err, out)
	}
	if _, err := db.Exec(context.Background(), `UPDATE local_users SET locked_until = now() + interval '1 hour', status = 'active' WHERE username = 'yigit'`); err != nil {
		t.Fatal(err)
	}
	if out, err = run("reset", "--username", "yigit"); err == nil {
		t.Fatalf("reset of an active user needs --password or --mfa: %s", out)
	}
	if out, err = run("list"); err != nil || !strings.Contains(out, "active, locked until") {
		t.Fatalf("list: %v %s", err, out)
	}
	if out, err = run("unlock", "--username", "yigit"); err != nil || !strings.Contains(out, "Unlocked yigit") {
		t.Fatalf("unlock: %v %s", err, out)
	}
	if _, err = run("reset", "--username", "yigit", "--mfa"); err != nil {
		t.Fatalf("reset --mfa: %v", err)
	}
	host, _ := os.Hostname()
	var n int
	if err := db.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE actor_kind = 'cli' AND details->>'actor' = $1
		AND action IN ('user.created','grant.created','user.invite_reissued','user.unlocked','user.mfa_reset')`, "cli@"+host).Scan(&n); err != nil || n != 5 {
		t.Fatalf("CLI activity rows: %d %v", n, err)
	}
	if _, err = run("unlock", "--username", "ghost"); err == nil || err.Error() != "no such user" {
		t.Fatalf("unknown user: %v", err)
	}
	// In entra mode the CLI still works (a local admin before a switch),
	// and says that the users cannot sign in yet.
	write("entra")
	if out, err = run("list"); err != nil || !strings.Contains(out, "Local users can sign in once it is local") {
		t.Fatalf("entra mode: %v %s", err, out)
	}
}
