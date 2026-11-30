//go:build dev

package server_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/localauth"
)

type userRow struct {
	localauth.User
	Roles    []string `json:"roles"`
	Sessions int      `json:"sessions"`
}

// Settings › Users (spec §3, §9): an admin invites a user and gets the link
// once; the user sets up; roles come from the Access tab; non-admins and
// entra mode get nothing.
func TestUsersAPI(t *testing.T) {
	e := localEnv(t)
	admin := e.LocalLogin(e.LocalUser("yigit", "admin"))
	var created struct {
		User      localauth.User `json:"user"`
		SetupLink string         `json:"setup_link"`
	}
	if code := admin.Do("POST", "/api/v1/users", map[string]any{"username": "mert", "display_name": "Mert Kaya", "email": "Mert@Contoso.com"}, &created); code != http.StatusCreated {
		t.Fatalf("create: %d", code)
	}
	if created.User.Status != "invited" || created.User.Email != "mert@contoso.com" || !strings.Contains(created.SetupLink, "/setup#k=") {
		t.Fatalf("created: %+v", created)
	}
	for _, body := range []map[string]any{{"username": "mert"}, {"username": "Mert Kaya"}, {"username": "other", "email": "mert@contoso.com"}, {"username": "x2", "email": "not an address"}} {
		if code := admin.Do("POST", "/api/v1/users", body, nil); code != http.StatusUnprocessableEntity {
			t.Errorf("create %v: %d, want 422", body, code)
		}
	}
	var list struct {
		Items  []userRow `json:"items"`
		Policy struct {
			MinPassword         int `json:"min_password"`
			InactivityStaleDays int `json:"inactivity_stale_days"`
		} `json:"policy"`
	}
	if code := admin.Do("GET", "/api/v1/users", nil, &list); code != http.StatusOK || len(list.Items) != 2 || list.Policy.MinPassword != 14 || list.Policy.InactivityStaleDays != 90 {
		t.Fatalf("list: %d %+v", code, list)
	}
	for _, u := range list.Items {
		if u.Username == "yigit" && (len(u.Roles) != 1 || u.Roles[0] != "admin" || u.Sessions != 1) {
			t.Fatalf("yigit row: %+v", u)
		}
		if u.Username == "mert" && (u.LinkExpiresAt == nil || u.LinkPurpose != "invite") {
			t.Fatalf("mert row: %+v", u)
		}
	}
	// A new link voids the first one.
	var link struct {
		SetupLink string `json:"setup_link"`
	}
	if code := admin.Do("POST", "/api/v1/users/"+created.User.ID.String()+"/link", map[string]string{"purpose": "invite"}, &link); code != http.StatusOK || link.SetupLink == created.SetupLink {
		t.Fatalf("new link: %d", code)
	}
	if code := e.NewBrowser().Do("POST", "/auth/local/setup/claim", map[string]string{"token": created.SetupLink[strings.Index(created.SetupLink, "#k=")+3:]}, nil); code != http.StatusGone {
		t.Fatalf("the voided first link: %d", code)
	}
	// Reset password is not for invited users.
	if code := admin.Do("POST", "/api/v1/users/"+created.User.ID.String()+"/link", map[string]string{"purpose": "password_reset"}, nil); code != http.StatusConflict {
		t.Fatalf("password reset of an invited user: %d", code)
	}
	// Non-admins and entra mode.
	viewer := e.LocalLogin(e.LocalUser("ayse", "viewer"))
	if code := viewer.Do("GET", "/api/v1/users", nil, nil); code != http.StatusForbidden {
		t.Fatalf("viewer: %d", code)
	}
	ent := apitest.New(t, apitest.Options{})
	if code := ent.Login(ent.Principal("admin", "Member", "admin")).Do("GET", "/api/v1/users", nil, nil); code != http.StatusNotFound {
		t.Fatalf("entra mode: %d, want 404", code)
	}
}

// Spec §3.5: disable ends sessions and grants stop authorizing; enable
// brings the user back; the last active admin and oneself cannot be
// disabled; nobody resets their own account from Settings › Users.
func TestUsersDisableAndGuards(t *testing.T) {
	e := localEnv(t)
	yigit := e.LocalUser("yigit", "admin")
	admin := e.LocalLogin(yigit)
	selin := e.LocalUser("selin", "vault-maker")
	sess := e.LocalLogin(selin)
	id := selin.User.ID.String()
	if code := admin.Do("POST", "/api/v1/users/"+id+"/disable", nil, nil); code != http.StatusNoContent {
		t.Fatalf("disable: %d", code)
	}
	if code := sess.Do("GET", "/api/v1/me", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("disabled user's session: %d, want 401", code)
	}
	if code := e.NewBrowser().Do("POST", "/auth/local/password", map[string]string{"username": "selin", "password": selin.Password}, nil); code != http.StatusUnauthorized {
		t.Fatalf("a disabled user's password step: %d, want 401", code)
	}
	if code := admin.Do("POST", "/api/v1/users/"+id+"/enable", nil, nil); code != http.StatusNoContent {
		t.Fatalf("enable: %d", code)
	}
	if _, code := e.SignIn(selin, time.Now(), selin.RecoveryCodes[1]); code != http.StatusOK {
		t.Fatalf("enabled user signs in: %d", code)
	}
	self := yigit.User.ID.String()
	for _, p := range []string{"/disable", "/link"} {
		if code := admin.Do("POST", "/api/v1/users/"+self+p, map[string]string{"purpose": "password_reset"}, nil); code != http.StatusForbidden {
			t.Errorf("own %s: %d, want 403", p, code)
		}
	}
	// The last active admin: another admin may not disable them either.
	can := e.LocalUser("can", "admin")
	canSess := e.LocalLogin(can)
	if code := canSess.Do("POST", "/api/v1/users/"+self+"/disable", nil, nil); code != http.StatusNoContent {
		t.Fatalf("one of two admins disables the other: %d", code)
	}
	if code := admin.Do("GET", "/api/v1/me", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("the disabled admin's session: %d", code)
	}
	if _, err := e.DB.Exec(context.Background(), `UPDATE local_users SET status = 'active', disabled_at = NULL WHERE username = 'yigit'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.DB.Exec(context.Background(), `UPDATE principals SET account_enabled = true WHERE id = $1`, yigit.Principal.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.Local.Disable(context.Background(), can.User.ID, localauth.CLIActor("t")); err != nil {
		t.Fatal(err)
	}
	if err := e.Local.Disable(context.Background(), yigit.User.ID, localauth.CLIActor("t")); err != localauth.ErrLastAdmin {
		t.Fatalf("disabling the last active admin: %v, want ErrLastAdmin", err)
	}
	var events int
	if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE event_type IN ('user.disabled','user.enabled')`).Scan(&events); err != nil || events != 4 {
		t.Fatalf("events: %d %v", events, err)
	}
}

// Spec §3.5: no sign-in for 90 days → stale, grants stop authorizing,
// user.stale; Reactivate brings the user back.
func TestUsersStale(t *testing.T) {
	e := localEnv(t)
	admin := e.LocalLogin(e.LocalUser("yigit", "admin"))
	deniz := e.LocalUser("deniz", "viewer")
	sess := e.LocalLogin(deniz)
	if _, err := e.DB.Exec(context.Background(), `UPDATE local_users SET last_login_at = now() - interval '91 days' WHERE username = 'deniz'`); err != nil {
		t.Fatal(err)
	}
	n, err := e.Local.MarkStale(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("stale: %d %v", n, err)
	}
	if code := sess.Do("GET", "/api/v1/me", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("stale user's session: %d", code)
	}
	var title string
	if err := e.DB.QueryRow(context.Background(), `SELECT payload->>'title' FROM outbox WHERE event_type = 'user.stale'`).Scan(&title); err != nil || !strings.Contains(title, "deniz") {
		t.Fatalf("user.stale: %q %v", title, err)
	}
	if code := admin.Do("POST", "/api/v1/users/"+deniz.User.ID.String()+"/enable", nil, nil); code != http.StatusNoContent {
		t.Fatalf("reactivate: %d", code)
	}
	if _, code := e.SignIn(deniz, time.Now(), deniz.RecoveryCodes[0]); code != http.StatusOK {
		t.Fatalf("reactivated user signs in: %d", code)
	}
	if n, _ := e.Local.MarkStale(context.Background()); n != 0 {
		t.Fatal("a reactivated user is stale again at once")
	}
}

// Spec §4: the account page. Password change needs the current password
// and a code and ends every other session; recovery codes regenerate (old
// ones void); sessions are listed and can be ended one by one.
func TestAccountPage(t *testing.T) {
	e := localEnv(t)
	a := e.LocalUser("selin", "viewer")
	other, _ := e.SignIn(a, time.Now(), a.RecoveryCodes[0])
	c := e.LocalLogin(a)
	var acc struct {
		User     localauth.User `json:"user"`
		Sessions []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"sessions"`
	}
	if code := c.Do("GET", "/api/v1/account", nil, &acc); code != http.StatusOK || len(acc.Sessions) != 2 || acc.User.RecoveryLeft != 9 {
		t.Fatalf("account: %d %+v", code, acc)
	}
	code60 := apitest.TOTPCode(a.Key, time.Now().Add(60*time.Second))
	if code := c.Do("POST", "/api/v1/account/password", map[string]string{"current_password": "wrong wrong wrong wrong", "code": code60, "new_password": "another fine passphrase 77"}, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong current password: %d", code)
	}
	if code := c.Do("POST", "/api/v1/account/password", map[string]string{"current_password": a.Password, "code": code60, "new_password": "short"}, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("short new password: %d", code)
	}
	// The code of the last step was used above (and refused for replay now): a
	// recovery code cannot stand in here, so take the step before.
	codePrev := apitest.TOTPCode(a.Key, time.Now().Add(-30*time.Second))
	if _, err := e.DB.Exec(context.Background(), `UPDATE local_users SET totp_last_step = totp_last_step - 3, failed_count = 0 WHERE username = 'selin'`); err != nil {
		t.Fatal(err)
	}
	if code := c.Do("POST", "/api/v1/account/password", map[string]string{"current_password": a.Password, "code": codePrev, "new_password": "another fine passphrase 77"}, nil); code != http.StatusNoContent {
		t.Fatalf("change password: %d", code)
	}
	if code := other.Session().Do("GET", "/api/v1/me", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("the other session after a password change: %d", code)
	}
	if code := c.Do("GET", "/api/v1/me", nil, nil); code != http.StatusOK {
		t.Fatalf("this session stays: %d", code)
	}
	a.Password = "another fine passphrase 77"
	if _, err := e.DB.Exec(context.Background(), `UPDATE local_users SET totp_last_step = totp_last_step - 3 WHERE username = 'selin'`); err != nil {
		t.Fatal(err)
	}
	var codes struct {
		Codes []string `json:"recovery_codes"`
	}
	if code := c.Do("POST", "/api/v1/account/recovery-codes", map[string]string{"password": a.Password, "code": apitest.TOTPCode(a.Key, time.Now())}, &codes); code != http.StatusOK || len(codes.Codes) != 10 {
		t.Fatalf("regenerate: %d %d", code, len(codes.Codes))
	}
	if _, code := e.SignIn(a, time.Now(), a.RecoveryCodes[1]); code != http.StatusUnauthorized {
		t.Fatalf("an old recovery code after regenerating: %d", code)
	}
	second, code := e.SignIn(a, time.Now(), codes.Codes[0])
	if code != http.StatusOK {
		t.Fatalf("a new recovery code: %d", code)
	}
	c.Do("GET", "/api/v1/account", nil, &acc)
	for _, s := range acc.Sessions {
		if !s.Current {
			if code := c.Do("DELETE", "/api/v1/account/sessions/"+s.ID, nil, nil); code != http.StatusNoContent {
				t.Fatalf("end session: %d", code)
			}
		}
	}
	if code := second.Session().Do("GET", "/api/v1/me", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("an ended session: %d", code)
	}
	if code := c.Do("PATCH", "/api/v1/account", map[string]string{"display_name": "Selin Aksoy"}, nil); code != http.StatusNoContent {
		t.Fatalf("display name: %d", code)
	}
}

// Review v0.5 #1: the account page's two factors are one generic answer,
// count toward the lockout, and are refused while the account is locked,
// the right ones included. A stolen session is no password oracle.
func TestAccountPageLockout(t *testing.T) {
	e := localEnv(t)
	a := e.LocalUser("selin", "viewer")
	c := e.LocalLogin(a)
	freeSteps := func() {
		t.Helper()
		if _, err := e.DB.Exec(context.Background(), `UPDATE local_users SET totp_last_step = totp_last_step - 3 WHERE username = 'selin'`); err != nil {
			t.Fatal(err)
		}
	}
	regen := func(pw, code string) (int, string) {
		return c.Raw("POST", "/api/v1/account/recovery-codes", map[string]string{"password": pw, "code": code})
	}
	freeSteps()
	wrongPw, bodyPw := regen("wrong wrong wrong wrong", apitest.TOTPCode(a.Key, time.Now()))
	wrongCode, bodyCode := regen(a.Password, "000000")
	if wrongPw != http.StatusUnprocessableEntity || wrongCode != wrongPw || bodyPw != bodyCode || strings.Contains(bodyPw, "current_password") {
		t.Fatalf("a wrong password (%d %s) and a wrong code (%d %s) must answer alike", wrongPw, bodyPw, wrongCode, bodyCode)
	}
	for range 3 {
		regen("wrong wrong wrong wrong", "000000")
	}
	u, _ := localauth.UserByUsername(context.Background(), e.DB, "selin")
	if !u.Locked {
		t.Fatal("5 failures on the account page do not lock")
	}
	freeSteps()
	if code, body := regen(a.Password, "000000"); code != wrongPw || body != bodyPw {
		t.Fatalf("locked, right password and a wrong code: %d %s", code, body)
	}
	if code, body := regen(a.Password, apitest.TOTPCode(a.Key, time.Now())); code != wrongPw || body != bodyPw {
		t.Fatalf("locked, both factors right: %d %s", code, body)
	}
	cur := map[string]string{"current_password": a.Password, "code": apitest.TOTPCode(a.Key, time.Now()), "new_password": "another fine passphrase 77"}
	if code := c.Do("POST", "/api/v1/account/password", cur, nil); code != wrongPw {
		t.Fatalf("locked, password change: %d", code)
	}
	if err := e.Local.Unlock(context.Background(), u.ID, localauth.CLIActor("host")); err != nil {
		t.Fatal(err)
	}
	if code, _ := regen(a.Password, apitest.TOTPCode(a.Key, time.Now())); code != http.StatusOK {
		t.Fatalf("unlocked, both factors right: %d", code)
	}
}

// Review v0.5 #20: the account page accepts a TOTP code once, also when
// requests race.
func TestAccountPageCodeOnce(t *testing.T) {
	e := localEnv(t)
	a := e.LocalUser("selin", "viewer")
	e.LocalLogin(a)
	if _, err := e.DB.Exec(context.Background(), `UPDATE local_users SET totp_last_step = totp_last_step - 3 WHERE username = 'selin'`); err != nil {
		t.Fatal(err)
	}
	code := apitest.TOTPCode(a.Key, time.Now())
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.Local.RegenerateCodes(context.Background(), a.User.PrincipalID, a.Password, code, localauth.Attempt{IP: fmt.Sprintf("192.0.2.%d", i+1)})
			if err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("one code accepted %d times", ok)
	}
}

// Spec §5: the grant dialog's picker searches local users in local mode.
func TestLocalPeopleSearch(t *testing.T) {
	e := localEnv(t)
	admin := e.LocalLogin(e.LocalUser("yigit", "admin"))
	if _, _, err := e.Local.CreateUser(context.Background(), localauth.NewUser{Username: "mert", DisplayName: "Mert Kaya", Email: "mert@contoso.com"}, localauth.CLIActor("t")); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Items []struct {
			PrincipalID string `json:"principal_id"`
			Username    string `json:"username"`
			DisplayName string `json:"display_name"`
		} `json:"items"`
	}
	for _, q := range []string{"mer", "Kaya", "contoso"} {
		if code := admin.Do("GET", "/api/v1/principals/search?q="+q, nil, &out); code != http.StatusOK || len(out.Items) == 0 || out.Items[0].Username != "mert" {
			t.Fatalf("search %q: %d %+v", q, code, out)
		}
	}
	if code := admin.Do("POST", "/api/v1/grants", map[string]any{"principal_id": out.Items[0].PrincipalID, "roles": []string{"vault-maker"}}, nil); code != http.StatusCreated {
		t.Fatalf("grant to the invited user: %d", code)
	}
}

// Decision 27: failed sign-ins are summed per username and 10-minute window
// for Slack, each window once.
func TestLoginFailedDigest(t *testing.T) {
	e := localEnv(t)
	e.LocalUser("can", "viewer")
	b := e.NewBrowser()
	for i := 0; i < 3; i++ {
		b.Do("POST", "/auth/local/password", map[string]string{"username": "can", "password": "wrong wrong wrong wrong"}, nil)
	}
	b.Do("POST", "/auth/local/password", map[string]string{"username": "nobody", "password": "x"}, nil)
	// 15 minutes later the window of these failures is closed.
	e.Local.Now = func() time.Time { return time.Now().Add(15 * time.Minute) }
	for range 2 {
		if err := e.Local.LoginFailedDigest(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	rows, _ := e.DB.Query(context.Background(), `SELECT payload->>'title' FROM outbox WHERE event_type = 'auth.login_failed' ORDER BY 1`)
	var titles []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		titles = append(titles, s)
	}
	rows.Close()
	if strings.Join(titles, "|") != "1 failed sign-ins for unknown usernames in 10 min|3 failed sign-ins for `can` in 10 min" {
		t.Fatalf("digest: %q", titles)
	}
}
