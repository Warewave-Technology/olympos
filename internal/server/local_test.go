//go:build dev

package server_test

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/apitest"
	"github.com/Warewave-Technology/olympos/internal/config"
	"github.com/Warewave-Technology/olympos/internal/localauth"
)

func localEnv(t *testing.T) *apitest.Env {
	return apitest.New(t, apitest.Options{Mode: config.AuthLocal})
}

// The CLI path (spec §8): create an admin, set it up through its link, sign
// in with both steps; a user without grants gets no session.
func TestLocalSignIn(t *testing.T) {
	e := localEnv(t)
	admin := e.LocalUser("yigit", "admin")
	c := e.LocalLogin(admin)
	var me struct {
		AuthMode  string `json:"auth_mode"`
		Principal struct {
			Issuer, Subject string
		} `json:"principal"`
	}
	if code := c.Do("GET", "/api/v1/me", nil, &me); code != http.StatusOK || me.AuthMode != "local" || me.Principal.Issuer != "local" ||
		me.Principal.Subject != admin.User.ID.String() {
		t.Fatalf("/me: %d %+v", code, me)
	}
	nobody := e.LocalUser("nobody")
	if _, code := e.SignIn(nobody, time.Now().Add(30*time.Second), ""); code != http.StatusForbidden {
		t.Fatalf("a user without grants: %d, want 403", code)
	}
	var rows int
	if err := e.DB.QueryRow(context.Background(), `SELECT count(*) FROM activity_log WHERE action = 'auth.login'
		AND details->>'method' = 'local · password + TOTP'`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("auth.login activity rows: %d %v", rows, err)
	}
}

// Spec §3.4: one generic message for an unknown user, a wrong password, an
// invited user and a locked one.
func TestLocalGenericFailures(t *testing.T) {
	e := localEnv(t)
	a := e.LocalUser("selin", "viewer")
	if _, _, err := e.Local.CreateUser(context.Background(), localauth.NewUser{Username: "mert"}, localauth.CLIActor("t")); err != nil {
		t.Fatal(err)
	}
	b := e.NewBrowser()
	var msgs []string
	for _, creds := range [][2]string{{"ghost", "whatever whatever whatever"}, {"selin", "wrong wrong wrong wrong"}, {"mert", "anything at all, really"}} {
		var out struct {
			Error string `json:"error"`
		}
		if code := b.Do("POST", "/auth/local/password", map[string]string{"username": creds[0], "password": creds[1]}, &out); code != http.StatusUnauthorized {
			t.Fatalf("%s: %d, want 401", creds[0], code)
		}
		msgs = append(msgs, out.Error)
	}
	if msgs[0] != "Username or password is incorrect" || msgs[1] != msgs[0] || msgs[2] != msgs[0] {
		t.Fatalf("messages differ: %q", msgs)
	}
	// The right password with the username in another case still works.
	if code := b.Do("POST", "/auth/local/password", map[string]string{"username": " SELIN ", "password": a.Password}, nil); code != http.StatusOK {
		t.Fatalf("right password: %d", code)
	}
}

// Spec §3.4: 5 failures lock for 15 min, doubling; the lock is not visible to
// the person trying; Unlock clears it; a success resets the counter.
func TestLocalLockout(t *testing.T) {
	e := localEnv(t)
	a := e.LocalUser("can", "operator")
	b := e.NewBrowser()
	try := func(pw string) int {
		return b.Do("POST", "/auth/local/password", map[string]string{"username": "can", "password": pw}, nil)
	}
	for i := 0; i < 4; i++ {
		try("wrong wrong wrong wrong")
	}
	if code := try(a.Password); code != http.StatusOK {
		t.Fatalf("4 failures do not lock: %d", code)
	}
	try("wrong wrong wrong wrong") // the fifth
	u, _ := localauth.UserByUsername(context.Background(), e.DB, "can")
	if !u.Locked || u.LockedUntil == nil || time.Until(*u.LockedUntil) < 14*time.Minute || time.Until(*u.LockedUntil) > 16*time.Minute {
		t.Fatalf("after 5 failures: %+v", u)
	}
	if code := try(a.Password); code != http.StatusUnauthorized {
		t.Fatalf("locked user with the right password: %d, want the generic 401", code)
	}
	// The second lock is 30 min.
	if _, err := e.DB.Exec(context.Background(), `UPDATE local_users SET locked_until = now() - interval '1 second' WHERE username = 'can'`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		try("wrong wrong wrong wrong")
	}
	u, _ = localauth.UserByUsername(context.Background(), e.DB, "can")
	if !u.Locked || time.Until(*u.LockedUntil) < 29*time.Minute {
		t.Fatalf("second lock: %+v", u.LockedUntil)
	}
	if err := e.Local.Unlock(context.Background(), u.ID, localauth.CLIActor("host")); err != nil {
		t.Fatal(err)
	}
	if code := try(a.Password); code != http.StatusOK {
		t.Fatalf("after unlock: %d", code)
	}
	var kinds []string
	rows, _ := e.DB.Query(context.Background(), `SELECT action || ':' || actor_kind FROM activity_log WHERE action IN ('auth.locked','user.unlocked') ORDER BY at`)
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		kinds = append(kinds, k)
	}
	rows.Close()
	if strings.Join(kinds, ",") != "auth.locked:system,auth.locked:system,user.unlocked:cli" {
		t.Fatalf("activity: %v", kinds)
	}
}

// TOTP failures count toward the lockout too, a pending sign-in allows 5
// codes, and a code is never accepted twice (spec §3.2).
func TestLocalTOTPAtSignIn(t *testing.T) {
	e := localEnv(t)
	a := e.LocalUser("ayse", "viewer")
	now := time.Now().Add(30 * time.Second)
	if _, code := e.SignIn(a, now, ""); code != http.StatusOK {
		t.Fatalf("first sign-in: %d", code)
	}
	if _, code := e.SignIn(a, now, ""); code != http.StatusUnauthorized {
		t.Fatalf("the same code again: %d, want 401", code)
	}
	if _, code := e.SignIn(a, now.Add(-60*time.Second), ""); code != http.StatusUnauthorized {
		t.Fatalf("an earlier code: %d, want 401", code)
	}
	// Recovery codes: single use.
	rc := a.RecoveryCodes[0]
	if _, code := e.SignIn(a, now, strings.ToLower(rc)); code != http.StatusOK {
		t.Fatalf("recovery code (typed in lower case): %d", code)
	}
	if _, code := e.SignIn(a, now, rc); code != http.StatusUnauthorized {
		t.Fatalf("a used recovery code: %d, want 401", code)
	}
	u, _ := localauth.UserByUsername(context.Background(), e.DB, "ayse")
	if u.RecoveryLeft != 9 {
		t.Fatalf("recovery codes left: %d", u.RecoveryLeft)
	}
	// The pending sign-in ends after 5 codes.
	b := e.NewBrowser()
	if code := b.Do("POST", "/auth/local/password", map[string]string{"username": "ayse", "password": a.Password}, nil); code != http.StatusOK {
		t.Fatal(code)
	}
	if err := e.Local.Unlock(context.Background(), u.ID, localauth.CLIActor("t")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		b.Do("POST", "/auth/local/mfa", map[string]string{"code": "000000"}, nil)
	}
	var out struct {
		Error string `json:"error"`
	}
	b.Do("POST", "/auth/local/mfa", map[string]string{"code": "000000"}, &out)
	if !strings.Contains(out.Error, "expired") {
		t.Fatalf("after 5 codes: %q", out.Error)
	}
	u, _ = localauth.UserByUsername(context.Background(), e.DB, "ayse")
	if !u.Locked {
		t.Fatal("5 wrong codes lock the account")
	}
}

// Spec §3.4: 20 attempts a minute per address, across usernames, then 429.
// A server that terminates TLS itself ignores forwarded headers.
func TestLocalPerIPLimit(t *testing.T) {
	e := localEnv(t)
	b := e.NewBrowser()
	for i := 0; i < 20; i++ {
		b.Do("POST", "/auth/local/password", map[string]string{"username": "user" + string(rune('a'+i)), "password": "x"}, nil)
	}
	var out struct {
		Error string `json:"error"`
	}
	if code := b.Do("POST", "/auth/local/password", map[string]string{"username": "other", "password": "x"}, &out); code != http.StatusTooManyRequests {
		t.Fatalf("21st attempt: %d, want 429", code)
	}
	other := e.NewBrowser() // another address
	if code := other.Do("POST", "/auth/local/password", map[string]string{"username": "other", "password": "x"}, nil); code != http.StatusUnauthorized {
		t.Fatalf("another address: %d", code)
	}
	// Review v0.5 #6: entries the client puts in front of the proxy's own do
	// not make another address.
	spoof := e.NewBrowser()
	limited := 0
	for i := range 30 {
		spoof.Header.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d, 198.51.100.7", i+1))
		if spoof.Do("POST", "/auth/local/password", map[string]string{"username": "other", "password": "x"}, nil) == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 10 {
		t.Fatalf("30 attempts with a chosen first entry: %d limited, want 10", limited)
	}
	var ip string
	if err := e.DB.QueryRow(context.Background(), `SELECT details->>'ip' FROM activity_log WHERE action = 'auth.login_failed' ORDER BY at DESC LIMIT 1`).Scan(&ip); err != nil || ip != "198.51.100.7" {
		t.Fatalf("recorded address %q %v", ip, err)
	}
}

// Spec §10: an unknown username takes the time of a known one (within 10 %),
// with the real argon2id parameters.
func TestLocalUnknownUserTiming(t *testing.T) {
	if testing.Short() {
		t.Skip("argon2id at 64 MiB")
	}
	e := apitest.New(t, apitest.Options{Mode: config.AuthLocal, HashParams: &localauth.DefaultParams})
	e.LocalUser("timing", "viewer")
	e.Local.Limiter.PerMinute, e.Local.Limiter.PerHour = 1000, 1000
	ctx := context.Background()
	once := func(user string) time.Duration {
		start := time.Now()
		_, err := e.Local.PasswordStep(ctx, user, "not the password at all", localauth.Attempt{IP: "10.9.9.9"})
		d := time.Since(start)
		if err == nil {
			t.Fatal("a wrong password passed")
		}
		if _, err := e.DB.Exec(ctx, `UPDATE local_users SET failed_count = 0, locked_until = NULL`); err != nil {
			t.Fatal(err)
		}
		return d
	}
	low := func(ds []time.Duration) time.Duration {
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		var sum time.Duration
		for _, d := range ds[:7] {
			sum += d
		}
		return sum / 7
	}
	// Alternate the two, so load on the machine affects both alike, and
	// compare the fastest third of each: noise on a shared CI runner only
	// ever adds time, so the low end shows the work each path does. Load can
	// still move one round past the bound, either way (#231): measure again,
	// up to three rounds. A real difference, such as a skipped hash, is out
	// in every round.
	const rounds = 3
	var ratio float64
	for round := range rounds {
		var ks, us []time.Duration
		for range 21 {
			ks = append(ks, once("timing"))
			us = append(us, once("nobody-here"))
		}
		known, unknown := low(ks), low(us)
		ratio = float64(unknown) / float64(known)
		t.Logf("round %d, fastest third: known %s, unknown %s (ratio %.3f)", round+1, known, unknown, ratio)
		if ratio >= 0.9 && ratio <= 1.1 {
			return
		}
	}
	t.Fatalf("unknown/known timing ratio out of 10%% in %d rounds, last %.3f", rounds, ratio)
}

// Spec §3.3, §10: a link is single use, bound to the browser that opened it,
// voided by a new one, expires, and never reaches the logs.
func TestLocalSetupLinks(t *testing.T) {
	e := localEnv(t)
	ctx := context.Background()
	u, link, err := e.Local.CreateUser(ctx, localauth.NewUser{Username: "mert", DisplayName: "Mert Kaya"}, localauth.CLIActor("t"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, "https://olympos.test/setup#k=") {
		t.Fatalf("link %q: the token must be in the fragment", link)
	}
	token := link[strings.Index(link, "#k=")+3:]
	first := e.NewBrowser()
	if code := first.Do("POST", "/auth/local/setup/claim", map[string]string{"token": token}, nil); code != http.StatusOK {
		t.Fatalf("claim: %d", code)
	}
	if code := first.Do("POST", "/auth/local/setup/claim", map[string]string{"token": token}, nil); code != http.StatusOK {
		t.Fatalf("the same browser again (a reload): %d", code)
	}
	if code := e.NewBrowser().Do("POST", "/auth/local/setup/claim", map[string]string{"token": token}, nil); code != http.StatusGone {
		t.Fatalf("another browser: %d, want 410", code)
	}
	// A new link voids the old one, even mid-setup.
	link2, err := e.Local.IssueLink(ctx, u.ID, "invite", localauth.CLIActor("t"))
	if err != nil {
		t.Fatal(err)
	}
	if code := first.Do("POST", "/auth/local/setup/state", nil, nil); code != http.StatusGone {
		t.Fatalf("voided link: %d, want 410", code)
	}
	// Expiry.
	if _, err := e.DB.Exec(ctx, `UPDATE local_setup_tokens SET expires_at = now() - interval '1 second' WHERE used_at IS NULL AND voided_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	if code := e.NewBrowser().Do("POST", "/auth/local/setup/claim", map[string]string{"token": link2[strings.Index(link2, "#k=")+3:]}, nil); code != http.StatusGone {
		t.Fatalf("expired link: %d, want 410", code)
	}
	link3, err := e.Local.IssueLink(ctx, u.ID, "invite", localauth.CLIActor("t"))
	if err != nil {
		t.Fatal(err)
	}
	if _, codes := e.CompleteSetup(link3, "a perfectly fine passphrase here"); len(codes) != 10 {
		t.Fatalf("%d recovery codes", len(codes))
	}
	// Used: refused.
	if code := e.NewBrowser().Do("POST", "/auth/local/setup/claim", map[string]string{"token": link3[strings.Index(link3, "#k=")+3:]}, nil); code != http.StatusGone {
		t.Fatalf("used link: %d, want 410", code)
	}
	got, _ := localauth.GetUser(ctx, e.DB, u.ID)
	if got.Status != "active" || !got.MFAEnrolled || !got.PasswordSet {
		t.Fatalf("after setup: %+v", got)
	}
	for _, tok := range []string{token, link2, link3[strings.Index(link3, "#k=")+3:]} {
		if strings.Contains(e.LogBuf.String(), tok) {
			t.Fatal("a setup token is in the server log")
		}
	}
	var n int
	if err := e.DB.QueryRow(ctx, `SELECT count(*) FROM activity_log WHERE details::text LIKE '%' || $1 || '%'`, token).Scan(&n); err != nil || n != 0 {
		t.Fatalf("token in activity: %d %v", n, err)
	}
}

// The setup page's password step applies the policy, including the
// username rule.
func TestLocalSetupPasswordPolicy(t *testing.T) {
	e := localEnv(t)
	_, link, err := e.Local.CreateUser(context.Background(), localauth.NewUser{Username: "deniz"}, localauth.CLIActor("t"))
	if err != nil {
		t.Fatal(err)
	}
	b := e.NewBrowser()
	if code := b.Do("POST", "/auth/local/setup/claim", map[string]string{"token": link[strings.Index(link, "#k=")+3:]}, nil); code != http.StatusOK {
		t.Fatal(code)
	}
	for _, pw := range []string{"too short", "passwordpassword", "deniz deniz deniz deniz"} {
		if code := b.Do("POST", "/auth/local/setup/password", map[string]string{"password": pw}, nil); code != http.StatusUnprocessableEntity {
			t.Errorf("%q: %d, want 422", pw, code)
		}
	}
	// The authenticator step needs the password first.
	if code := b.Do("POST", "/auth/local/setup/totp", nil, nil); code != http.StatusConflict {
		t.Fatalf("totp before the password: %d, want 409", code)
	}
}

// Spec §3.3: a reset ends the user's sessions at once; a password reset
// makes the old password stop working and keeps the authenticator; an MFA
// reset keeps the password and needs a new authenticator; nobody resets
// themselves; the new password is not the old one.
func TestLocalResets(t *testing.T) {
	e := localEnv(t)
	ctx := context.Background()
	admin := e.LocalUser("yigit", "admin")
	selin := e.LocalUser("selin", "vault-maker")
	sess := e.LocalLogin(selin)
	if code := sess.Do("GET", "/api/v1/me", nil, nil); code != http.StatusOK {
		t.Fatal(code)
	}
	by := localauth.Actor{PrincipalID: &admin.Principal.ID, Name: "Yigit"}
	link, err := e.Local.IssueLink(ctx, selin.User.ID, "password_reset", by)
	if err != nil {
		t.Fatal(err)
	}
	if code := sess.Do("GET", "/api/v1/me", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("session after a password reset: %d, want 401", code)
	}
	b := e.NewBrowser()
	if code := b.Do("POST", "/auth/local/password", map[string]string{"username": "selin", "password": selin.Password}, nil); code != http.StatusUnauthorized {
		t.Fatalf("old password after the reset: %d, want 401", code)
	}
	// Same password again is refused; a new one completes the reset.
	claim := e.NewBrowser()
	claim.Do("POST", "/auth/local/setup/claim", map[string]string{"token": link[strings.Index(link, "#k=")+3:]}, nil)
	if code := claim.Do("POST", "/auth/local/setup/password", map[string]string{"password": selin.Password}, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("the previous password: %d, want 422", code)
	}
	var done struct {
		Done bool `json:"done"`
	}
	if code := claim.Do("POST", "/auth/local/setup/password", map[string]string{"password": "a brand new passphrase for 2026"}, &done); code != http.StatusOK || !done.Done {
		t.Fatalf("new password: %d %+v", code, done)
	}
	selin.Password = "a brand new passphrase for 2026"
	// The authenticator's next code was used by the first sign-in: a
	// recovery code proves the same.
	if _, code := e.SignIn(selin, time.Now(), selin.RecoveryCodes[0]); code != http.StatusOK {
		t.Fatalf("sign-in with the new password and the same second factor: %d", code)
	}
	// MFA reset: the old authenticator and recovery codes stop working.
	link, err = e.Local.IssueLink(ctx, selin.User.ID, "mfa_reset", by)
	if err != nil {
		t.Fatal(err)
	}
	if _, code := e.SignIn(selin, time.Now(), selin.RecoveryCodes[1]); code != http.StatusUnauthorized {
		t.Fatalf("old recovery code after an MFA reset: %d", code)
	}
	key, codes := e.CompleteSetup(link, "")
	if key == "" || key == selin.Key || len(codes) != 10 {
		t.Fatal("an MFA reset enrolls a new authenticator with new codes")
	}
	// Nobody resets themselves from the admin side.
	if _, err := e.Local.IssueLink(ctx, admin.User.ID, "password_reset", by); err != localauth.ErrSelf {
		t.Fatalf("self reset: %v, want ErrSelf", err)
	}
	// The CLI may (the recovery path).
	if _, err := e.Local.IssueLink(ctx, admin.User.ID, "mfa_reset", localauth.CLIActor("host")); err != nil {
		t.Fatalf("CLI reset: %v", err)
	}
}

// Rehash at sign-in when the parameters change (spec §3.1).
func TestLocalRehashOnSignIn(t *testing.T) {
	e := localEnv(t)
	a := e.LocalUser("ozan", "viewer")
	raised := localauth.Params{MemoryKiB: 9 * 1024, Time: 2, Threads: 1}
	h, err := localauth.NewHasher(raised, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	e.Local.Hasher = h
	if _, code := e.SignIn(a, time.Now().Add(30*time.Second), ""); code != http.StatusOK {
		t.Fatalf("sign-in with the old parameters: %d", code)
	}
	var phc string
	if err := e.DB.QueryRow(context.Background(), `SELECT password_hash FROM local_users WHERE username = 'ozan'`).Scan(&phc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(phc, "$m=9216,t=2,p=1$") {
		t.Fatalf("not rehashed: %s", phc)
	}
}

// Pre-session CSRF (decision 20): without the token, or cross-origin, a
// sign-in POST is refused.
func TestLocalLoginCSRF(t *testing.T) {
	e := localEnv(t)
	b := e.NewBrowser()
	csrf := b.CSRF
	b.CSRF = ""
	if code := b.Do("POST", "/auth/local/password", map[string]string{"username": "a", "password": "b"}, nil); code != http.StatusForbidden {
		t.Fatalf("without the token: %d", code)
	}
	b.CSRF = csrf
	b.Header.Set("Origin", "https://evil.example")
	if code := b.Do("POST", "/auth/local/password", map[string]string{"username": "a", "password": "b"}, nil); code != http.StatusForbidden {
		t.Fatalf("cross-origin: %d", code)
	}
}

// The local routes and the setup page do not exist in entra mode.
func TestLocalRoutesOnlyInLocalMode(t *testing.T) {
	e := apitest.New(t, apitest.Options{})
	for _, p := range []string{"/auth/local/state", "/setup"} {
		if code := status(t, e, "GET", p); code != http.StatusNotFound {
			t.Errorf("entra mode: GET %s = %d, want 404", p, code)
		}
	}
	if code := status(t, e, "POST", "/auth/local/password"); code != http.StatusNotFound {
		t.Errorf("entra mode: POST /auth/local/password = %d", code)
	}
	l := localEnv(t)
	if code := status(t, l, "GET", "/setup"); code != http.StatusOK {
		t.Errorf("local mode: GET /setup = %d (the SPA page)", code)
	}
}

// Spec §10 content safety: passwords, TOTP keys and codes, recovery codes
// and setup tokens never reach the log, activity or the notification outbox.
func TestLocalContentSafety(t *testing.T) {
	e := localEnv(t)
	a := e.LocalUser("canary", "admin")
	e.LocalLogin(a)
	_, link, err := e.Local.CreateUser(context.Background(), localauth.NewUser{Username: "second"}, localauth.Actor{PrincipalID: &a.Principal.ID, Name: "Canary"})
	if err != nil {
		t.Fatal(err)
	}
	secrets := append([]string{a.Password, strings.ReplaceAll(a.Key, " ", ""), a.Key, link[strings.Index(link, "#k=")+3:]}, a.RecoveryCodes...)
	var dump string
	rows, _ := e.DB.Query(context.Background(), `SELECT details::text FROM activity_log UNION ALL SELECT payload::text FROM outbox`)
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		dump += s + "\n"
	}
	rows.Close()
	dump += e.LogBuf.String()
	for _, s := range secrets {
		if strings.Contains(dump, s) {
			t.Fatalf("a secret value (%d chars) reached the log, activity or outbox", len(s))
		}
	}
	if !strings.Contains(dump, `"second"`) || !strings.Contains(dump, "Signed in") {
		t.Fatal("the dump is empty: the check proves nothing")
	}
}
