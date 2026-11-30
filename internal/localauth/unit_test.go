package localauth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

var cheap = Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1}

// Spec §3.1: argon2id with at least m=64 MiB, t=3, p=2, a 16-byte salt and
// the parameters in the PHC string; another password never verifies; a hash
// with other parameters asks for a rehash.
func TestArgon2idParams(t *testing.T) {
	if DefaultParams.MemoryKiB < 64*1024 || DefaultParams.Time < 3 || DefaultParams.Threads < 2 {
		t.Fatalf("default parameters below the spec: %+v", DefaultParams)
	}
	h, err := NewHasher(DefaultParams, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	phc, err := h.Hash(ctx, "a long enough passphrase")
	if err != nil {
		t.Fatal(err)
	}
	p, salt, key, err := decodePHC(phc)
	if err != nil || p != DefaultParams || len(salt) != 16 || len(key) != 32 || !strings.HasPrefix(phc, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("PHC %q: %+v %d %d %v", phc, p, len(salt), len(key), err)
	}
	if ok, rehash, err := h.Verify(ctx, "a long enough passphrase", phc); !ok || rehash || err != nil {
		t.Fatalf("verify: %v %v %v", ok, rehash, err)
	}
	if ok, _, _ := h.Verify(ctx, "a long enough passphrasE", phc); ok {
		t.Fatal("another password verified")
	}
	// Parameters raised later: the old hash still verifies and asks for a
	// rehash.
	old, _ := NewHasher(cheap, 2, 0)
	oldPHC, _ := old.Hash(ctx, "a long enough passphrase")
	if ok, rehash, _ := h.Verify(ctx, "a long enough passphrase", oldPHC); !ok || !rehash {
		t.Fatalf("old parameters: ok %v rehash %v", ok, rehash)
	}
	// An empty or corrupt stored hash never verifies.
	for _, bad := range []string{"", "$argon2id$v=19$m=1,t=1,p=1$AAAA$AAAA", "plain"} {
		if ok, _, _ := h.Verify(ctx, "a long enough passphrase", bad); ok {
			t.Fatalf("stored %q verified", bad)
		}
	}
}

// Decision 13: at most N hashes at once; the rest wait up to Wait, then
// ErrBusy.
func TestHasherConcurrencyLimit(t *testing.T) {
	h, err := NewHasher(cheap, 1, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	h.slots <- struct{}{} // one hash running
	if _, err := h.Hash(context.Background(), "x"); !errors.Is(err, ErrBusy) {
		t.Fatalf("with every slot taken: %v, want ErrBusy", err)
	}
	if _, _, err := h.Verify(context.Background(), "x", ""); !errors.Is(err, ErrBusy) {
		t.Fatalf("verify with every slot taken: %v, want ErrBusy", err)
	}
	<-h.slots
	h.Wait = 5 * time.Second
	var wg sync.WaitGroup
	var mu sync.Mutex
	peak, cur := 0, 0
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := h.acquire(context.Background()); err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			cur++
			peak = max(peak, cur)
			mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			mu.Lock()
			cur--
			mu.Unlock()
			h.release()
		}()
	}
	wg.Wait()
	if peak != 1 {
		t.Fatalf("%d hashes ran at once, limit 1", peak)
	}
}

// Spec §3.1: 14–128 characters after NFKC, the common list, no username or
// name in it, any Unicode, no composition rules.
func TestPasswordPolicy(t *testing.T) {
	ok := []string{
		"correct horse battery staple", // words only, no digits or symbols
		strings.Repeat("ş", 14),        // any Unicode
		strings.Repeat("x", 128),
	}
	for _, p := range ok {
		if err := CheckPassword(Normalize(p), "yigit", "Yiğit Başalma"); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
	bad := map[string]string{
		"short13chars!":                "at least 14",
		strings.Repeat("x", 129):       "at most 128",
		"passwordpassword":             "too common",
		"PasswordPassword":             "too common",
		"my name is yigit, ok, really": "username",
		"Başalma family secret phrase": "username or name",
		"ｐａｓｓｗｏｒｄｐａｓｓｗｏｒｄ":             "too common", // full-width: NFKC makes it the common one
	}
	for p, want := range bad {
		err := CheckPassword(Normalize(p), "yigit", "Yiğit Başalma")
		var pe *PolicyError
		if !errors.As(err, &pe) || !strings.Contains(pe.Reason, want) {
			t.Errorf("%q: %v, want %q", p, err, want)
		}
	}
	// Length counts characters after NFKC, not bytes.
	if err := CheckPassword(Normalize(strings.Repeat("ğ", 13)), "a", "b"); err == nil {
		t.Error("13 two-byte characters are 13 characters")
	}
}

// Spec §3.2: RFC 6238, ±1 step, a code of the last accepted step or earlier
// is refused.
func TestTOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA-1 secret, truncated to 6 digits.
	secret := []byte("12345678901234567890")
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		if got := totpAt(secret, ts/30); got != want {
			t.Errorf("t=%d: %s, want %s", ts, got, want)
		}
	}
	now := time.Unix(1_800_000_000, 0)
	step := TOTPStep(now)
	code := totpAt(secret, step)
	for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		if _, ok := VerifyTOTP(secret, code, -1, now.Add(d)); !ok {
			t.Errorf("code at offset %s refused", d)
		}
	}
	for _, d := range []time.Duration{-61 * time.Second, 61 * time.Second} {
		if _, ok := VerifyTOTP(secret, code, -1, now.Add(d)); ok {
			t.Errorf("code accepted %s away", d)
		}
	}
	got, ok := VerifyTOTP(secret, code, -1, now)
	if !ok || got != step {
		t.Fatalf("accepted step %d, want %d", got, step)
	}
	if _, ok := VerifyTOTP(secret, code, step, now); ok {
		t.Fatal("replay of the last accepted step")
	}
	if _, ok := VerifyTOTP(secret, totpAt(secret, step-1), step, now); ok {
		t.Fatal("an earlier step after a later one")
	}
	if _, ok := VerifyTOTP(secret, totpAt(secret, step+1), step, now); !ok {
		t.Fatal("the next step is accepted")
	}
	if c := TOTPCodeForTest(TOTPKey(secret), now); c != code {
		t.Fatalf("key round trip: %s vs %s", c, code)
	}
	if !strings.HasPrefix(TOTPURI(secret, "Olympos", "yigit@olympos.test"), "otpauth://totp/Olympos:yigit@olympos.test?") {
		t.Fatal(TOTPURI(secret, "Olympos", "yigit@olympos.test"))
	}
}

// Spec §3.2: 10 codes XXXX-XXXX, Crockford base32 (40 bits), all distinct.
func TestRecoveryCodes(t *testing.T) {
	codes := NewRecoveryCodes(RecoveryCodes)
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 9 || c[4] != '-' || strings.Trim(strings.ReplaceAll(c, "-", ""), crockford) != "" {
			t.Fatalf("code %q", c)
		}
		seen[c] = true
	}
	if len(codes) != 10 || len(seen) != 10 {
		t.Fatalf("%d codes, %d distinct", len(codes), len(seen))
	}
	if NormalizeRecoveryCode(" abcd-efgh ") != "ABCDEFGH" || NormalizeRecoveryCode("O1lI-0000") != "01110000" {
		t.Fatal("normalization")
	}
}

// Spec §3.4: 20 a minute and 200 an hour per address; other addresses are
// not affected; the window slides.
func TestIPLimiter(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewIPLimiter()
	l.Now = func() time.Time { return now }
	for i := range 20 {
		if !l.Allow("10.0.0.1") {
			t.Fatalf("attempt %d refused", i+1)
		}
	}
	if l.Allow("10.0.0.1") {
		t.Fatal("21st attempt in a minute allowed")
	}
	if !l.Allow("10.0.0.2") {
		t.Fatal("another address is limited")
	}
	for i := 0; i < 9; i++ {
		now = now.Add(61 * time.Second)
		for range 20 {
			l.Allow("10.0.0.1")
		}
	}
	now = now.Add(61 * time.Second)
	if l.Allow("10.0.0.1") {
		t.Fatal("201st attempt in an hour allowed")
	}
	now = now.Add(time.Hour)
	if !l.Allow("10.0.0.1") {
		t.Fatal("an hour later the address may try again")
	}
}

// Review v0.5 #7: an IPv6 client is one /64, and the limiter keeps at most
// Max addresses, dropping the least recently seen first.
func TestIPLimiterBounds(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := NewIPLimiter()
	l.Now = func() time.Time { return now }
	for i := range 20 {
		if !l.Allow(fmt.Sprintf("2001:db8:1:2::%x", i+1)) {
			t.Fatalf("attempt %d from the /64 refused", i+1)
		}
	}
	if l.Allow("2001:db8:1:2:ffff::1") {
		t.Fatal("a 21st address of the same /64 is allowed")
	}
	if !l.Allow("2001:db8:1:3::1") || !l.Allow("::ffff:10.0.0.1") {
		t.Fatal("another /64 or an IPv4 address is limited")
	}

	l = &IPLimiter{PerMinute: 20, PerHour: 200, Max: 100, Now: func() time.Time { return now }}
	for range 20 {
		l.Allow("192.0.2.1")
	}
	for i := range 99 {
		now = now.Add(time.Millisecond)
		l.Allow(fmt.Sprintf("10.0.%d.%d", i/250, i%250))
	}
	if l.Allow("192.0.2.1") {
		t.Fatal("the full limiter forgot an address it had room for")
	}
	for i := range 10_000 {
		now = now.Add(time.Millisecond)
		l.Allow(fmt.Sprintf("10.1.%d.%d", i/250, i%250))
	}
	if n := l.size(); n > 100 {
		t.Fatalf("the limiter keeps %d addresses, want at most 100", n)
	}
	if !l.Allow("192.0.2.1") {
		t.Fatal("the least recently seen address was not dropped for 10,000 others")
	}
	// Expired addresses go without a full walk.
	now = now.Add(2 * time.Hour)
	l.Allow("198.51.100.1")
	if n := l.size(); n != 1 {
		t.Fatalf("after an hour: %d addresses, want 1", n)
	}
}

func TestLockDurations(t *testing.T) {
	for n, want := range map[int]time.Duration{0: 15 * time.Minute, 1: 30 * time.Minute, 2: time.Hour, 6: 16 * time.Hour, 7: 24 * time.Hour, 20: 24 * time.Hour} {
		if got := lockFor(n); got != want {
			t.Errorf("lock %d: %s, want %s", n, got, want)
		}
	}
}

func TestShortDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{30 * time.Minute: "30m", 8 * time.Hour: "8h", 24 * time.Hour: "24h", 7 * 24 * time.Hour: "7d", 90 * 24 * time.Hour: "90d", 90 * time.Second: "1m30s"} {
		if got := ShortDuration(d); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}
