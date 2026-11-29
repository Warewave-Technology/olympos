package localauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// Params are argon2id parameters (spec §3.1: at least m=64 MiB, t=3, p=2).
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
}

// DefaultParams are the parameters new hashes use.
var DefaultParams = Params{MemoryKiB: 64 * 1024, Time: 3, Threads: 2}

const (
	saltLen = 16
	keyLen  = 32
)

// ErrBusy means every hashing slot stayed taken for the whole wait: the
// caller answers 429 with Retry-After (decision 13).
var ErrBusy = errors.New("too many password checks at once; try again in a moment")

// Hasher hashes and verifies passwords with argon2id. Each hash holds
// Params.MemoryKiB for its duration, so at most cap(slots) run at once and
// a request waits at most Wait for a slot (decision 13).
type Hasher struct {
	Params Params
	Wait   time.Duration
	slots  chan struct{}
	dummy  string
}

// NewHasher allows max hashes at once (default 4) and makes the dummy hash
// that unknown usernames are verified against.
func NewHasher(params Params, max int, wait time.Duration) (*Hasher, error) {
	if max <= 0 {
		max = 4
	}
	if wait <= 0 {
		wait = 2 * time.Second
	}
	h := &Hasher{Params: params, Wait: wait, slots: make(chan struct{}, max)}
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	d, err := h.hash(context.Background(), string(b))
	if err != nil {
		return nil, err
	}
	h.dummy = d
	return h, nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	t := time.NewTimer(h.Wait)
	defer t.Stop()
	select {
	case h.slots <- struct{}{}:
		return nil
	case <-t.C:
		return ErrBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.slots }

// Hash returns the PHC string of password (already NFKC-normalised).
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	return h.hash(ctx, password)
}

func (h *Hasher) hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, h.Params.Time, h.Params.MemoryKiB, h.Params.Threads, keyLen)
	h.release()
	return encodePHC(h.Params, salt, key), nil
}

// Verify checks password against a PHC string. An empty phc (an unknown
// user, or one without a password yet) is verified against the dummy hash,
// with the same work, and never matches. rehash reports that the stored
// parameters differ from the current ones.
func (h *Hasher) Verify(ctx context.Context, password, phc string) (ok, rehash bool, err error) {
	known := phc != ""
	if !known {
		phc = h.dummy
	}
	p, salt, want, perr := decodePHC(phc)
	if perr != nil {
		// A corrupt stored hash still costs a dummy verification.
		p, salt, want, _ = decodePHC(h.dummy)
		known = false
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, uint32(len(want)))
	h.release()
	ok = subtle.ConstantTimeCompare(got, want) == 1 && known
	return ok, ok && p != h.Params, perr
}

func encodePHC(p Params, salt, key []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.MemoryKiB, p.Time, p.Threads,
		b64.EncodeToString(salt), b64.EncodeToString(key))
}

func decodePHC(s string) (p Params, salt, key []byte, err error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return p, nil, nil, errors.New("not an argon2id PHC string")
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return p, nil, nil, errors.New("unsupported argon2 version")
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.MemoryKiB, &p.Time, &p.Threads); err != nil {
		return p, nil, nil, fmt.Errorf("argon2 parameters: %w", err)
	}
	// Bounds keep a tampered row from making a verification run for hours.
	if p.MemoryKiB < 8*1024 || p.MemoryKiB > 1024*1024 || p.Time < 1 || p.Time > 16 || p.Threads < 1 {
		return p, nil, nil, errors.New("argon2 parameters out of range")
	}
	b64 := base64.RawStdEncoding
	if salt, err = b64.DecodeString(parts[4]); err != nil || len(salt) < 8 {
		return p, nil, nil, errors.New("argon2 salt")
	}
	if key, err = b64.DecodeString(parts[5]); err != nil || len(key) < 16 {
		return p, nil, nil, errors.New("argon2 key")
	}
	return p, salt, key, nil
}
