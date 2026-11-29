package secrets

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// Fingerprinter computes HMAC-SHA256 fingerprints of secret values so a
// checker can compare values without seeing them. Never a plain hash.
type Fingerprinter struct {
	key []byte
}

// NewFingerprinter takes ownership of key (loaded from Key Vault).
func NewFingerprinter(key []byte) (*Fingerprinter, error) {
	if len(key) < 32 {
		return nil, errors.New("hmac key must be at least 32 bytes")
	}
	return &Fingerprinter{key: key}, nil
}

// Fingerprint returns the display form hm:xxxx·xxxx·xxxx (first 12 hex chars).
func (f *Fingerprinter) Fingerprint(value []byte) string {
	m := hmac.New(sha256.New, f.key)
	m.Write(value)
	h := hex.EncodeToString(m.Sum(nil))[:12]
	return "hm:" + h[0:4] + "·" + h[4:8] + "·" + h[8:12]
}

// Sum returns the full HMAC-SHA256 of value in domain, hex-encoded: a
// lookup key for one-time tokens and recovery codes, which must not be
// truncated like a display fingerprint. The domain keeps one kind of value
// from matching another kind's rows.
func (f *Fingerprinter) Sum(domain string, value []byte) string {
	m := hmac.New(sha256.New, f.key)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write(value)
	return hex.EncodeToString(m.Sum(nil))
}
