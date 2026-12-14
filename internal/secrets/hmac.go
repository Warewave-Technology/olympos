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

// Fingerprint returns the display form hm:xxxx·xxxx·xxxx (first 12 hex
// chars) of HMAC(key, value), with no domain. Change items no longer use it
// (see ChangeItemFingerprint); the reuse checks still compute it in memory
// to compare with items stored before v0.8 (fingerprint_version 1).
func (f *Fingerprinter) Fingerprint(value []byte) string {
	m := hmac.New(sha256.New, f.key)
	m.Write(value)
	return display(m.Sum(nil))
}

// ChangeItemDomain is the Sum domain of a change item's fingerprint.
const ChangeItemDomain = "change-item"

// ChangeItemFingerprint returns the display form of
// Sum(ChangeItemDomain, vaultID ‖ 0 ‖ mount ‖ 0 ‖ path ‖ 0 ‖ key ‖ 0 ‖ value):
// the fingerprint of a value bound to where it goes, so it compares only
// with values of the same key on the same vault (docs/security-review-v0.8.md,
// findings 1 and 4). Mount, path and key never hold a NUL (ValidateItems).
// The value is written to the MAC as is, never copied.
func (f *Fingerprinter) ChangeItemFingerprint(vaultID, mount, path, key string, value []byte) string {
	m := hmac.New(sha256.New, f.key)
	for _, part := range []string{ChangeItemDomain, vaultID, mount, path, key} {
		m.Write([]byte(part))
		m.Write([]byte{0})
	}
	m.Write(value)
	return display(m.Sum(nil))
}

// display is the form hm:xxxx·xxxx·xxxx of the first 12 hex digits of mac.
func display(mac []byte) string {
	h := hex.EncodeToString(mac)[:12]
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
