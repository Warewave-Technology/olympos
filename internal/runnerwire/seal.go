// Package runnerwire holds what the server and the restore runner share on
// the RunnerGateway wire: the password seal, the ServerFailed codes and the
// tunnel limits.
package runnerwire

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"
	"strings"
)

// DiskReserve is the free disk a runner keeps on top of a test server's disk:
// it refuses to start one without it, so the server places tests by the
// free disk less this.
const DiskReserve = 1 << 30

// The HPKE suite is the one of the synthetic credentials: DHKEM(X25519,
// HKDF-SHA256), HKDF-SHA256, AES-256-GCM, base mode. Only the info string
// and the AAD differ, so a sealed credential can never open as a password.
const (
	sealInfo      = "olympos-restore-runner-v1"
	sealAADPrefix = "olympos-restore-run:"
	kemX25519     = 0x0020
)

// ServerFailedCodes are the codes of ServerFailed.code.
var ServerFailedCodes = []string{"docker_not_isolated", "docker_no_quota", "image_pull", "no_space", "container_exited", "disk_full", "oom_killed", "not_ready", "invalid_request", "internal", "image_unsupported"}

// DataPath is where a test server of engine keeps its data: the runner
// mounts the run's volume, the test's bounded disk, there. An image must
// keep its data there (image_unsupported). "" for an unknown engine.
func DataPath(engine string) string {
	switch engine {
	case "postgresql", "postgres":
		return "/var/lib/postgresql/data"
	case "clickhouse":
		return "/var/lib/clickhouse"
	}
	return ""
}

func sealAAD(runID, runnerID string) ([]byte, error) {
	// A ":" in either id would make two pairs of ids give the same AAD.
	if runID == "" || runnerID == "" || strings.Contains(runID, ":") || strings.Contains(runnerID, ":") {
		return nil, errors.New("runnerwire: run id and runner id must be non-empty and contain no \":\"")
	}
	return []byte(sealAADPrefix + runID + ":" + runnerID), nil
}

// SealPassword encrypts pw, the password of one restore server, to pub, the
// raw X25519 public key of the runner's current Connect stream, for one run
// on one runner. It returns the encapsulated key and the ciphertext.
func SealPassword(pub []byte, runID, runnerID string, pw []byte) (enc, ct []byte, err error) {
	aad, err := sealAAD(runID, runnerID)
	if err != nil {
		return nil, nil, err
	}
	pk, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("runnerwire: runner public key: %w", err)
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo))
	if err != nil {
		return nil, nil, fmt.Errorf("runnerwire: seal password: %w", err)
	}
	ct, err = sender.Seal(aad, pw)
	if err != nil {
		return nil, nil, fmt.Errorf("runnerwire: seal password: %w", err)
	}
	return enc, ct, nil
}

// OpenPassword decrypts what SealPassword sealed for runID on runnerID. The
// caller zeroes the result when done. priv comes from spec.GenerateKey.
func OpenPassword(priv hpke.PrivateKey, runID, runnerID string, enc, ct []byte) ([]byte, error) {
	aad, err := sealAAD(runID, runnerID)
	if err != nil {
		return nil, err
	}
	if priv == nil || priv.KEM().ID() != kemX25519 {
		return nil, errors.New("runnerwire: open password: key is not a DHKEM(X25519) key")
	}
	r, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfo))
	if err != nil {
		return nil, fmt.Errorf("runnerwire: open password: %w", err)
	}
	pt, err := r.Open(aad, ct)
	if err != nil {
		return nil, fmt.Errorf("runnerwire: open password: %w", err)
	}
	return pt, nil
}
