package runnerwire

import "time"

// A runner renews its certificate only while it holds no stream: the
// server refuses RenewCert while a stream of the runner holds its claim,
// from every host, so that a copy of the runner's identity file cannot
// renew while the runner is online. The runner closes its stream first and
// connects again with the new certificate.
const (
	// RenewRefusedStreamOpen is in the message of the PermissionDenied
	// with which the server refuses such a renewal. The runner recognizes
	// it, and tries again once the claim has lapsed.
	RenewRefusedStreamOpen = "a stream of this runner is open, or ended without closing less than 35 seconds ago"
	// ClaimLapse is how long a stream's claim lasts without traffic on the
	// server (restorerunner.ClaimStaleAfter): a stream that ended without
	// closing, for example because the runner crashed, holds the runner
	// that long.
	ClaimLapse = 35 * time.Second
)
