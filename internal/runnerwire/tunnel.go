package runnerwire

import (
	"time"
	"unicode/utf8"
)

// The limits of a runner tunnel, the same at both ends: the gateway's
// default (Gateway.RunnerTunnelLimits unset) and the runner's. A restore may
// send nothing for minutes (a long count(*) or index build), and a tunnel
// lasts the longest restore test plus a margin
// (docs/design/restore-tests.md).
const (
	TunnelIdle     = 30 * time.Minute
	TunnelLifetime = 24*time.Hour + 15*time.Minute
)

// MaxLogString bounds a string a runner sends (a run id, a code, a reason,
// a version) where the server logs it.
const MaxLogString = 128

// MaxBytes is the most memory or disk the server believes of a runner (1
// EiB): sums of what runners report stay far from the end of a bigint.
const MaxBytes = 1 << 60

// ClampBytes is a size a runner reported, within 0 and MaxBytes.
func ClampBytes(n int64) int64 { return min(max(n, 0), MaxBytes) }

// Clip cuts s to at most MaxLogString bytes, not inside a rune.
func Clip(s string) string {
	if len(s) <= MaxLogString {
		return s
	}
	n := MaxLogString
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
