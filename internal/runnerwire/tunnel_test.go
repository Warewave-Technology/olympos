package runnerwire

import (
	"testing"
	"time"
)

// Runner tunnels may be quiet for a long index build and last the longest
// restore test (24 h) plus 15 minutes (docs/design/restore-tests.md).
func TestTunnelLimits(t *testing.T) {
	if TunnelIdle != 30*time.Minute || TunnelLifetime != 24*time.Hour+15*time.Minute {
		t.Fatalf("idle %v, lifetime %v", TunnelIdle, TunnelLifetime)
	}
}
