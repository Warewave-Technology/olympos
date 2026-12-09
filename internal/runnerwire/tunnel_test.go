package runnerwire

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Runner tunnels may be quiet for a long index build and last the longest
// restore test (24 h) plus 15 minutes (docs/design/restore-tests.md).
func TestTunnelLimits(t *testing.T) {
	if TunnelIdle != 30*time.Minute || TunnelLifetime != 24*time.Hour+15*time.Minute {
		t.Fatalf("idle %v, lifetime %v", TunnelIdle, TunnelLifetime)
	}
}

func TestClip(t *testing.T) {
	long := strings.Repeat("a", 500)
	if got := Clip(long); got != long[:MaxLogString] {
		t.Fatalf("clipped to %d bytes", len(got))
	}
	if got := Clip("short"); got != "short" {
		t.Fatalf("short: %q", got)
	}
	// Never in the middle of a rune.
	s := strings.Repeat("a", MaxLogString-1) + "ö" + "tail"
	if got := Clip(s); got != strings.Repeat("a", MaxLogString-1) || !utf8.ValidString(got) {
		t.Fatalf("rune cut: %q", got[len(got)-4:])
	}
}
