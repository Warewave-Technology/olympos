package gateway

import (
	"time"

	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/tunnel"
)

// SetHelloTimeout shortens the hello bound (tests only).
func SetHelloTimeout(g *Gateway, d time.Duration) { g.helloTimeout = d }

// SetAttachHooks sets functions called after a stream authenticated but
// before its hello (awaitingHello), and after it was registered and its
// identity checked again (attached). Set them before any client connects.
func SetAttachHooks(g *Gateway, awaitingHello, attached func(pki.IdentityRole)) {
	g.testHooks.awaitingHello = awaitingHello
	g.testHooks.attached = attached
}

// SetRunnerIntervals sets how often a runner stream is pinged and sent a
// ReconcileList (tests only). Set them before any runner connects.
func SetRunnerIntervals(g *Gateway, ping, reconcile time.Duration) {
	g.runnerPing = ping
	g.runnerReconcile = reconcile
}

// RunnerTunnelLimits are the limits a runner tunnel gets (tests only).
func RunnerTunnelLimits(g *Gateway) tunnel.Limits { return g.runnerTunnelLimits() }
