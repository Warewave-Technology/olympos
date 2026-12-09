package runnerwire

import "time"

// The limits of a runner tunnel, the same at both ends: the gateway's
// default (Gateway.RunnerTunnelLimits unset) and the runner's. A restore may
// send nothing for minutes (a long count(*) or index build), and a tunnel
// lasts the longest restore test plus a margin
// (docs/design/restore-tests.md).
const (
	TunnelIdle     = 30 * time.Minute
	TunnelLifetime = 24*time.Hour + 15*time.Minute
)
