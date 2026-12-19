package clouds

import (
	"context"
	"log/slog"
	"time"

	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Maintenance keeps Clouds' history to its retention (SPEC §22.5): runs,
// deleted resources and gone subscriptions after 90 days.
type Maintenance struct {
	DB        *store.DB
	Log       *slog.Logger
	Retention time.Duration
}

// Run is the leader loop, hourly.
func (m *Maintenance) Run(ctx context.Context) {
	schedule.RunLeader(ctx, m.DB, schedule.LockCloudsMaintenance, time.Hour, m.Log, m.Tick)
}

// Tick deletes what is past the retention, and closes runs a server that
// stopped left running.
func (m *Maintenance) Tick(ctx context.Context) error {
	ret := m.Retention
	if ret <= 0 {
		ret = DefaultRetention
	}
	secs := ret.Seconds()
	for _, q := range []string{
		`DELETE FROM cloud_inventory_runs WHERE started_at < now() - make_interval(secs => $1)`,
		`DELETE FROM cloud_resources WHERE deleted_at < now() - make_interval(secs => $1)`,
		`DELETE FROM cloud_subscriptions WHERE gone_at < now() - make_interval(secs => $1)`,
		`DELETE FROM cloud_changes WHERE created_at < now() - make_interval(secs => $1)`,
		// The cost rows of a subscription that is gone (deleted above).
		`DELETE FROM metrics_daily m WHERE m.cluster_id IS NULL AND m.metric IN ('cloud.cost.actual', 'cloud.cost.amortized')
		   AND $1 > 0 AND NOT EXISTS (SELECT 1 FROM cloud_subscriptions s WHERE s.subscription_id = m.dims->>'subscription')`,
		// Resolved findings are kept, as internal/findings keeps them; a
		// resolved finding of a resource deleted past the retention goes.
		`DELETE FROM cloud_findings f WHERE f.state = 'resolved' AND f.resolved_at < now() - make_interval(secs => $1)
		   AND NOT EXISTS (SELECT 1 FROM cloud_resources r WHERE r.subscription_id = f.subscription_id AND r.resource_id = f.resource_id)`,
	} {
		if _, err := m.DB.Exec(ctx, q, secs); err != nil {
			return err
		}
	}
	// An acceptance that ended is cleared: the finding is open again.
	if _, err := m.DB.Exec(ctx, `UPDATE cloud_findings SET accepted_reason = '', accepted_until = NULL, accepted_by = NULL, accepted_at = NULL
		WHERE accepted_until <= now()`); err != nil {
		return err
	}
	_, err := m.DB.Exec(ctx, `UPDATE cloud_inventory_runs SET status = 'failed', finished_at = now(), error = 'The server stopped during the run.'
		WHERE status = 'running' AND started_at < now() - make_interval(secs => $1)`, (RunTimeout + 5*time.Minute).Seconds())
	return err
}
