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
	} {
		if _, err := m.DB.Exec(ctx, q, secs); err != nil {
			return err
		}
	}
	_, err := m.DB.Exec(ctx, `UPDATE cloud_inventory_runs SET status = 'failed', finished_at = now(), error = 'The server stopped during the run.'
		WHERE status = 'running' AND started_at < now() - make_interval(secs => $1)`, (RunTimeout + 5*time.Minute).Seconds())
	return err
}
