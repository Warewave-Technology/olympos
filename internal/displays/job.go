package displays

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// jobTick is how often the leader looks for displays gone offline.
const jobTick = 10 * time.Minute

// OfflineJob sends display.offline for a paired display not seen for
// OfflineAfter, once per spell (offline_since, cleared when the display is
// seen again), and deletes pairing codes older than an hour.
type OfflineJob struct {
	DB  *store.DB
	Log *slog.Logger
}

// Run runs Tick on the leader.
func (j *OfflineJob) Run(ctx context.Context) {
	schedule.RunLeader(ctx, j.DB, schedule.LockDisplays, jobTick, j.Log.With("loop", "displays"), j.Tick)
}

// Tick does one pass.
func (j *OfflineJob) Tick(ctx context.Context) error {
	if _, err := j.DB.Exec(ctx, `DELETE FROM display_pairings WHERE created_at < now() - interval '1 hour'`); err != nil {
		return err
	}
	return store.Tx(ctx, j.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE displays SET offline_since = now()
			WHERE token_hash IS NOT NULL AND revoked_at IS NULL AND token_expires_at > now() AND offline_since IS NULL
			  AND COALESCE(last_seen_at, paired_at) < now() - make_interval(secs => $1)
			RETURNING id, name, last_seen_at, last_seen_ip, offline_since`, OfflineAfter.Seconds())
		if err != nil {
			return err
		}
		type gone struct {
			id    uuid.UUID
			name  string
			seen  *time.Time
			ip    *string
			since time.Time
		}
		var all []gone
		for rows.Next() {
			var g gone
			if err := rows.Scan(&g.id, &g.name, &g.seen, &g.ip, &g.since); err != nil {
				rows.Close()
				return err
			}
			all = append(all, g)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, g := range all {
			last := "never since it was paired"
			if g.seen != nil {
				last = g.seen.UTC().Format("2006-01-02 15:04 UTC")
				if g.ip != nil {
					last = *g.ip + " · " + last
				}
			}
			d := &Display{ID: g.id, Name: g.name}
			if err := record(ctx, tx, nil, "display.offline", d, map[string]any{"last_seen_at": g.seen}); err != nil {
				return err
			}
			if err := emit(ctx, tx, notify.DisplayOffline, g.id.String()+":"+g.since.Format(time.RFC3339Nano), fmt.Sprintf("Display offline for 24 h: %s", g.name),
				map[string]string{"display": g.name, "last_seen": last}); err != nil {
				return err
			}
		}
		return nil
	})
}
