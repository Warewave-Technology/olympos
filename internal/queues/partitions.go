package queues

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// SampleTables are the daily-partitioned sample tables (migration 00049).
var SampleTables = []string{"queue_server_samples", "queue_stream_samples", "queue_consumer_samples"}

// partitionName is the partition of table for the UTC day of day.
func partitionName(table string, day time.Time) string {
	return table + "_p" + day.UTC().Format("20060102")
}

var partitionRe = regexp.MustCompile(`^(queue_(?:server|stream|consumer)_samples)_p(\d{8})$`)

func dayOf(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// EnsurePartitions creates the partitions of every sample table for the
// UTC days from from to to, both included, that do not exist yet. The
// collector and the maintenance loop both call it: a transaction-scoped
// advisory lock keeps them from creating one twice.
func EnsurePartitions(ctx context.Context, db *store.DB, from, to time.Time) error {
	return store.Tx(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, schedule.LockQueuesPartitions); err != nil {
			return err
		}
		for d := dayOf(from); !d.After(dayOf(to)); d = d.Add(24 * time.Hour) {
			for _, t := range SampleTables {
				name := partitionName(t, d)
				var exists bool
				if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, name).Scan(&exists); err != nil {
					return err
				}
				if exists {
					continue
				}
				// Names and bounds come from this code only (table from
				// SampleTables, the day formatted here).
				q := fmt.Sprintf(`CREATE TABLE %s PARTITION OF %s FOR VALUES FROM ('%s') TO ('%s')`,
					pgx.Identifier{name}.Sanitize(), pgx.Identifier{t}.Sanitize(),
					d.Format(time.RFC3339), d.Add(24*time.Hour).Format(time.RFC3339))
				if _, err := tx.Exec(ctx, q); err != nil {
					return fmt.Errorf("create partition %s: %w", name, err)
				}
			}
		}
		return nil
	})
}

// Partition is one daily partition of a sample table.
type Partition struct {
	Table, Name string
	Day         time.Time
}

// Partitions lists the partitions of the sample tables, oldest first.
func Partitions(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}) ([]Partition, error) {
	rows, err := q.Query(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = ANY($1) ORDER BY c.relname`, SampleTables)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Partition
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		m := partitionRe.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		d, err := time.Parse("20060102", m[2])
		if err != nil {
			continue
		}
		out = append(out, Partition{Table: m[1], Name: name, Day: d.UTC()})
	}
	return out, rows.Err()
}
