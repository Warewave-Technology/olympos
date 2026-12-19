package queues

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Warewave-Technology/olympos/internal/store"
)

// Kinds of a failed collection (queue_collection_state.error_kind).
const (
	FailAgentOffline = "agent_offline"
	FailNoServer     = "no_server"
	FailError        = "error"
)

// CollectionLate is the API's collection_error of a cluster whose
// collection has not started for LateAfter (it is not stored).
const CollectionLate = "late"

// seenEvery is how often last_seen_at of a destination or reader moves:
// at most once an hour, so that a collection does not rewrite every row.
const seenEvery = time.Hour

// Outcome is one collection attempt of one cluster.
type Outcome struct {
	QueueClusterID uuid.UUID
	At             time.Time
	Duration       time.Duration
	// Snapshot is nil when nothing was read (the agent was offline, or the
	// collection failed).
	Snapshot *Snapshot
	// FailKind and Err say why no server answered ("" when one did).
	FailKind string
	Err      string
}

// WriteOutcome stores one attempt in one transaction (SPEC §21.4):
//   - always the collection state (failures counts the attempts in a row
//     in which no server answered);
//   - with a snapshot, the server samples (a server that did not answer as
//     a sample that is not up);
//   - when a server answered, the latest snapshot and the stream and
//     consumer samples.
//
// It returns the attempts in a row that have now failed (0 after one that
// worked).
func WriteOutcome(ctx context.Context, db *store.DB, o Outcome) (Streak, error) {
	failed := o.Snapshot == nil || o.Snapshot.Health == HealthDown
	if failed && o.FailKind == "" {
		o.FailKind = FailNoServer
		if o.Err == "" {
			o.Err = "no server answered"
		}
	}
	health := HealthDown
	if o.Snapshot != nil {
		health = o.Snapshot.Health
	}
	at := o.At.UTC()
	var st Streak
	// A snapshot is encoded and written one at a time, on a connection
	// closed after when it is big (writeSnapshot). The write slot is held
	// until the snapshot row is written, not while the samples are: they
	// hold no snapshot, and with many consumers they take several times as
	// long, which left the clusters the collector visits last uncollected
	// when the writes outlasted the interval (docs/security-review-v0.9.md
	// finding 31).
	//
	// The samples are written by at most MaxSampleWrites collections at
	// once: with every collection writing them together, PostgreSQL's
	// backends held about twice as much at the bounds
	// (docs/security-review-v0.9.md finding 37). That slot is taken first
	// and held to the end, so no connection waits for it.
	var parts *snapParts
	held := false
	release := func() {
		if held {
			held = false
			<-snapshotWrites
		}
	}
	defer release()
	if !failed {
		select {
		case sampleWrites <- struct{}{}:
			defer func() { <-sampleWrites }()
		case <-ctx.Done():
			return st, ctx.Err()
		}
		select {
		case snapshotWrites <- struct{}{}:
			held = true
		case <-ctx.Done():
			return st, ctx.Err()
		}
		p, err := marshalParts(o.Snapshot)
		if err != nil {
			return st, err
		}
		parts = &p
	}
	big := parts != nil && parts.size() >= BigSnapshotBytes
	conn, err := db.Acquire(ctx)
	if err != nil {
		return st, err
	}
	defer func() { doneWith(ctx, conn, big) }()
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if failed {
			// unanswered counts only the attempts that reached the
			// cluster's agent: one while the agent is offline neither
			// counts nor resets it.
			unanswered := 1
			if o.FailKind == FailAgentOffline {
				unanswered = 0
			}
			if err := tx.QueryRow(ctx, `INSERT INTO queue_collection_state AS s (queue_cluster_id, last_attempt_at, health, failures,
					unanswered, failing_since, error_kind, last_error)
				VALUES ($1, $2, 'down', 1, $5, $2, $3, $4)
				ON CONFLICT (queue_cluster_id) DO UPDATE SET last_attempt_at = EXCLUDED.last_attempt_at, health = 'down',
				  failures = s.failures + 1, unanswered = s.unanswered + EXCLUDED.unanswered,
				  failing_since = COALESCE(s.failing_since, EXCLUDED.failing_since),
				  error_kind = EXCLUDED.error_kind, last_error = EXCLUDED.last_error
				RETURNING failures, unanswered`,
				o.QueueClusterID, at, o.FailKind, clip(o.Err, 500), unanswered).Scan(&st.Failures, &st.Unanswered); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `INSERT INTO queue_collection_state (queue_cluster_id, last_attempt_at, last_success_at, health, failures)
				VALUES ($1, $2, $2, $3, 0)
				ON CONFLICT (queue_cluster_id) DO UPDATE SET last_attempt_at = EXCLUDED.last_attempt_at,
				  last_success_at = EXCLUDED.last_success_at, health = EXCLUDED.health, failures = 0, unanswered = 0,
				  failing_since = NULL, error_kind = '', last_error = ''`,
				o.QueueClusterID, at, string(health)); err != nil {
				return err
			}
		}
		if o.Snapshot == nil {
			return nil
		}
		if err := writeServerSamples(ctx, tx, o.QueueClusterID, at, o.Snapshot); err != nil {
			return err
		}
		if failed {
			return nil
		}
		if err := writeSnapshot(ctx, tx, o, *parts, at); err != nil {
			return err
		}
		// Written: the next snapshot may be encoded and written while
		// this one's samples are.
		parts = nil
		release()
		return writeDestinationSamples(ctx, tx, o.QueueClusterID, at, o.Snapshot)
	})
	return st, err
}

// Streak is a cluster's run of failed collections: Failures counts every
// attempt in a row in which no server answered, the agent being offline
// included; Unanswered only those that reached the agent
// (queue.collection_failed).
type Streak struct {
	Failures   int
	Unanswered int
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// storedSnapshot is a stored snapshot but its connections: the columns
// cluster, nodes, destinations, readers and slow_clients of
// queue_snapshots (written by marshalParts).
type storedSnapshot struct {
	Cluster      Cluster        `json:"cluster"`
	Nodes        []Node         `json:"nodes"`
	Destinations []Destination  `json:"destinations"`
	Readers      []Reader       `json:"readers"`
	SlowClients  []ClosedClient `json:"slow_clients,omitempty"`
}

// The database's memory for a snapshot (the v0.9.0-rc.6 lab test, defect
// P1: the bundled PostgreSQL, 1 GiB, was OOM-killed while Queues collected
// a cluster of 9,000 connections):
//   - writeSnapshot stores each part as json, which PostgreSQL checks but
//     does not parse into a tree as it did jsonb (15 to 30 times the
//     part's size): a backend writes a part in about 4 times its size;
//   - one snapshot is encoded and written at a time (snapshotWrites), not
//     one per collection under way (MaxCollections), so the server holds
//     one encoded snapshot at a time too;
//   - a backend that wrote or read a snapshot of BigSnapshotBytes or more
//     is closed after (doneWith): glibc's malloc keeps up to about twice
//     the largest allocation it freed, which in each of the pool's
//     connections added up to more than the database's memory.
var snapshotWrites = make(chan struct{}, 1)

// MaxSampleWrites is how many collections of a server write their snapshot
// and samples at once (sampleWrites); one of them writes its snapshot at a
// time.
const MaxSampleWrites = 2

var sampleWrites = make(chan struct{}, MaxSampleWrites)

// BigSnapshotBytes is the size of a snapshot's JSON from which the
// connection that wrote or read it is closed after.
const BigSnapshotBytes = 1 << 20

// doneWith gives conn back to the pool, or closes it when it moved a big
// snapshot: its backend then ends and gives its memory back to the system.
func doneWith(ctx context.Context, conn *pgxpool.Conn, big bool) {
	if !big {
		conn.Release()
		return
	}
	_ = conn.Hijack().Close(context.WithoutCancel(ctx))
}

// size is the parts' bytes in all.
func (p snapParts) size() int {
	return len(p.cluster) + len(p.nodes) + len(p.destinations) + len(p.readers) + len(p.slowClients) + len(p.clients)
}

// writeSnapshot stores the snapshot as json, each part in its column.
func writeSnapshot(ctx context.Context, tx pgx.Tx, o Outcome, p snapParts, at time.Time) error {
	s := o.Snapshot
	_, err := tx.Exec(ctx, `INSERT INTO queue_snapshots (queue_cluster_id, collected_at, health, servers_up, servers_expected, version,
			duration_ms, cluster, nodes, destinations, readers, slow_clients, clients, clients_total)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (queue_cluster_id) DO UPDATE SET collected_at = EXCLUDED.collected_at, health = EXCLUDED.health,
		  servers_up = EXCLUDED.servers_up, servers_expected = EXCLUDED.servers_expected, version = EXCLUDED.version,
		  duration_ms = EXCLUDED.duration_ms, cluster = EXCLUDED.cluster, nodes = EXCLUDED.nodes,
		  destinations = EXCLUDED.destinations, readers = EXCLUDED.readers, slow_clients = EXCLUDED.slow_clients,
		  clients = EXCLUDED.clients, clients_total = EXCLUDED.clients_total`,
		o.QueueClusterID, at, string(s.Health), s.Cluster.ServersUp, s.Cluster.ServersExpected, s.Cluster.Version,
		o.Duration.Milliseconds(), p.cluster, p.nodes, p.destinations, p.readers, p.slowClients, p.clients, s.ClientsTotal)
	return err
}

func nilIf[T comparable](up bool, v T) any {
	if !up {
		return nil
	}
	return v
}

func writeServerSamples(ctx context.Context, tx pgx.Tx, qc uuid.UUID, at time.Time, s *Snapshot) error {
	rows := make([][]any, 0, len(s.Nodes))
	seen := map[string]bool{}
	for _, n := range s.Nodes {
		if seen[n.Pod] {
			continue
		}
		seen[n.Pod] = true
		var apiErrors any
		if n.Up {
			var d struct {
				JSAPIErrors *int64 `json:"js_api_errors"`
			}
			if json.Unmarshal(n.Details, &d) == nil && d.JSAPIErrors != nil {
				apiErrors = *d.JSAPIErrors
			}
		}
		var started any
		if n.Up && n.StartedAt != nil {
			started = *n.StartedAt
		}
		rows = append(rows, []any{qc, at, started, nilIf(n.Up, n.MemoryBytes), nilIf(n.Up, n.InMsgs), nilIf(n.Up, n.OutMsgs),
			nilIf(n.Up, n.InBytes), nilIf(n.Up, n.OutBytes), nilIf(n.Up, n.SlowConsumers), nilIf(n.Up, n.StorageUsed),
			nilIf(n.Up, n.StorageMax), apiErrors, nilIf(n.Up, float32(n.CPU)), nilIf(n.Up, int32(min(n.Connections, 1<<31-1))),
			n.Up, n.Healthy, n.Pod})
	}
	if len(rows) == 0 {
		return nil
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"queue_server_samples"},
		[]string{"queue_cluster_id", "ts", "started_at", "mem_bytes", "in_msgs", "out_msgs", "in_bytes", "out_bytes", "slow_consumers",
			"storage_used", "storage_max", "js_api_errors", "cpu", "connections", "up", "healthy", "server"},
		pgx.CopyFromRows(rows))
	if err != nil {
		return fmt.Errorf("server samples: %w", err)
	}
	return nil
}

type destKey struct{ account, name string }
type readerKey struct {
	dest int64
	name string
}

// writeDestinationSamples numbers the streams and consumers it has not
// seen yet and writes one sample of each.
func writeDestinationSamples(ctx context.Context, tx pgx.Tx, qc uuid.UUID, at time.Time, s *Snapshot) error {
	dests, stale, err := internDestinations(ctx, tx, qc, at, s.Destinations)
	if err != nil {
		return err
	}
	// A consumer whose stream is not in the snapshot (its stream's servers
	// did not answer) still gets its stream's number.
	var extra []Destination
	for _, r := range s.Readers {
		if _, ok := dests[destKey{r.Account, r.Destination}]; !ok {
			extra = append(extra, Destination{Account: r.Account, Name: r.Destination, Kind: "stream"})
			dests[destKey{r.Account, r.Destination}] = 0
		}
	}
	if len(extra) > 0 {
		more, moreStale, err := internDestinations(ctx, tx, qc, at, extra)
		if err != nil {
			return err
		}
		for k, v := range more {
			dests[k] = v
		}
		stale = append(stale, moreStale...)
	}
	if len(stale) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE queue_destinations SET last_seen_at = $2 WHERE id = ANY($1)`, stale, at); err != nil {
			return err
		}
	}
	readers, err := internReaders(ctx, tx, at, s.Readers, dests)
	if err != nil {
		return err
	}

	srows := make([][]any, 0, len(s.Destinations))
	for _, d := range s.Destinations {
		id := dests[destKey{d.Account, d.Name}]
		srows = append(srows, []any{id, at, d.Messages, d.Bytes, d.FirstSeq, d.LastSeq, d.Leader})
	}
	if len(srows) > 0 {
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"queue_stream_samples"},
			[]string{"destination_id", "ts", "messages", "bytes", "first_seq", "last_seq", "leader"}, pgx.CopyFromRows(srows)); err != nil {
			return fmt.Errorf("stream samples: %w", err)
		}
	}
	crows := make([][]any, 0, len(s.Readers))
	for _, r := range s.Readers {
		id := readers[readerKey{dests[destKey{r.Account, r.Destination}], r.Name}]
		var ld, la any
		if r.LastDelivery != nil {
			ld = *r.LastDelivery
		}
		if r.LastAck != nil {
			la = *r.LastAck
		}
		crows = append(crows, []any{id, at, r.Backlog, r.Redelivered, r.Delivered, ld, la,
			int32(min(r.InFlight, 1<<31-1)), int32(min(r.Waiting, 1<<31-1))})
	}
	if len(crows) > 0 {
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"queue_consumer_samples"},
			[]string{"reader_id", "ts", "pending", "redelivered", "delivered", "last_delivery", "last_ack", "ack_pending", "waiting"},
			pgx.CopyFromRows(crows)); err != nil {
			return fmt.Errorf("consumer samples: %w", err)
		}
	}
	return nil
}

// internDestinations returns the number of each destination, adding those
// not numbered yet, and those whose last_seen_at is older than seenEvery.
func internDestinations(ctx context.Context, tx pgx.Tx, qc uuid.UUID, at time.Time, ds []Destination) (map[destKey]int64, []int64, error) {
	out := map[destKey]int64{}
	var stale []int64
	if len(ds) == 0 {
		return out, nil, nil
	}
	accs, names, kinds := make([]string, 0, len(ds)), make([]string, 0, len(ds)), make([]string, 0, len(ds))
	for _, d := range ds {
		accs, names, kinds = append(accs, d.Account), append(names, d.Name), append(kinds, d.Kind)
	}
	// Add the missing ones; a row that exists is left alone.
	if _, err := tx.Exec(ctx, `INSERT INTO queue_destinations (queue_cluster_id, account, name, kind, first_seen_at, last_seen_at)
		SELECT $1, a, n, k, $2, $2 FROM unnest($3::text[], $4::text[], $5::text[]) AS t(a, n, k)
		ORDER BY a, n
		ON CONFLICT (queue_cluster_id, account, name) DO NOTHING`, qc, at, accs, names, kinds); err != nil {
		return nil, nil, err
	}
	rows, err := tx.Query(ctx, `SELECT d.id, d.account, d.name, d.last_seen_at FROM queue_destinations d
		JOIN unnest($2::text[], $3::text[]) AS t(a, n) ON d.account = t.a AND d.name = t.n
		WHERE d.queue_cluster_id = $1`, qc, accs, names)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var k destKey
		var seen time.Time
		if err := rows.Scan(&id, &k.account, &k.name, &seen); err != nil {
			return nil, nil, err
		}
		out[k] = id
		if at.Sub(seen) >= seenEvery {
			stale = append(stale, id)
		}
	}
	return out, stale, rows.Err()
}

func internReaders(ctx context.Context, tx pgx.Tx, at time.Time, rs []Reader, dests map[destKey]int64) (map[readerKey]int64, error) {
	out := map[readerKey]int64{}
	if len(rs) == 0 {
		return out, nil
	}
	ids, names := make([]int64, 0, len(rs)), make([]string, 0, len(rs))
	for _, r := range rs {
		ids, names = append(ids, dests[destKey{r.Account, r.Destination}]), append(names, r.Name)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO queue_readers (destination_id, name, first_seen_at, last_seen_at)
		SELECT d, n, $1, $1 FROM unnest($2::bigint[], $3::text[]) AS t(d, n)
		ORDER BY d, n
		ON CONFLICT (destination_id, name) DO NOTHING`, at, ids, names); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT r.id, r.destination_id, r.name, r.last_seen_at FROM queue_readers r
		JOIN unnest($1::bigint[], $2::text[]) AS t(d, n) ON r.destination_id = t.d AND r.name = t.n`, ids, names)
	if err != nil {
		return nil, err
	}
	var stale []int64
	for rows.Next() {
		var id int64
		var k readerKey
		var seen time.Time
		if err := rows.Scan(&id, &k.dest, &k.name, &seen); err != nil {
			rows.Close()
			return nil, err
		}
		out[k] = id
		if at.Sub(seen) >= seenEvery {
			stale = append(stale, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(stale) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE queue_readers SET last_seen_at = $2 WHERE id = ANY($1)`, stale, at); err != nil {
			return nil, err
		}
	}
	return out, nil
}
