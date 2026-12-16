package queues

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Warewave-Technology/olympos/internal/testutil"
)

// loadSnapshot is a cluster of 3 servers with 50 streams of 20 consumers
// each, and 200 connections, at step i of a run.
func loadSnapshot(i int, start time.Time) *Snapshot {
	s := &Snapshot{Broker: "nats", Health: HealthHealthy, ClientsTotal: 200,
		Cluster: Cluster{Name: "load", Version: "2.11.17", ServersExpected: 3, ServersUp: 3,
			Details: json.RawMessage(`{"jetstream":true,"meta_leader":"nats-0","meta_cluster_size":3,"accounts":[{"name":"APP"}]}`)}}
	for n := range 3 {
		s.Nodes = append(s.Nodes, Node{Pod: fmt.Sprintf("nats-%d", n), Name: fmt.Sprintf("nats-%d", n), Up: true, Healthy: true,
			Version: "2.11.17", StartedAt: &start, CPU: 12.5, MemoryBytes: 512 << 20, Connections: 70, InMsgs: int64(i) * 1000,
			OutMsgs: int64(i) * 2000, InBytes: int64(i) << 20, OutBytes: int64(i) << 21, StorageUsed: 1 << 30, StorageMax: 10 << 30,
			Details: json.RawMessage(`{"routes":6,"route_peers":["nats-1","nats-2"],"js_api_errors":0,"js_api_total":1000}`)})
	}
	last := start.Add(time.Duration(i) * 30 * time.Second)
	for st := range 50 {
		name := fmt.Sprintf("STREAM_%02d", st)
		s.Destinations = append(s.Destinations, Destination{Account: "APP", Name: name, Kind: "stream", Messages: 100000,
			Bytes: 50 << 20, FirstSeq: int64(i) * 10, LastSeq: int64(i)*10 + 100000, Leader: fmt.Sprintf("nats-%d", st%3), Replicas: 3,
			MaxMessages: 1000000, MaxAge: 24 * time.Hour, Readers: 20, FromLeader: true,
			Details: json.RawMessage(`{"subjects":["` + strings.ToLower(name) + `.>"],"retention":"limits","discard":"old","storage":"file"}`)})
		for c := range 20 {
			s.Readers = append(s.Readers, Reader{Account: "APP", Destination: name, Name: fmt.Sprintf("consumer-%02d", c),
				Backlog: int64((i*7 + c) % 5000), InFlight: int64(c), MaxInFlight: 1000, Redelivered: int64(c % 3),
				Delivered: int64(i) * 10, Waiting: 1, LastDelivery: &last, LastAck: &last, Leader: fmt.Sprintf("nats-%d", c%3),
				FromLeader: true, Details: json.RawMessage(`{"type":"pull","durable":true,"ack_policy":"explicit","ack_wait":"30s"}`)})
		}
	}
	for c := range 200 {
		s.Clients = append(s.Clients, Client{Node: fmt.Sprintf("nats-%d", c%3), Account: "APP", CID: uint64(c), Name: fmt.Sprintf("worker-%d", c),
			IP: fmt.Sprintf("10.0.%d.%d", c/250, c%250), Port: 40000 + c, Lang: "go", Version: "1.37.0", Subs: 5,
			Subjects: []Subscription{{Subject: "stream_01.>", Queue: "workers"}}})
	}
	return s
}

// TestLoad14Days is the load test of SPEC §21.4 (docs/configuration.md ›
// queues): 50 streams × 20 consumers × 3 servers at 30 s for 14 days, and
// 90 days of hourly values. It writes an hour through WriteOutcome and the
// rest of the 14 days with SQL into the same tables, then measures them.
// It takes several minutes and about 6 GB: run it by hand with
// OLYMPOS_QUEUES_LOAD=1 go test -run TestLoad14Days -timeout 60m ./internal/queues/
func TestLoad14Days(t *testing.T) {
	if os.Getenv("OLYMPOS_QUEUES_LOAD") != "1" {
		t.Skip("set OLYMPOS_QUEUES_LOAD=1 to run the load test")
	}
	db := testutil.DB(t)
	ctx := context.Background()
	qc := mkQueueCluster(t, db, "load", "nats-0", "nats-1", "nats-2")
	now := time.Now().UTC()
	today := dayOf(now)
	first := today.Add(-14 * 24 * time.Hour)
	if err := EnsurePartitions(ctx, db, first, today.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}

	// One hour through the real write path, at the start of the 14 days.
	const perHour = 120
	began := time.Now()
	for i := range perHour {
		at := first.Add(time.Duration(i) * 30 * time.Second)
		if _, err := WriteOutcome(ctx, db, Outcome{QueueClusterID: qc, At: at, Duration: time.Second, Snapshot: loadSnapshot(i, first)}); err != nil {
			t.Fatal(err)
		}
	}
	perWrite := time.Since(began) / perHour
	t.Logf("write path: %d collections, %s per collection (1,000 consumers, 50 streams, 3 servers, 200 connections)", perHour, perWrite)

	// The rest of the 14 days, sample for sample, by SQL.
	began = time.Now()
	from := first.Add(time.Hour)
	for d := first; d.Before(today); d = d.Add(24 * time.Hour) {
		lo, hi := d, d.Add(24*time.Hour)
		if lo.Before(from) {
			lo = from
		}
		for _, q := range []string{
			`INSERT INTO queue_server_samples (queue_cluster_id, ts, started_at, mem_bytes, in_msgs, out_msgs, in_bytes, out_bytes,
				slow_consumers, storage_used, storage_max, js_api_errors, cpu, connections, up, healthy, server)
			 SELECT $1, ts, $2, 536870912 + (random()*1e6)::bigint, n*1000, n*2000, n*1048576, n*2097152, 0, 1073741824, 10737418240, 0,
				(random()*100)::real, 70, true, true, s
			 FROM generate_series($3::timestamptz, $4::timestamptz - interval '30 seconds', interval '30 seconds') WITH ORDINALITY AS g(ts, n),
				  unnest(ARRAY['nats-0','nats-1','nats-2']) AS s`,
			`INSERT INTO queue_stream_samples (destination_id, ts, messages, bytes, first_seq, last_seq, leader)
			 SELECT d.id, ts, 100000 + (random()*1000)::bigint, 52428800 + (random()*1e6)::bigint, n*10, n*10 + 100000,
				'nats-' || (d.id % 3)
			 FROM queue_destinations d, generate_series($3::timestamptz, $4::timestamptz - interval '30 seconds', interval '30 seconds')
				WITH ORDINALITY AS g(ts, n)
			 WHERE d.queue_cluster_id = $1 AND $2::timestamptz IS NOT NULL`,
			`INSERT INTO queue_consumer_samples (reader_id, ts, pending, redelivered, delivered, last_delivery, last_ack, ack_pending, waiting)
			 SELECT r.id, ts, (random()*5000)::bigint, (random()*3)::bigint, n*10, ts - interval '1 second', ts - interval '2 seconds',
				(random()*20)::int, 1
			 FROM queue_readers r JOIN queue_destinations d ON d.id = r.destination_id,
				generate_series($3::timestamptz, $4::timestamptz - interval '30 seconds', interval '30 seconds') WITH ORDINALITY AS g(ts, n)
			 WHERE d.queue_cluster_id = $1 AND $2::timestamptz IS NOT NULL`,
		} {
			if _, err := db.Exec(ctx, q, qc, first, lo, hi); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("bulk fill of 14 days: %s", time.Since(began).Round(time.Second))

	// Roll up the 14 days (the first pass of a new install does this).
	m := &Maintenance{DB: db, Log: discard(), Now: func() time.Time { return today }}
	began = time.Now()
	if err := m.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("rollup of 14 days: %s", time.Since(began).Round(time.Second))
	// An ordinary pass rolls up one hour.
	m.Now = func() time.Time { return today.Add(10 * time.Minute) }
	began = time.Now()
	if err := m.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("maintenance pass (the newest hour again): %s", time.Since(began).Round(time.Millisecond))

	// 76 more days of hourly values, so that 90 are kept.
	began = time.Now()
	hfrom, hto := today.Add(-90*24*time.Hour), first
	for _, q := range []string{
		`INSERT INTO queue_server_hourly (queue_cluster_id, server, hour, samples, up_samples, restarts, cpu_avg, cpu_max, mem_max,
			connections_max, in_msgs, out_msgs, in_bytes, out_bytes, slow_consumers, js_api_errors, storage_used_max, storage_max)
		 SELECT $1, s, h, 120, 120, 0, 12.5, 40, 536870912, 70, 120000, 240000, 125829120, 251658240, 0, 0, 1073741824, 10737418240
		 FROM generate_series($2::timestamptz, $3::timestamptz - interval '1 hour', interval '1 hour') h, unnest(ARRAY['nats-0','nats-1','nats-2']) s`,
		`INSERT INTO queue_stream_hourly (destination_id, hour, samples, messages_avg, messages_max, bytes_max, first_seq, last_seq, stored)
		 SELECT d.id, h, 120, 100000, 100500, 53428800, 1000, 101000, 1200
		 FROM queue_destinations d, generate_series($2::timestamptz, $3::timestamptz - interval '1 hour', interval '1 hour') h
		 WHERE d.queue_cluster_id = $1`,
		`INSERT INTO queue_consumer_hourly (reader_id, hour, samples, pending_avg, pending_max, ack_pending_max, waiting_max,
			redelivered_max, delivered, last_delivery, last_ack)
		 SELECT r.id, h, 120, 2500, 4999, 20, 1, 2, 1200, h + interval '59 minutes', h + interval '59 minutes'
		 FROM queue_readers r JOIN queue_destinations d ON d.id = r.destination_id,
			generate_series($2::timestamptz, $3::timestamptz - interval '1 hour', interval '1 hour') h
		 WHERE d.queue_cluster_id = $1`,
	} {
		if _, err := db.Exec(ctx, q, qc, hfrom, hto); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("hourly fill of 76 more days: %s", time.Since(began).Round(time.Second))
	if _, err := db.Exec(ctx, `VACUUM ANALYZE`); err != nil {
		t.Fatal(err)
	}

	// A chart's read: one consumer over 14 days, and over 90 days hourly.
	began = time.Now()
	var n int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM (SELECT ts, pending, ack_pending FROM queue_consumer_samples
		WHERE reader_id = (SELECT min(id) FROM queue_readers) AND ts >= $1) x`, first).Scan(&n); err != nil {
		t.Fatal(err)
	}
	t.Logf("one consumer, 14 days of samples: %d rows in %s", n, time.Since(began).Round(time.Millisecond))
	began = time.Now()
	if err := db.QueryRow(ctx, `SELECT count(*) FROM (SELECT hour, pending_max FROM queue_consumer_hourly
		WHERE reader_id = (SELECT min(id) FROM queue_readers)) x`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	t.Logf("one consumer, 90 days hourly: %d rows in %s", n, time.Since(began).Round(time.Millisecond))

	// Sizes: tables, their indexes and TOAST; a partitioned table is the
	// sum of its partitions.
	// pg_partition_tree lists nothing for a table that is not partitioned.
	rows, err := db.Query(ctx, `SELECT t, (SELECT count(*) FROM pg_partition_tree(t) WHERE isleaf AND relid <> t),
		COALESCE((SELECT sum(pg_total_relation_size(relid)) FROM pg_partition_tree(t))::bigint, pg_total_relation_size(t)),
		COALESCE((SELECT sum(c.reltuples) FROM pg_partition_tree(t) p JOIN pg_class c ON c.oid = p.relid WHERE p.isleaf)::bigint,
		  (SELECT reltuples::bigint FROM pg_class WHERE oid = t))
		FROM unnest(ARRAY['queue_snapshots','queue_collection_state','queue_destinations','queue_readers',
		  'queue_server_samples','queue_stream_samples','queue_consumer_samples',
		  'queue_server_hourly','queue_stream_hourly','queue_consumer_hourly']::regclass[]) AS t`)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	var lines []string
	for rows.Next() {
		var name string
		var parts int
		var size, tuples int64
		if err := rows.Scan(&name, &parts, &size, &tuples); err != nil {
			t.Fatal(err)
		}
		total += size
		lines = append(lines, fmt.Sprintf("%-24s %3d partition(s) %12d rows %9.1f MiB", name, parts, tuples, float64(size)/(1<<20)))
	}
	rows.Close()
	for _, l := range lines {
		t.Log(l)
	}
	t.Logf("total: %.2f GiB", float64(total)/(1<<30))
	var dbSize int64
	if err := db.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&dbSize); err != nil {
		t.Fatal(err)
	}
	t.Logf("database: %.2f GiB", float64(dbSize)/(1<<30))
}
