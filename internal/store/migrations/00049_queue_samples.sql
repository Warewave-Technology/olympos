-- +goose Up
-- Queues, milestone Q2 (SPEC §21.4, docs/design/queues-nats.md): what the
-- collector reads from the NATS monitoring ports. Everything hangs on
-- queue_clusters (Q1) and goes with it.

-- The latest snapshot per cluster: written by every collection in which at
-- least one server answered. data is the broker-neutral snapshot (cluster,
-- nodes, destinations, readers; internal/queues.Snapshot); clients the
-- connections, which are kept here only, never as history.
CREATE TABLE queue_snapshots (
  queue_cluster_id uuid PRIMARY KEY REFERENCES queue_clusters(id) ON DELETE CASCADE,
  collected_at     timestamptz NOT NULL,
  health           text NOT NULL CHECK (health IN ('healthy', 'degraded', 'down')),
  servers_up       integer NOT NULL,
  servers_expected integer NOT NULL,
  version          text NOT NULL DEFAULT '',
  duration_ms      integer NOT NULL,
  data             jsonb NOT NULL,
  clients          jsonb NOT NULL DEFAULT '[]',
  clients_total    integer NOT NULL DEFAULT 0
);

-- The state of collection per cluster, written by every attempt.
-- failures counts the attempts in a row in which no server answered
-- (queue.collection_failed, Q4, fires at 3); error_kind says why the last
-- one failed: agent_offline (the cluster's agent is not connected to this
-- server), no_server (no pod answered) or error (the collection itself
-- failed). health is that of the last attempt (down when it failed).
CREATE TABLE queue_collection_state (
  queue_cluster_id uuid PRIMARY KEY REFERENCES queue_clusters(id) ON DELETE CASCADE,
  last_attempt_at  timestamptz NOT NULL,
  last_success_at  timestamptz,
  health           text NOT NULL CHECK (health IN ('healthy', 'degraded', 'down')),
  failures         integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
  failing_since    timestamptz,
  error_kind       text NOT NULL DEFAULT '' CHECK (error_kind IN ('', 'agent_offline', 'no_server', 'error')),
  last_error       text NOT NULL DEFAULT ''
);

-- Destinations (streams, KV buckets, object stores) and readers
-- (consumers) get a number, so that the samples, of which there are many,
-- carry a bigint rather than three names. last_seen_at moves at most once
-- an hour; a row not seen for the hourly retention goes, with its samples.
CREATE TABLE queue_destinations (
  id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  queue_cluster_id uuid NOT NULL REFERENCES queue_clusters(id) ON DELETE CASCADE,
  account          text NOT NULL,
  name             text NOT NULL,
  kind             text NOT NULL,
  first_seen_at    timestamptz NOT NULL,
  last_seen_at     timestamptz NOT NULL,
  UNIQUE (queue_cluster_id, account, name)
);

CREATE TABLE queue_readers (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  destination_id bigint NOT NULL REFERENCES queue_destinations(id) ON DELETE CASCADE,
  name           text NOT NULL,
  first_seen_at  timestamptz NOT NULL,
  last_seen_at   timestamptz NOT NULL,
  UNIQUE (destination_id, name)
);

-- Samples: one row per server, stream and consumer per collection, kept 14
-- days (queues.sampleRetention).
--
-- These are the first partitioned tables of Olympos: RANGE on ts, one
-- partition per UTC day (queue_<kind>_samples_pYYYYMMDD). At 30 s, 50
-- streams with 20 consumers each make about 2.9 million consumer rows a day
-- (docs/configuration.md › queues gives the measured size). Retention by
-- DELETE would rewrite and vacuum that much every day; dropping the oldest
-- day's partition removes it at once, leaves no dead rows behind and needs
-- no vacuum. The leader loop of LockQueuesMaintenance creates the
-- partitions of today and the next two days and drops those past the
-- retention; the collector creates today's and tomorrow's itself before it
-- writes, so a missing partition never loses a sample. There is no default
-- partition: a row whose day has no partition fails rather than landing in
-- a partition that would block creating that day later.
--
-- Columns are ordered 8-byte first so that no padding is stored.
CREATE TABLE queue_server_samples (
  queue_cluster_id uuid NOT NULL REFERENCES queue_clusters(id) ON DELETE CASCADE,
  ts               timestamptz NOT NULL,
  started_at       timestamptz,
  mem_bytes        bigint,
  in_msgs          bigint,
  out_msgs         bigint,
  in_bytes         bigint,
  out_bytes        bigint,
  slow_consumers   bigint,
  storage_used     bigint,
  storage_max      bigint,
  js_api_errors    bigint,
  cpu              real,
  connections      integer,
  up               boolean NOT NULL,
  healthy          boolean NOT NULL,
  -- server is the pod.
  server           text NOT NULL,
  PRIMARY KEY (queue_cluster_id, server, ts)
) PARTITION BY RANGE (ts);

CREATE TABLE queue_stream_samples (
  destination_id bigint NOT NULL REFERENCES queue_destinations(id) ON DELETE CASCADE,
  ts             timestamptz NOT NULL,
  messages       bigint NOT NULL,
  bytes          bigint NOT NULL,
  first_seq      bigint NOT NULL,
  last_seq       bigint NOT NULL,
  -- leader: the server that led the stream (leader changes on 2.10, which
  -- has no leader_since, are found by comparing samples).
  leader         text NOT NULL DEFAULT '',
  PRIMARY KEY (destination_id, ts)
) PARTITION BY RANGE (ts);

CREATE TABLE queue_consumer_samples (
  reader_id     bigint NOT NULL REFERENCES queue_readers(id) ON DELETE CASCADE,
  ts            timestamptz NOT NULL,
  -- pending: not yet delivered (num_pending); delivered: the consumer
  -- sequence, redeliveries included.
  pending       bigint NOT NULL,
  redelivered   bigint NOT NULL,
  delivered     bigint NOT NULL,
  last_delivery timestamptz,
  last_ack      timestamptz,
  ack_pending   integer NOT NULL,
  waiting       integer NOT NULL,
  PRIMARY KEY (reader_id, ts)
) PARTITION BY RANGE (ts);

-- Hourly values, kept 90 days (queues.hourlyRetention), rolled up from the
-- samples by the same leader loop. A counter's value is its increase in the
-- hour (a counter that went down, a server restart, counts from zero);
-- gauges keep their average and maximum. samples is how many samples the
-- hour had.
CREATE TABLE queue_server_hourly (
  queue_cluster_id uuid NOT NULL REFERENCES queue_clusters(id) ON DELETE CASCADE,
  server           text NOT NULL,
  hour             timestamptz NOT NULL,
  samples          integer NOT NULL,
  up_samples       integer NOT NULL,
  restarts         integer NOT NULL,
  cpu_avg          real,
  cpu_max          real,
  mem_max          bigint,
  connections_max  integer,
  in_msgs          bigint,
  out_msgs         bigint,
  in_bytes         bigint,
  out_bytes        bigint,
  slow_consumers   bigint,
  js_api_errors    bigint,
  storage_used_max bigint,
  storage_max      bigint,
  PRIMARY KEY (queue_cluster_id, server, hour)
);

CREATE TABLE queue_stream_hourly (
  destination_id bigint NOT NULL REFERENCES queue_destinations(id) ON DELETE CASCADE,
  hour           timestamptz NOT NULL,
  samples        integer NOT NULL,
  messages_avg   bigint NOT NULL,
  messages_max   bigint NOT NULL,
  bytes_max      bigint NOT NULL,
  -- first_seq and last_seq at the end of the hour; stored: the increase of
  -- last_seq (messages stored in the hour).
  first_seq      bigint NOT NULL,
  last_seq       bigint NOT NULL,
  stored         bigint NOT NULL,
  PRIMARY KEY (destination_id, hour)
);

CREATE TABLE queue_consumer_hourly (
  reader_id       bigint NOT NULL REFERENCES queue_readers(id) ON DELETE CASCADE,
  hour            timestamptz NOT NULL,
  samples         integer NOT NULL,
  pending_avg     bigint NOT NULL,
  pending_max     bigint NOT NULL,
  ack_pending_max integer NOT NULL,
  waiting_max     integer NOT NULL,
  redelivered_max bigint NOT NULL,
  -- delivered: deliveries in the hour (the increase of the consumer
  -- sequence).
  delivered       bigint NOT NULL,
  last_delivery   timestamptz,
  last_ack        timestamptz,
  PRIMARY KEY (reader_id, hour)
);

-- Retention deletes hourly rows by hour across all clusters.
CREATE INDEX queue_server_hourly_hour ON queue_server_hourly (hour);
CREATE INDEX queue_stream_hourly_hour ON queue_stream_hourly (hour);
CREATE INDEX queue_consumer_hourly_hour ON queue_consumer_hourly (hour);

-- +goose Down
DROP TABLE queue_consumer_hourly;
DROP TABLE queue_stream_hourly;
DROP TABLE queue_server_hourly;
DROP TABLE queue_consumer_samples;
DROP TABLE queue_stream_samples;
DROP TABLE queue_server_samples;
DROP TABLE queue_readers;
DROP TABLE queue_destinations;
DROP TABLE queue_collection_state;
DROP TABLE queue_snapshots;
