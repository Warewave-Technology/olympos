-- +goose Up
-- Nothing changes going up. This migration exists for its Down, which
-- empties queue_snapshots before 00051's Down runs: that Down rebuilds each
-- snapshot as jsonb in one statement, and for snapshots near the 32 MiB
-- bound one PostgreSQL backend held about 1 GiB doing it, so the bundled
-- PostgreSQL (1 GiB) was OOM-killed (docs/security-review-v0.9.md finding
-- 32). 00051 is released, so its Down cannot change. A snapshot is only
-- the latest collection of a NATS cluster: the collector writes it again
-- within an interval, and the samples and history are elsewhere.
COMMENT ON TABLE queue_snapshots IS
  'The latest collection of each NATS cluster, written again every interval; a down migration empties it (00052).';

-- +goose Down
TRUNCATE queue_snapshots;
COMMENT ON TABLE queue_snapshots IS NULL;
