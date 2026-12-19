-- +goose Up
-- When the latest collection of each NATS workload started, written as it
-- starts. The API counts a cluster as late from the later of this and the
-- start of the last stored attempt (queue_collection_state.last_attempt_at,
-- written only when a collection ends), so a cluster whose collections take
-- close to their 90 s timeout is not shown as late while one runs
-- (docs/security-review-v0.9.md finding 36).
ALTER TABLE queue_clusters ADD COLUMN collection_started_at timestamptz;

-- +goose Down
ALTER TABLE queue_clusters DROP COLUMN collection_started_at;
