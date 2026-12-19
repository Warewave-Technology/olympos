-- +goose Up
-- Metrics, milestone M4 (SPEC §23.6): Explore's history is the caller's last
-- queries in the activity log; this index keeps reading it cheap however
-- long the log grows (it is append-only and never purged).
CREATE INDEX activity_log_explore ON activity_log (actor_principal_id, at DESC) WHERE action = 'metrics.explore.query';

-- +goose Down
DROP INDEX activity_log_explore;
