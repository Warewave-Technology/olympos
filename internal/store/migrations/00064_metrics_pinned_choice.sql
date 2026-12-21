-- +goose Up
-- Metrics (security review v0.11, finding 1): the first automatic choice of
-- a cluster's Prometheus is pinned. A row with automatic true holds the
-- instance Olympos chose itself (chosen_by NULL); the cluster keeps it until
-- an admin chooses, and an instance found later is never used without an
-- admin, whatever its labels say.
ALTER TABLE metrics_cluster_settings
  ADD COLUMN automatic boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT metrics_cluster_settings_pinned CHECK (NOT automatic OR (instance_id IS NOT NULL AND chosen_by IS NULL));

-- +goose Down
ALTER TABLE metrics_cluster_settings DROP CONSTRAINT metrics_cluster_settings_pinned, DROP COLUMN automatic;
