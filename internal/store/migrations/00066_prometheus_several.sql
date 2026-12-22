-- +goose Up
-- Metrics (security review of the v0.11 fixes, finding 19): a cluster first
-- seen with several Prometheus objects waits for an admin, also once only
-- one of them is left. several remembers it until an admin chooses.
ALTER TABLE prometheus_reports ADD COLUMN several boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE prometheus_reports DROP COLUMN several;
