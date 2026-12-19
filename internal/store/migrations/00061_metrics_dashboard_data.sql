-- +goose Up
-- Metrics, milestone M2 (SPEC §23.5): once a day per cluster and dashboard,
-- which of the dashboard's metric names the cluster's Prometheus has. Names
-- only, never a value: Metrics home's "data in".
CREATE TABLE metrics_dashboard_data (
  cluster_id   uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  dashboard_id text NOT NULL CHECK (dashboard_id ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  checked_at   timestamptz NOT NULL DEFAULT now(),
  found        text[] NOT NULL DEFAULT '{}',
  missing      text[] NOT NULL DEFAULT '{}',
  PRIMARY KEY (cluster_id, dashboard_id)
);

-- +goose Down
DROP TABLE metrics_dashboard_data;
