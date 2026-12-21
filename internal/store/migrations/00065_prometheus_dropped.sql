-- +goose Up
-- Metrics (security review v0.11, finding 3): how many Prometheus instances
-- the agent's last report, or the server, left out, so that Settings ›
-- Clusters & agents can say so. A report keeps every operator instance
-- before annotation-only ones, and the server never drops the instance in
-- use.
CREATE TABLE prometheus_reports (
  cluster_id  uuid PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
  dropped     integer NOT NULL DEFAULT 0 CHECK (dropped >= 0),
  reported_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE prometheus_reports;
