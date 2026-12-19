-- +goose Up
-- Metrics, milestone M1 (SPEC §23.2, docs/design/metrics-prometheus.md):
-- the Prometheus instances each agent found, and an admin's choice per
-- cluster. No metric is ever stored.

-- The agent's full replacement. instance_id is the agent's id of the
-- instance (sha256 of cluster, kind, namespace and name), which the server
-- recomputes and sends back in OpenPrometheus.
CREATE TABLE prometheus_instances (
  cluster_id            uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  instance_id           text NOT NULL CHECK (instance_id ~ '^[0-9a-f]{32}$'),
  kind                  text NOT NULL CHECK (kind IN ('operator', 'annotation')),
  namespace             text NOT NULL,
  name                  text NOT NULL,
  service               text NOT NULL,
  port                  integer NOT NULL CHECK (port BETWEEN 0 AND 65535),
  route_prefix          text NOT NULL DEFAULT '',
  version               text NOT NULL DEFAULT '',
  retention             text NOT NULL DEFAULT '',
  kube_prometheus_stack boolean NOT NULL DEFAULT false,
  tls                   boolean NOT NULL DEFAULT false,
  ready_endpoints       integer NOT NULL DEFAULT 0 CHECK (ready_endpoints >= 0),
  seen_at               timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (cluster_id, instance_id)
);

-- An admin's choice: an instance, or none (instance_id NULL). No row: the
-- automatic choice (the only operator instance, else the only
-- kube-prometheus-stack one; never an annotation-only one).
CREATE TABLE metrics_cluster_settings (
  cluster_id  uuid PRIMARY KEY REFERENCES clusters(id) ON DELETE CASCADE,
  instance_id text CHECK (instance_id IS NULL OR instance_id ~ '^[0-9a-f]{32}$'),
  chosen_by   uuid REFERENCES principals(id) ON DELETE SET NULL,
  chosen_at   timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE metrics_cluster_settings;
DROP TABLE prometheus_instances;
