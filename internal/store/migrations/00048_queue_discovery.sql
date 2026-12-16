-- +goose Up
-- Queues, milestone Q1 (SPEC §21.2, docs/design/queues-nats.md): what the
-- agents report. Full replacements per cluster, never a credential.

-- NATS workloads annotated olympos.io/queue: nats. A workload whose
-- annotation goes is kept as 'gone' (Q2 hangs its history on this row); it
-- comes back with the same id when annotated again. queue_id is the agent's
-- id of the workload (sha256 of cluster, namespace, kind and name), which
-- the server sends back in OpenQueueMonitor.
CREATE TABLE queue_clusters (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  cluster_id    uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  queue_id      text NOT NULL CHECK (queue_id ~ '^[0-9a-f]{32}$'),
  broker        text NOT NULL DEFAULT 'nats' CHECK (broker IN ('nats')),
  namespace     text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('StatefulSet', 'Deployment')),
  name          text NOT NULL,
  display_name  text NOT NULL,
  image         text NOT NULL DEFAULT '',
  replicas      integer NOT NULL DEFAULT 0 CHECK (replicas >= 0),
  -- 0: the annotation is not a port number.
  monitor_port  integer NOT NULL CHECK (monitor_port BETWEEN 0 AND 65535),
  -- [{name, ready, started_at}], the agent's view of the pods.
  pods          jsonb NOT NULL DEFAULT '[]',
  status        text NOT NULL DEFAULT 'present' CHECK (status IN ('present', 'gone')),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  gone_at       timestamptz,
  UNIQUE (cluster_id, queue_id)
);

-- Candidates: an image named nats and a monitor port, no annotation. Never
-- read; listed with the annotation to add.
CREATE TABLE queue_candidates (
  cluster_id    uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  namespace     text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('StatefulSet', 'Deployment')),
  name          text NOT NULL,
  image         text NOT NULL DEFAULT '',
  replicas      integer NOT NULL DEFAULT 0 CHECK (replicas >= 0),
  monitor_port  integer NOT NULL CHECK (monitor_port BETWEEN 0 AND 65535),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (cluster_id, namespace, kind, name)
);

-- The pod address index: kept only while the cluster has an annotated NATS
-- workload, used only to name the pod a NATS client connects from.
CREATE TABLE queue_pod_addresses (
  cluster_id uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  ip         inet NOT NULL,
  namespace  text NOT NULL,
  pod        text NOT NULL,
  owner_kind text NOT NULL,
  owner_name text NOT NULL,
  PRIMARY KEY (cluster_id, ip)
);

-- +goose Down
DROP TABLE queue_pod_addresses;
DROP TABLE queue_candidates;
DROP TABLE queue_clusters;
