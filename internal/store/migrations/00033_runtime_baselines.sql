-- +goose Up
-- Runtime detection, the process baseline (docs/design/runtime-security.md ›
-- Process baseline; issue #63, milestone G). The agent sends each new
-- (program, parent program) pair of a workload once; the server learns them
-- per workload for learn_days, and after that a new pair opens a "New
-- process (baseline)" incident.

-- From the agent's Hello (runtime.baseline.enabled, runtime.baseline.learnDays).
ALTER TABLE clusters ADD COLUMN runtime_baseline boolean NOT NULL DEFAULT false;
ALTER TABLE clusters ADD COLUMN runtime_baseline_learn_days integer NOT NULL DEFAULT 7
  CHECK (runtime_baseline_learn_days BETWEEN 1 AND 90);

-- One row per workload. A new image digest relearns for 24 h (relearning);
-- the pairs learned before stay as the starting point.
CREATE TABLE runtime_baselines (
  cluster_id     uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  namespace      text NOT NULL,
  workload_kind  text NOT NULL,
  workload_name  text NOT NULL,
  image_digest   text NOT NULL DEFAULT '',
  state          text NOT NULL CHECK (state IN ('learning','relearning','active')),
  learn_until    timestamptz NOT NULL,
  started_at     timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  -- runtime.baseline_ready went for this learning period.
  ready_notified boolean NOT NULL DEFAULT false,
  PRIMARY KEY (cluster_id, namespace, workload_kind, workload_name)
);
CREATE INDEX runtime_baselines_learning ON runtime_baselines (learn_until) WHERE state <> 'active';
CREATE INDEX runtime_baselines_seen ON runtime_baselines (last_seen_at);

CREATE TABLE runtime_baseline_pairs (
  cluster_id      uuid NOT NULL,
  namespace       text NOT NULL,
  workload_kind   text NOT NULL,
  workload_name   text NOT NULL,
  exe_path        text NOT NULL,
  parent_exe_path text NOT NULL DEFAULT '',
  image_digest    text NOT NULL DEFAULT '',
  -- learned: seen while learning; detected: opened an incident.
  learned         boolean NOT NULL,
  first_seen_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (cluster_id, namespace, workload_kind, workload_name, exe_path, parent_exe_path),
  FOREIGN KEY (cluster_id, namespace, workload_kind, workload_name)
    REFERENCES runtime_baselines (cluster_id, namespace, workload_kind, workload_name) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE runtime_baseline_pairs;
DROP TABLE runtime_baselines;
ALTER TABLE clusters DROP COLUMN runtime_baseline_learn_days;
ALTER TABLE clusters DROP COLUMN runtime_baseline;
