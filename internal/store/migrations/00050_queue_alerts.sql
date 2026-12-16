-- +goose Up
-- Queues, milestone Q4 (SPEC §21.5, docs/design/queues-nats.md › Diagnoses,
-- Alerts): what the rules found, the alerts they raise, and the settings of
-- the alerts. Everything hangs on queue_clusters and goes with it.

-- unanswered: the collections in a row that reached the cluster's agent and
-- in which no server answered. Unlike failures, an attempt while the agent
-- is offline neither counts nor resets it: queue.collection_failed fires at
-- 3 of these, and agent.offline alerts for an agent that is offline.
ALTER TABLE queue_collection_state ADD COLUMN unanswered integer NOT NULL DEFAULT 0 CHECK (unanswered >= 0);

-- What the rules found in the latest evaluation of a cluster (one runs
-- after every collection). A finding is one rule about one object: a
-- consumer, a stream, a server, or the cluster (key ''). first_seen_at is
-- when its condition was first seen, kept from one evaluation to the next;
-- active says whether the condition has held for its time (server down for
-- 2 minutes, a replica behind for 5): only active findings are shown and
-- raise alerts. The text is plain language with names and numbers.
CREATE TABLE queue_findings (
  queue_cluster_id uuid NOT NULL REFERENCES queue_clusters(id) ON DELETE CASCADE,
  rule             text NOT NULL,
  key              text NOT NULL,
  severity         text NOT NULL CHECK (severity IN ('crit', 'warn', 'info')),
  active           boolean NOT NULL,
  title            text NOT NULL,
  detail           text NOT NULL DEFAULT '',
  -- slack: the line a message carries (names and numbers only).
  slack            text NOT NULL DEFAULT '',
  object           text NOT NULL DEFAULT '',
  account          text NOT NULL DEFAULT '',
  stream           text NOT NULL DEFAULT '',
  consumer         text NOT NULL DEFAULT '',
  server           text NOT NULL DEFAULT '',
  first_seen_at    timestamptz NOT NULL,
  evaluated_at     timestamptz NOT NULL,
  PRIMARY KEY (queue_cluster_id, rule, key)
);

-- Alerts, on the model of synthetic_alerts: a row opens (firing) when an
-- active finding's alert is on, and resolves when the finding goes, the
-- alert is turned off, or the workload is no longer monitored. One firing
-- row per cluster, alert and key. The messages are written to the outbox
-- in the transaction that opens or resolves the row: notified_at and
-- resolved_notified_at say they were.
CREATE TABLE queue_alerts (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  queue_cluster_id     uuid NOT NULL REFERENCES queue_clusters(id) ON DELETE CASCADE,
  alert                text NOT NULL CHECK (alert IN ('consumer_lag', 'consumer_stuck', 'stream_limit', 'slow_consumer',
                         'server_down', 'route_down', 'replica_behind', 'storage_high', 'collection_failed')),
  key                  text NOT NULL DEFAULT '',
  state                text NOT NULL CHECK (state IN ('firing', 'resolved')),
  severity             text NOT NULL CHECK (severity IN ('crit', 'warn', 'info')),
  title                text NOT NULL,
  detail               text NOT NULL DEFAULT '',
  object               text NOT NULL DEFAULT '',
  account              text NOT NULL DEFAULT '',
  stream               text NOT NULL DEFAULT '',
  consumer             text NOT NULL DEFAULT '',
  server               text NOT NULL DEFAULT '',
  -- resolution: why it resolved (cleared, turned_off, not_monitored).
  resolution           text NOT NULL DEFAULT '' CHECK (resolution IN ('', 'cleared', 'turned_off', 'not_monitored')),
  opened_at            timestamptz NOT NULL,
  resolved_at          timestamptz,
  notified_at          timestamptz,
  resolved_notified_at timestamptz,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX queue_alerts_one_firing ON queue_alerts (queue_cluster_id, alert, key) WHERE state = 'firing';
CREATE INDEX queue_alerts_cluster ON queue_alerts (queue_cluster_id, opened_at DESC);
-- Retention deletes resolved alerts by resolved_at.
CREATE INDEX queue_alerts_resolved ON queue_alerts (resolved_at) WHERE state = 'resolved';
CREATE TRIGGER queue_alerts_touch BEFORE UPDATE ON queue_alerts
  FOR EACH ROW EXECUTE FUNCTION olympos_touch_updated_at();

-- The settings of the alerts: the defaults (queue_cluster_id NULL, written
-- in Settings › Queues) and per-cluster overrides (the cluster's Alerts
-- tab). An alert without a default row has the built-in defaults
-- (internal/queues/alertdefs.go). params holds the alert's thresholds by
-- name. channel_id: an override's channel, in place of the event's routes
-- (the defaults' channels are notification_routes rows, written for the
-- alert's event and its _resolved event both).
CREATE TABLE queue_alert_rules (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  queue_cluster_id uuid REFERENCES queue_clusters(id) ON DELETE CASCADE,
  alert            text NOT NULL CHECK (alert IN ('consumer_lag', 'consumer_stuck', 'stream_limit', 'slow_consumer',
                     'server_down', 'route_down', 'replica_behind', 'storage_high', 'collection_failed')),
  enabled          boolean NOT NULL,
  params           jsonb NOT NULL DEFAULT '{}',
  channel_id       uuid REFERENCES notification_channels(id) ON DELETE SET NULL,
  updated_by       text NOT NULL DEFAULT '',
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  CHECK (queue_cluster_id IS NOT NULL OR channel_id IS NULL)
);
CREATE UNIQUE INDEX queue_alert_rules_one
  ON queue_alert_rules (COALESCE(queue_cluster_id, '00000000-0000-0000-0000-000000000000'::uuid), alert);
CREATE TRIGGER queue_alert_rules_touch BEFORE UPDATE ON queue_alert_rules
  FOR EACH ROW EXECUTE FUNCTION olympos_touch_updated_at();

-- No notification route is added: queue alerts go nowhere until an
-- operator picks channels for them in Settings › Queues.

-- +goose Down
ALTER TABLE queue_collection_state DROP COLUMN unanswered;
DROP TABLE queue_alert_rules;
DROP TABLE queue_alerts;
DROP TABLE queue_findings;
DELETE FROM notification_routes WHERE event_type LIKE 'queue.%';
DELETE FROM outbox WHERE event_type LIKE 'queue.%';
DELETE FROM settings WHERE key = 'queues_collection';
