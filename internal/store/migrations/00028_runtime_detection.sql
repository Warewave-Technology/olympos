-- +goose Up
-- Runtime detection (docs/design/runtime-security.md › Server, issue #63):
-- the agent sends redacted Falco events and its sensors' state. Events
-- attach to the incident of (cluster, rule, workload); an incident is
-- mirrored as a finding of source "runtime".

-- The agent advertises runtime detection in its Hello (Capabilities.runtime).
ALTER TABLE clusters ADD COLUMN runtime_enabled boolean NOT NULL DEFAULT false;

CREATE TABLE runtime_incidents (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  cluster_id      uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  rule            text NOT NULL,
  -- The workload from the agent's inventory. A host event (runtime.hostEvents)
  -- is the workload Node/<name>, with no namespace.
  namespace       text NOT NULL DEFAULT '',
  workload_kind   text NOT NULL,
  workload_name   text NOT NULL,
  severity        text NOT NULL CHECK (severity IN ('critical','high','medium','low')),
  state           text NOT NULL DEFAULT 'open' CHECK (state IN ('open','acknowledged','resolved')),
  -- manual: a person resolved it with a note; quiet: 24 h without events.
  resolution      text CHECK (resolution IN ('manual','quiet')),
  first_seen_at   timestamptz NOT NULL,
  last_seen_at    timestamptz NOT NULL,
  event_count     bigint NOT NULL DEFAULT 0,
  acknowledged_at timestamptz,
  acknowledged_by uuid REFERENCES principals(id) ON DELETE SET NULL,
  resolved_at     timestamptz,
  resolved_by     uuid REFERENCES principals(id) ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  CHECK ((state = 'resolved') = (resolved_at IS NOT NULL AND resolution IS NOT NULL))
);
-- One open or acknowledged incident per key; an event after the resolve
-- opens a new one.
CREATE UNIQUE INDEX runtime_incidents_active ON runtime_incidents (cluster_id, rule, namespace, workload_kind, workload_name)
  WHERE state <> 'resolved';
CREATE INDEX runtime_incidents_state ON runtime_incidents (state, last_seen_at);
CREATE INDEX runtime_incidents_resolved ON runtime_incidents (resolved_at) WHERE resolved_at IS NOT NULL;

-- Redacted events (the agent redacts; no raw command line ever reaches the
-- server). Kept 30 days; the server ingests idempotently by event_id.
CREATE TABLE runtime_events (
  cluster_id    uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  event_id      text NOT NULL,
  incident_id   uuid NOT NULL REFERENCES runtime_incidents(id) ON DELETE CASCADE,
  rule          text NOT NULL,
  priority      text NOT NULL,
  severity      text NOT NULL,
  event_time    timestamptz NOT NULL,
  node          text NOT NULL DEFAULT '',
  pod           text NOT NULL DEFAULT '',
  container     text NOT NULL DEFAULT '',
  image_digest  text NOT NULL DEFAULT '',
  -- exe_path, name, pid, ppid, user, uid, redacted_cmdline, cmdline_truncated
  process       jsonb NOT NULL DEFAULT '{}',
  ancestors     jsonb NOT NULL DEFAULT '[]',
  fields        jsonb NOT NULL DEFAULT '{}',
  tags          text[] NOT NULL DEFAULT '{}',
  count         integer NOT NULL DEFAULT 1 CHECK (count > 0),
  received_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (cluster_id, event_id)
);
CREATE INDEX runtime_events_incident ON runtime_events (incident_id, event_time DESC);
CREATE INDEX runtime_events_received ON runtime_events (received_at);

-- Append-only notes, at most 4 KiB.
CREATE TABLE runtime_incident_notes (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id uuid NOT NULL REFERENCES runtime_incidents(id) ON DELETE CASCADE,
  author_id   uuid REFERENCES principals(id) ON DELETE SET NULL,
  body        text NOT NULL CHECK (length(body) BETWEEN 1 AND 4096),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX runtime_incident_notes_incident ON runtime_incident_notes (incident_id, created_at);

-- The last state of each node's sensor (a SensorStatusReport replaces a
-- cluster's rows). degraded_alerted: runtime.sensor_degraded went for the
-- current degradation.
CREATE TABLE runtime_sensors (
  cluster_id       uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  node             text NOT NULL,
  state            text NOT NULL CHECK (state IN ('running','starting','driver_failed','kernel_too_old','not_scheduled','dropping')),
  reason           text NOT NULL DEFAULT '',
  falco_version    text NOT NULL DEFAULT '',
  engine           text NOT NULL DEFAULT '',
  rule_layers      jsonb NOT NULL DEFAULT '[]',
  kernel_version   text NOT NULL DEFAULT '',
  state_since      timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  degraded_alerted boolean NOT NULL DEFAULT false,
  PRIMARY KEY (cluster_id, node)
);

-- The agent's counters per cluster and hour (sent, collapsed, unmatched,
-- host, malformed, buffer_dropped; dropped_by_rule over the cap). Kept 30
-- days.
CREATE TABLE runtime_counters (
  cluster_id      uuid NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  hour            timestamptz NOT NULL,
  sent            bigint NOT NULL DEFAULT 0,
  collapsed       bigint NOT NULL DEFAULT 0,
  unmatched       bigint NOT NULL DEFAULT 0,
  host            bigint NOT NULL DEFAULT 0,
  malformed       bigint NOT NULL DEFAULT 0,
  buffer_dropped  bigint NOT NULL DEFAULT 0,
  dropped_by_rule jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (cluster_id, hour)
);

ALTER TABLE findings DROP CONSTRAINT findings_source_check;
ALTER TABLE findings ADD CONSTRAINT findings_source_check
  CHECK (source IN ('kubescape','polaris','kube-bench','kyverno','netpol','tls','vault-drift','transfer','sensitive-data','k8s-secrets','runtime'));

-- Routes are explicit rows with no default, and the dispatcher drops an event
-- with no route (00024, 00025). A new runtime incident is a security alert
-- of a running workload: it goes wherever vuln.critical goes. A sensor that
-- stops detecting is an agent-side outage: it goes wherever agent.offline
-- goes.
INSERT INTO notification_routes (event_type, channel_id)
  SELECT e.event_type, r.channel_id FROM notification_routes r
  CROSS JOIN (VALUES ('runtime.incident_opened'), ('runtime.incident_escalated')) AS e(event_type)
  WHERE r.event_type = 'vuln.critical'
  ON CONFLICT (event_type, channel_id) DO NOTHING;
INSERT INTO notification_routes (event_type, channel_id)
  SELECT e.event_type, r.channel_id FROM notification_routes r
  CROSS JOIN (VALUES ('runtime.sensor_degraded'), ('runtime.sensor_recovered')) AS e(event_type)
  WHERE r.event_type = 'agent.offline'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
DELETE FROM notification_routes WHERE event_type IN
  ('runtime.incident_opened','runtime.incident_escalated','runtime.sensor_degraded','runtime.sensor_recovered');
DELETE FROM findings WHERE source = 'runtime';
ALTER TABLE findings DROP CONSTRAINT findings_source_check;
ALTER TABLE findings ADD CONSTRAINT findings_source_check
  CHECK (source IN ('kubescape','polaris','kube-bench','kyverno','netpol','tls','vault-drift','transfer','sensitive-data','k8s-secrets'));
DROP TABLE runtime_counters;
DROP TABLE runtime_sensors;
DROP TABLE runtime_incident_notes;
DROP TABLE runtime_events;
DROP TABLE runtime_incidents;
ALTER TABLE clusters DROP COLUMN runtime_enabled;
