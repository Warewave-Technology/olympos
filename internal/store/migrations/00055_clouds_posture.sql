-- +goose Up
-- Clouds, milestone C2 (SPEC §22.6, docs/design/clouds-azure.md): posture.
-- Cloud findings from Olympos rules, Defender for Cloud, Azure Policy and
-- Advisor, and the risky changes of the Activity Log and Resource Graph.
-- Nothing here holds a key, a secret or a connection string: Clouds never
-- reads one (docs/security-model.md › Clouds).

-- One row per subscription, resource and rule. rule_id is an Olympos rule
-- (azure.<area>.<name>) or, for a source item no Olympos rule covers,
-- defender:<assessment key>, policy:<definition name> or advisor:<type id>.
-- sources lists every source that reported it, so a duplicate shows both
-- labels. A finding is accepted (owner decision 2: security-admin) with a
-- reason until a date; one acceptance at a time, its history is in the
-- activity log.
CREATE TABLE cloud_findings (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  subscription_id  uuid NOT NULL REFERENCES cloud_subscriptions(id) ON DELETE CASCADE,
  resource_id      text NOT NULL,
  resource_type    text NOT NULL DEFAULT '',
  resource_name    text NOT NULL DEFAULT '',
  rule_id          text NOT NULL,
  severity         text NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
  title            text NOT NULL,
  remediation      text NOT NULL DEFAULT '',
  sources          text[] NOT NULL CHECK (cardinality(sources) > 0
                     AND sources <@ ARRAY['olympos', 'defender', 'policy', 'advisor']),
  exposed          boolean NOT NULL DEFAULT false,
  state            text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'resolved')),
  first_seen_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz NOT NULL DEFAULT now(),
  resolved_at      timestamptz,
  accepted_reason  text NOT NULL DEFAULT '',
  accepted_until   timestamptz,
  accepted_by      uuid,
  accepted_at      timestamptz,
  UNIQUE (subscription_id, resource_id, rule_id),
  CHECK ((state = 'resolved') = (resolved_at IS NOT NULL)),
  CHECK ((accepted_until IS NULL) = (accepted_reason = ''))
);
CREATE INDEX cloud_findings_open ON cloud_findings (subscription_id, severity) WHERE state = 'open';

-- Risky changes (SPEC §22.6). caller is shown in the UI only and never
-- sent in an event. Kept 90 days (clouds.inventoryRetention).
CREATE TABLE cloud_changes (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  subscription_id  uuid NOT NULL REFERENCES cloud_subscriptions(id) ON DELETE CASCADE,
  source           text NOT NULL CHECK (source IN ('activity_log', 'resource_changes')),
  event_id         text NOT NULL,
  at               timestamptz NOT NULL,
  kind             text NOT NULL CHECK (kind IN ('nsg_rule', 'role_assignment', 'public_access', 'key_vault_access',
                     'lock_deleted', 'diagnostic_deleted')),
  operation        text NOT NULL,
  resource_id      text NOT NULL DEFAULT '',
  resource_type    text NOT NULL DEFAULT '',
  resource_name    text NOT NULL DEFAULT '',
  caller           text NOT NULL DEFAULT '',
  detail           text NOT NULL DEFAULT '',
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (subscription_id, source, event_id)
);
CREATE INDEX cloud_changes_sub ON cloud_changes (subscription_id, at DESC);
CREATE INDEX cloud_changes_created ON cloud_changes (created_at);

-- posture_sources: per source (olympos, defender, policy, advisor) ok,
-- forbidden (the identity's roles do not allow the read) or failed.
-- changes_until is the end of the Activity Log window read last.
ALTER TABLE cloud_subscriptions
  ADD COLUMN secure_score        double precision,
  ADD COLUMN secure_score_max    double precision,
  ADD COLUMN defender_plans      jsonb CHECK (defender_plans IS NULL OR jsonb_typeof(defender_plans) = 'object'),
  ADD COLUMN posture_at          timestamptz,
  ADD COLUMN posture_status      text NOT NULL DEFAULT '' CHECK (posture_status IN ('', 'ok', 'partial', 'failed')),
  ADD COLUMN posture_error       text NOT NULL DEFAULT '',
  ADD COLUMN posture_sources     jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(posture_sources) = 'object'),
  ADD COLUMN posture_failures    integer NOT NULL DEFAULT 0,
  ADD COLUMN changes_until       timestamptz,
  ADD COLUMN changes_at          timestamptz,
  ADD COLUMN changes_status      text NOT NULL DEFAULT '' CHECK (changes_status IN ('', 'ok', 'partial', 'failed')),
  ADD COLUMN changes_error       text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE cloud_subscriptions
  DROP COLUMN secure_score,
  DROP COLUMN secure_score_max,
  DROP COLUMN defender_plans,
  DROP COLUMN posture_at,
  DROP COLUMN posture_status,
  DROP COLUMN posture_error,
  DROP COLUMN posture_sources,
  DROP COLUMN posture_failures,
  DROP COLUMN changes_until,
  DROP COLUMN changes_at,
  DROP COLUMN changes_status,
  DROP COLUMN changes_error;
DROP TABLE cloud_changes;
DROP TABLE cloud_findings;
