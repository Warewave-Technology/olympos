-- +goose Up
-- Runtime detection exceptions and the security-admin role
-- (docs/design/runtime-security.md › Exceptions, Roles; issue #63, milestone F).

ALTER TABLE grants DROP CONSTRAINT grants_role_check;
ALTER TABLE grants ADD CONSTRAINT grants_role_check
  CHECK (role IN ('viewer','operator','vault-maker','vault-approver','admin','synthetic-editor','security-admin'));

-- An exception matches events by rule (exact), clusters (a scope selector,
-- like a grant's), namespace and workload ('*' for any) and, optionally, the
-- process path. A matching event opens no incident, is not stored and sends
-- no alert: only hits and last_hit_at move. Expired or deleted exceptions
-- stop matching and stay as history.
CREATE TABLE runtime_exceptions (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  rule             text NOT NULL CHECK (length(rule) BETWEEN 1 AND 200),
  cluster_selector text NOT NULL DEFAULT 'all',
  namespace        text NOT NULL DEFAULT '*',
  workload_kind    text NOT NULL DEFAULT '*',
  workload_name    text NOT NULL DEFAULT '*',
  exe_path         text NOT NULL DEFAULT '',
  reason           text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1024),
  expires_at       timestamptz,
  hits             bigint NOT NULL DEFAULT 0,
  last_hit_at      timestamptz,
  created_by       uuid REFERENCES principals(id) ON DELETE SET NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_by       uuid REFERENCES principals(id) ON DELETE SET NULL,
  updated_at       timestamptz NOT NULL DEFAULT now(),
  deleted_by       uuid REFERENCES principals(id) ON DELETE SET NULL,
  deleted_at       timestamptz,
  -- runtime.exception_changed went for the expiry.
  expiry_notified  boolean NOT NULL DEFAULT false
);
CREATE INDEX runtime_exceptions_rule ON runtime_exceptions (rule) WHERE deleted_at IS NULL;

-- Whoever hears that a grant changed wants to hear that what runtime
-- detection reports changed: routes are explicit rows with no default
-- (00024, 00025, 00028).
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'runtime.exception_changed', channel_id FROM notification_routes WHERE event_type = 'grant.changed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM grants WHERE role = 'security-admin') THEN
    RAISE EXCEPTION 'cannot migrate down: security-admin grants exist';
  END IF;
END
$$;
-- +goose StatementEnd
DELETE FROM notification_routes WHERE event_type = 'runtime.exception_changed';
DROP TABLE runtime_exceptions;
ALTER TABLE grants DROP CONSTRAINT grants_role_check;
ALTER TABLE grants ADD CONSTRAINT grants_role_check
  CHECK (role IN ('viewer','operator','vault-maker','vault-approver','admin','synthetic-editor'));
