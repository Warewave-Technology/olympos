-- +goose Up
-- Scheduled reports, milestone F (docs/design/scheduled-reports.md, issue
-- #105): the report-admin role. It creates and edits report definitions
-- whose scope lies inside its own (spec §8). A definition's owner is whoever
-- saved it last; each run checks that the owner still holds that scope, and
-- fails with report.scope_refused when not.

ALTER TABLE grants DROP CONSTRAINT grants_role_check;
ALTER TABLE grants ADD CONSTRAINT grants_role_check
  CHECK (role IN ('viewer','operator','vault-maker','vault-approver','admin','synthetic-editor','security-admin','report-admin'));

-- report.scope_refused goes wherever backup.failed goes, like the other
-- report events (00039): routes are explicit rows with no default.
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'report.scope_refused', channel_id FROM notification_routes WHERE event_type = 'backup.failed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM grants WHERE role = 'report-admin') THEN
    RAISE EXCEPTION 'cannot migrate down: report-admin grants exist';
  END IF;
END
$$;
-- +goose StatementEnd
DELETE FROM notification_routes WHERE event_type = 'report.scope_refused';
ALTER TABLE grants DROP CONSTRAINT grants_role_check;
ALTER TABLE grants ADD CONSTRAINT grants_role_check
  CHECK (role IN ('viewer','operator','vault-maker','vault-approver','admin','synthetic-editor','security-admin'));
