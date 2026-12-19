-- +goose Up
-- Clouds, milestone C4 (SPEC §22.6, docs/design/clouds-azure.md › Reports):
-- the report type cloud ("Cloud cost & posture"). Its runs are made, signed
-- and archived like the other types'; nothing else changes in the tables.
ALTER TABLE report_definitions DROP CONSTRAINT report_definitions_type_check;
ALTER TABLE report_definitions ADD CONSTRAINT report_definitions_type_check
  CHECK (type IN ('executive','backups','security','cloud'));

-- +goose Down
-- A definition is never deleted (report_definitions_no_delete): its runs
-- are the archive's index, signed and possibly under object lock. So Down
-- refuses while a cloud definition exists, rather than delete one and
-- orphan its archived reports; disable it and change its type first.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM report_definitions WHERE type = 'cloud') THEN
    RAISE EXCEPTION 'report definitions of type cloud exist: change their type before migrating down';
  END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE report_definitions DROP CONSTRAINT report_definitions_type_check;
ALTER TABLE report_definitions ADD CONSTRAINT report_definitions_type_check
  CHECK (type IN ('executive','backups','security'));
