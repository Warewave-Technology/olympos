-- +goose Up
-- Scheduled reports, milestone E (docs/design/scheduled-reports.md, issue
-- #105): sign and archive. Each generated run gets a manifest of its
-- snapshot, signed with the Key Vault key keyVault.reportSigningKeyName
-- (olympos-report-signing), and report.json, manifest.json and its signature
-- are written to the definition's archive destination under
-- reports/<definition-id>/<period>/, locked for the report tier where the
-- destination locks objects. An archived report is viewed only from those
-- objects, once the signature and the hashes verify.

-- Where a definition's reports are archived. NULL: they are not archived,
-- and there is nothing to view. A destination that a definition or a run
-- names cannot be deleted.
ALTER TABLE report_definitions ADD COLUMN archive_destination_id uuid REFERENCES destinations(id);
CREATE INDEX report_definitions_archive_destination ON report_definitions (archive_destination_id)
  WHERE archive_destination_id IS NOT NULL;

-- A run's archive. archive_status is pending until the objects are written
-- and read back verified (archived), or until the attempts run out
-- (failed). manifest holds the exact bytes of manifest.json; signature (ES256
-- r||s, base64) and signature_key_id (<name>/<version>) its signature. They
-- are made once, before the first upload, so that a retry writes the same
-- bytes again. archive_destination_id and archive_path (the objects' common
-- prefix, ending in /) are where they went; archive_locked says whether the
-- destination locked them, until archive_lock_until (the generation time
-- plus the report tier).
--
-- Write-once: the manifest, its signature and where it goes never change
-- once the manifest is set, and an archived run stays archived.
ALTER TABLE report_runs
  ADD COLUMN archive_status         text NOT NULL DEFAULT 'pending' CHECK (archive_status IN ('pending','archived','failed')),
  ADD COLUMN archive_destination_id uuid REFERENCES destinations(id),
  ADD COLUMN archive_path           text NOT NULL DEFAULT '',
  ADD COLUMN manifest               bytea,
  ADD COLUMN signature              text NOT NULL DEFAULT '',
  ADD COLUMN signature_key_id       text NOT NULL DEFAULT '',
  ADD COLUMN archive_locked         boolean NOT NULL DEFAULT false,
  ADD COLUMN archive_lock_until     timestamptz,
  ADD COLUMN archived_at            timestamptz,
  ADD COLUMN archive_attempts       int NOT NULL DEFAULT 0,
  ADD COLUMN archive_error          text NOT NULL DEFAULT '',
  ADD COLUMN archive_retry_at       timestamptz,
  ADD CONSTRAINT report_runs_manifest_signed CHECK ((manifest IS NULL) = (signature = '') AND (manifest IS NULL) = (signature_key_id = '')),
  ADD CONSTRAINT report_runs_manifest_where CHECK (manifest IS NULL OR (snapshot IS NOT NULL
    AND archive_destination_id IS NOT NULL AND archive_path <> '' AND archive_lock_until IS NOT NULL)),
  ADD CONSTRAINT report_runs_archived CHECK ((archive_status = 'archived') = (archived_at IS NOT NULL)
    AND (archive_status <> 'archived' OR manifest IS NOT NULL));
CREATE INDEX report_runs_archive_pending ON report_runs (generated_at) WHERE archive_status = 'pending' AND snapshot IS NOT NULL;
CREATE INDEX report_runs_archive_destination ON report_runs (archive_destination_id) WHERE archive_destination_id IS NOT NULL;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION olympos_report_runs_freeze() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'report_runs rows cannot be deleted' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NEW.definition_id <> OLD.definition_id OR NEW.period_start <> OLD.period_start OR NEW.period_end <> OLD.period_end
     OR NEW.send_at <> OLD.send_at OR NEW.late <> OLD.late OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'report_runs row %: definition and period are append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.snapshot IS NOT NULL AND (NEW.snapshot IS DISTINCT FROM OLD.snapshot OR NEW.data_sha256 <> OLD.data_sha256
     OR NEW.template_version <> OLD.template_version OR NEW.generated_at IS DISTINCT FROM OLD.generated_at) THEN
    RAISE EXCEPTION 'report_runs row %: the snapshot is append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.manifest IS NOT NULL AND (NEW.manifest IS DISTINCT FROM OLD.manifest OR NEW.signature <> OLD.signature
     OR NEW.signature_key_id <> OLD.signature_key_id OR NEW.archive_destination_id IS DISTINCT FROM OLD.archive_destination_id
     OR NEW.archive_path <> OLD.archive_path OR NEW.archive_lock_until IS DISTINCT FROM OLD.archive_lock_until) THEN
    RAISE EXCEPTION 'report_runs row %: the signed manifest and its archive are append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.archive_status = 'archived' AND (NEW.archive_status <> 'archived' OR NEW.archived_at IS DISTINCT FROM OLD.archived_at
     OR NEW.archive_locked <> OLD.archive_locked) THEN
    RAISE EXCEPTION 'report_runs row % is archived and its archive is append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.status = 'failed' AND OLD.snapshot IS NULL THEN
    RAISE EXCEPTION 'report_runs row % failed and is append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

-- report.archive_failed and report.verification_failed go wherever
-- backup.failed goes: routes are explicit rows with no default.
INSERT INTO notification_routes (event_type, channel_id)
  SELECT e.t, r.channel_id FROM notification_routes r, (VALUES ('report.archive_failed'), ('report.verification_failed')) AS e(t)
  WHERE r.event_type = 'backup.failed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
-- Refused while report runs exist: down would drop their signed manifests
-- and archive state, and an up again would sign every run anew, over
-- objects that are already archived.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM report_runs) THEN
    RAISE EXCEPTION 'cannot migrate down: report runs exist, and down would drop their signed manifests';
  END IF;
END
$$;
-- +goose StatementEnd
DELETE FROM notification_routes WHERE event_type IN ('report.archive_failed', 'report.verification_failed');

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION olympos_report_runs_freeze() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'report_runs rows cannot be deleted' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NEW.definition_id <> OLD.definition_id OR NEW.period_start <> OLD.period_start OR NEW.period_end <> OLD.period_end
     OR NEW.send_at <> OLD.send_at OR NEW.late <> OLD.late OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'report_runs row %: definition and period are append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.snapshot IS NOT NULL AND (NEW.snapshot IS DISTINCT FROM OLD.snapshot OR NEW.data_sha256 <> OLD.data_sha256
     OR NEW.template_version <> OLD.template_version OR NEW.generated_at IS DISTINCT FROM OLD.generated_at) THEN
    RAISE EXCEPTION 'report_runs row %: the snapshot is append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.status = 'failed' AND OLD.snapshot IS NULL THEN
    RAISE EXCEPTION 'report_runs row % failed and is append-only', OLD.id USING ERRCODE = 'insufficient_privilege';
  END IF;
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

DROP INDEX report_runs_archive_destination;
DROP INDEX report_runs_archive_pending;
ALTER TABLE report_runs
  DROP CONSTRAINT report_runs_archived,
  DROP CONSTRAINT report_runs_manifest_where,
  DROP CONSTRAINT report_runs_manifest_signed,
  DROP COLUMN archive_retry_at,
  DROP COLUMN archive_error,
  DROP COLUMN archive_attempts,
  DROP COLUMN archived_at,
  DROP COLUMN archive_lock_until,
  DROP COLUMN archive_locked,
  DROP COLUMN signature_key_id,
  DROP COLUMN signature,
  DROP COLUMN manifest,
  DROP COLUMN archive_path,
  DROP COLUMN archive_destination_id,
  DROP COLUMN archive_status;
DROP INDEX report_definitions_archive_destination;
ALTER TABLE report_definitions DROP COLUMN archive_destination_id;
