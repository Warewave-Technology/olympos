-- +goose Up
-- Scheduled reports, milestone C (docs/design/scheduled-reports.md, issue
-- #105): what a report is and the runs that made it. Delivery (recipients,
-- email, Slack) and the archive destination are added with milestones E and
-- G, which own them.

-- A report definition. A leader job (internal/reports, scheduler.go) makes a
-- run for the previous full period in the definition's time zone: weekly
-- (Monday to Sunday, sent on the ISO weekday send_day of the week after),
-- monthly (the calendar month, sent on day send_day of the month after) or
-- quarterly (sent on day send_day of the quarter after), at send_time.
-- scope_selector is "all" or a label selector over cluster labels, as for
-- grants. thresholds holds the definition's own values over the defaults of
-- spec §6 (unknown keys are refused by the code). Process actions of the Top
-- actions go to process_owner, a team. No run is made for a send time before
-- schedule_from (set at creation, and again when a disabled definition is
-- enabled). A definition is never hard-deleted: its runs are the archive's
-- index.
CREATE TABLE report_definitions (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name               text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  type               text NOT NULL CHECK (type IN ('executive','backups','security')),
  scope_selector     text NOT NULL DEFAULT 'all',
  cadence            text NOT NULL CHECK (cadence IN ('weekly','monthly','quarterly')),
  send_day           smallint NOT NULL DEFAULT 1,
  send_time          text NOT NULL DEFAULT '08:00' CHECK (send_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
  timezone           text NOT NULL DEFAULT 'UTC',
  thresholds         jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(thresholds) = 'object'),
  process_owner      text NOT NULL DEFAULT 'Platform team' CHECK (length(process_owner) BETWEEN 1 AND 80),
  owner_principal_id uuid REFERENCES principals(id),
  enabled            boolean NOT NULL DEFAULT true,
  schedule_from      timestamptz NOT NULL DEFAULT now(),
  deleted_at         timestamptz,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  CHECK (CASE cadence WHEN 'weekly' THEN send_day BETWEEN 1 AND 7 ELSE send_day BETWEEN 1 AND 28 END)
);
CREATE TRIGGER report_definitions_touch BEFORE UPDATE ON report_definitions
  FOR EACH ROW EXECUTE FUNCTION olympos_touch_updated_at();
CREATE TRIGGER report_definitions_no_delete BEFORE DELETE ON report_definitions
  FOR EACH ROW EXECUTE FUNCTION olympos_append_only();

-- One run per definition and period. period_start and period_end are the
-- first and the last day of the period in the definition's time zone
-- (inclusive); the numbers cover the same dates as UTC days (metrics_daily).
-- send_at is when the run was due; late is set when the run was made more
-- than 10 minutes after it (the server was down). snapshot is the report's
-- data as JSON, byte for byte what the renderers read (and, from milestone
-- E, what is archived as report.json); data_sha256 is its SHA-256.
--
-- Append-only: a run is never deleted, its definition and period never
-- change, and its snapshot is written once. Status, the attempt counter and
-- the columns of later milestones (PDF, signature, archive, delivery) may
-- still change.
CREATE TABLE report_runs (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  definition_id    uuid NOT NULL REFERENCES report_definitions(id),
  period_start     date NOT NULL,
  period_end       date NOT NULL CHECK (period_end >= period_start),
  send_at          timestamptz NOT NULL,
  late             boolean NOT NULL DEFAULT false,
  status           text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','generated','sent','partial','failed')),
  attempts         int NOT NULL DEFAULT 0,
  error            text NOT NULL DEFAULT '',
  snapshot         bytea,
  data_sha256      text NOT NULL DEFAULT '',
  template_version text NOT NULL DEFAULT '',
  generated_at     timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  CHECK ((snapshot IS NULL) = (generated_at IS NULL)),
  CHECK (status IN ('queued','failed') OR snapshot IS NOT NULL)
);
CREATE UNIQUE INDEX report_runs_period ON report_runs (definition_id, period_start);
CREATE INDEX report_runs_queued ON report_runs (send_at) WHERE status = 'queued';

-- +goose StatementBegin
CREATE FUNCTION olympos_report_runs_freeze() RETURNS trigger AS $$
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
CREATE TRIGGER report_runs_freeze BEFORE UPDATE OR DELETE ON report_runs
  FOR EACH ROW EXECUTE FUNCTION olympos_report_runs_freeze();

-- +goose Down
-- Report runs are audit evidence: down is refused while any exists, as
-- 00040 is while a report-admin grant exists.
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM report_runs) THEN
    RAISE EXCEPTION 'cannot migrate down: report runs exist, and down would drop them';
  END IF;
END
$$;
-- +goose StatementEnd
DROP TRIGGER report_runs_freeze ON report_runs;
DROP FUNCTION olympos_report_runs_freeze();
DROP TABLE report_runs;
DROP TABLE report_definitions;
