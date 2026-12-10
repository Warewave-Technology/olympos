-- +goose Up
-- Restore tests: the job's option and the runs of a test
-- (docs/design/restore-tests.md).
ALTER TABLE backup_jobs ADD COLUMN restore_test jsonb;

CREATE TABLE restore_test_runs (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  job_id         uuid NOT NULL REFERENCES backup_jobs(id) ON DELETE CASCADE,
  -- The copy under test, chosen when the run is queued.
  backup_run_id  uuid REFERENCES backup_runs(id),
  copy_run_id    uuid,
  destination_id uuid,
  scheduled_for  timestamptz,
  trigger        text NOT NULL CHECK (trigger IN ('schedule','manual')),
  triggered_by   uuid REFERENCES principals(id),
  -- The runner keeps its name when it is removed.
  runner_id      uuid REFERENCES restore_runners(id) ON DELETE SET NULL,
  runner_name    text NOT NULL DEFAULT '',
  image          text NOT NULL DEFAULT '',
  server_version text NOT NULL DEFAULT '',
  estimate_bytes bigint NOT NULL DEFAULT 0,
  status         text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','starting','running','succeeded','failed','missed','cancelled')),
  partly_tested  boolean NOT NULL DEFAULT false,
  started_at     timestamptz,
  finished_at    timestamptz,
  heartbeat_at   timestamptz,
  progress       jsonb,
  result         jsonb,
  error          text NOT NULL DEFAULT '',
  cleanup        jsonb,
  cleanup_state  text NOT NULL DEFAULT 'none' CHECK (cleanup_state IN ('none','pending','done','abandoned')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER restore_test_runs_touch BEFORE UPDATE ON restore_test_runs
  FOR EACH ROW EXECUTE FUNCTION olympos_touch_updated_at();
-- A scheduled slot runs once; a job has one active run.
CREATE UNIQUE INDEX restore_test_runs_sched ON restore_test_runs (job_id, scheduled_for) WHERE scheduled_for IS NOT NULL;
CREATE UNIQUE INDEX restore_test_runs_active ON restore_test_runs (job_id) WHERE status IN ('queued','starting','running');
CREATE INDEX restore_test_runs_cleanup ON restore_test_runs (runner_id) WHERE cleanup_state = 'pending';
CREATE INDEX restore_test_runs_status ON restore_test_runs (status, created_at);
-- A job's runs, newest first: its history, its last test, and the cascade.
CREATE INDEX restore_test_runs_job ON restore_test_runs (job_id, created_at DESC);

-- The failure events go wherever backup.failed goes.
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'restore_test.failed', channel_id FROM notification_routes WHERE event_type = 'backup.failed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'restore_test.cleanup_failed', channel_id FROM notification_routes WHERE event_type = 'backup.failed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'restore_test.cleanup_abandoned', channel_id FROM notification_routes WHERE event_type = 'backup.failed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
-- A run whose test server may still hold production data on a runner (a
-- cleanup pending or abandoned, a test starting or running) is the only
-- record of that data: down is refused while one exists (security review
-- v0.7, finding 12).
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM restore_test_runs
             WHERE cleanup_state IN ('pending', 'abandoned') OR status IN ('starting', 'running')) THEN
    RAISE EXCEPTION 'cannot migrate down: restore test servers may still hold production data on a runner, and down would drop '
      'that record. First let running tests end and pending cleanups finish, wipe or destroy the VM of each abandoned cleanup '
      '(docs/install-runner.md, Revoke and wipe a runner), then delete those restore_test_runs rows';
  END IF;
END
$$;
-- +goose StatementEnd
DELETE FROM notification_routes WHERE event_type LIKE 'restore_test.%';
DROP INDEX restore_test_runs_job;
DROP TABLE restore_test_runs;
ALTER TABLE backup_jobs DROP COLUMN restore_test;
