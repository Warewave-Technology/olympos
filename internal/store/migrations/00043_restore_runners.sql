-- +goose Up
-- Restore runners: VMs with Docker that an admin adds and that enroll with
-- their own certificate (docs/design/restore-tests.md).
CREATE TABLE restore_runners (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name                 text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  status               text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','online','offline','revoked')),
  cert_serial          text NOT NULL DEFAULT '',
  prev_cert_serial     text NOT NULL DEFAULT '',
  cert_expires_at      timestamptz,
  token_hash           text UNIQUE,
  token_expires_at     timestamptz,
  source_cidr          cidr,
  cap_disk_bytes       bigint,
  cap_memory_bytes     bigint,
  version              text NOT NULL DEFAULT '',
  docker_version       text NOT NULL DEFAULT '',
  arch                 text NOT NULL DEFAULT '',
  docker_userns        boolean NOT NULL DEFAULT false,
  quota_ok             boolean NOT NULL DEFAULT false,
  cpus                 int,
  memory_bytes         bigint,
  free_disk_bytes      bigint,
  last_seen_at         timestamptz,
  last_peer            text NOT NULL DEFAULT '',
  offline_since        timestamptz,
  offline_alerted      boolean NOT NULL DEFAULT false,
  duplicate_alerted_at timestamptz,
  -- The one stream across replicas: the server process that holds it
  -- (server_instances.id), the stream's peer, and when that replica last
  -- had traffic from it. A claim not refreshed for 35 s is free.
  stream_replica       text,
  stream_peer          text NOT NULL DEFAULT '',
  stream_seen_at       timestamptz,
  created_by           uuid REFERENCES principals(id),
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER restore_runners_touch BEFORE UPDATE ON restore_runners
  FOR EACH ROW EXECUTE FUNCTION olympos_touch_updated_at();

-- The images a restore test may run: pinned by digest.
CREATE TABLE restore_runner_images (
  id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  engine   text NOT NULL CHECK (engine IN ('postgresql','clickhouse')),
  line     text NOT NULL,
  image    text NOT NULL CHECK (image ~ '^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$'),
  label    text NOT NULL DEFAULT '',
  added_by uuid REFERENCES principals(id),
  added_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (engine, line, image)
);

-- A revoked runner certificate names its runner, as an agent's names its cluster.
ALTER TABLE revoked_certs ADD COLUMN runner_id uuid;

-- The runner events go wherever backup.failed goes.
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'restore_runner.offline', channel_id FROM notification_routes WHERE event_type = 'backup.failed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'restore_runner.duplicate_connection', channel_id FROM notification_routes WHERE event_type = 'backup.failed'
  ON CONFLICT (event_type, channel_id) DO NOTHING;

-- +goose Down
-- A runner that is not revoked still connects, and may hold the data of
-- its tests: down is refused while one exists (security review v0.7,
-- finding 12).
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM restore_runners WHERE status <> 'revoked') THEN
    RAISE EXCEPTION 'cannot migrate down: a restore runner is not revoked, and down would drop the record of it. First revoke '
      'every runner (Settings › Restore runners, Revoke) and wipe or destroy its VM (docs/install-runner.md, Revoke and wipe a runner)';
  END IF;
END
$$;
-- +goose StatementEnd
DELETE FROM notification_routes WHERE event_type IN ('restore_runner.offline', 'restore_runner.duplicate_connection');
ALTER TABLE revoked_certs DROP COLUMN runner_id;
DROP TABLE restore_runner_images;
DROP TABLE restore_runners;
