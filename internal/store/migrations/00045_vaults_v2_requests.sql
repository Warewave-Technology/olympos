-- +goose Up
-- Vaults v2 (docs/design/vaults-v2.md): one change request changes one secret
-- path, and at most one request is open on a path at a time. mount/path/
-- base_version are copied up from the items so the database can enforce the
-- lock; requests opened before this migration that span several paths keep
-- NULL mount/path and stay outside the lock. production_confirmed records the
-- maker's confirmation on a production vault; expiring_notified_at makes the
-- cr.expiring notification fire once.

ALTER TABLE change_requests
  ADD COLUMN mount                text,
  ADD COLUMN path                 text,
  ADD COLUMN base_version         int,
  ADD COLUMN production_confirmed boolean NOT NULL DEFAULT false,
  ADD COLUMN expiring_notified_at timestamptz;

-- Backfill only requests whose items share exactly one (mount, path).
UPDATE change_requests cr
   SET mount = s.mount, path = s.path, base_version = s.base_version
  FROM (SELECT cr_id, min(mount) AS mount, min(path) AS path, max(base_version) AS base_version
          FROM change_items GROUP BY cr_id
        HAVING count(DISTINCT (mount, path)) = 1) s
 WHERE s.cr_id = cr.id;

-- Among open requests that collide on a path, the oldest keeps it; the others
-- fall out of the lock as legacy requests.
UPDATE change_requests cr
   SET mount = NULL, path = NULL, base_version = NULL
 WHERE cr.path IS NOT NULL
   AND cr.status IN ('pending','approved','applying')
   AND EXISTS (SELECT 1 FROM change_requests o
                WHERE o.vault_id = cr.vault_id AND o.mount = cr.mount AND o.path = cr.path
                  AND o.status IN ('pending','approved','applying')
                  AND (o.created_at, o.id) < (cr.created_at, cr.id));

CREATE UNIQUE INDEX change_requests_path_open ON change_requests (vault_id, mount, path)
  WHERE status IN ('pending','approved','applying') AND path IS NOT NULL;

-- The reuse checks look items up by key on one path.
CREATE INDEX change_items_path_key ON change_items (mount, path, key);

-- cr.expiring goes wherever cr.opened goes: the approval queue's channels.
INSERT INTO notification_routes (event_type, channel_id)
  SELECT 'cr.expiring', channel_id FROM notification_routes WHERE event_type = 'cr.opened'
  ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM notification_routes WHERE event_type = 'cr.expiring';
DROP INDEX change_items_path_key;
DROP INDEX change_requests_path_open;
ALTER TABLE change_requests
  DROP COLUMN expiring_notified_at,
  DROP COLUMN production_confirmed,
  DROP COLUMN base_version,
  DROP COLUMN path,
  DROP COLUMN mount;
