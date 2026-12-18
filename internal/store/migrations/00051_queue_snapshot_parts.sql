-- +goose Up
-- The latest snapshot in its parts, each stored as the server wrote it
-- (json, not jsonb). PostgreSQL parsed a jsonb value into a tree of about
-- 15 to 30 times its size, on every write of the snapshot and on every
-- page that read a part of it with jsonb_build_object, and the backend
-- kept much of that memory after: 117 MiB per pooled connection for the
-- v0.9.0-rc.6 lab test's cluster, 804 MiB for a snapshot at the 32 MiB
-- bound, so the bundled PostgreSQL (1 GiB) was OOM-killed. json is only
-- checked on the way in, with no tree, and a page reads the columns it
-- needs as they are (the v0.9.0-rc.6 lab test, defect P1).
ALTER TABLE queue_snapshots
  ADD COLUMN cluster      json,
  ADD COLUMN nodes        json,
  ADD COLUMN destinations json,
  ADD COLUMN readers      json,
  ADD COLUMN slow_clients json;
UPDATE queue_snapshots SET
  cluster      = (data->'cluster')::json,
  nodes        = coalesce(data->'nodes', '[]')::json,
  destinations = coalesce(data->'destinations', '[]')::json,
  readers      = coalesce(data->'readers', '[]')::json,
  slow_clients = coalesce(data->'slow_clients', '[]')::json;
ALTER TABLE queue_snapshots
  ALTER COLUMN cluster SET NOT NULL,
  ALTER COLUMN nodes SET NOT NULL,
  ALTER COLUMN destinations SET NOT NULL,
  ALTER COLUMN readers SET NOT NULL,
  ALTER COLUMN slow_clients SET NOT NULL,
  DROP COLUMN data,
  ALTER COLUMN clients DROP DEFAULT,
  ALTER COLUMN clients TYPE json USING clients::json,
  ALTER COLUMN clients SET DEFAULT '[]';

-- +goose Down
ALTER TABLE queue_snapshots ADD COLUMN data jsonb;
UPDATE queue_snapshots SET data = jsonb_build_object('cluster', cluster, 'nodes', nodes, 'destinations', destinations,
  'readers', readers, 'slow_clients', slow_clients);
ALTER TABLE queue_snapshots
  ALTER COLUMN data SET NOT NULL,
  DROP COLUMN cluster,
  DROP COLUMN nodes,
  DROP COLUMN destinations,
  DROP COLUMN readers,
  DROP COLUMN slow_clients,
  ALTER COLUMN clients DROP DEFAULT,
  ALTER COLUMN clients TYPE jsonb USING clients::jsonb,
  ALTER COLUMN clients SET DEFAULT '[]';
